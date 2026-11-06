# Readiness, drain, and blue/green upgrades

This document covers the process lifecycle that lets nginx/haproxy move
traffic between a blue (old) and green (new) master without dropping user data
plane traffic.

The Postgres-authoritative design in [`persistence.md`](persistence.md) makes
overlapping processes safe. This document makes the handoff orderly.

---

## 1. Listeners and ports

| Listener | Default | Purpose |
|---|---|---|
| HTTP health/API | `127.0.0.1:54330` | `/healthz`, `/readyz`, `/api/v1/*`, and the web shell share this listener. Nginx terminates public TLS/HTTP here. |
| Node control | `127.0.0.1:54331` | Raw framed control protocol over mTLS. nginx/haproxy passes the TLS stream through; the master terminates TLS and pins the client certificate. |

`server::DEFAULT_HTTP_ADDR`, `DEFAULT_CONTROL_ADDR`, and
`DEFAULT_DRAIN_TIMEOUT` provide the defaults.

The split keeps the long-lived control stream out of the HTTP proxy's request
model while still allowing the panel and health checks to be ordinary HTTP.

---

## 2. Readiness semantics

### `GET /healthz` — liveness

Returns `200 OK` while the process is alive. It does **not** report readiness
and should not be used to decide whether to route traffic.

### `GET /readyz` — readiness

Returns `200 OK` only when **all** hold:

1. lifecycle state is `Serving`;
2. the Postgres pool answers `SELECT 1` within one second.

Returns `503 Service Unavailable` when:

* the process is `Draining`;
* the process is `Failed` (store error or notification listener death);
* Postgres is unreachable.

Use `/readyz` for load-balancer health checks. `/healthz` is for
liveness/restart decisions.

Typical HAProxy check:

```haproxy
backend sheed_api
    option httpchk GET /readyz
    http-check expect status 200
    server blue 127.0.0.1:54330 check
```

Nginx OSS uses passive health; nginx Plus/HAProxy can use active `/readyz`
checks:

```nginx
upstream sheed_api {
    server 127.0.0.1:54330 max_fails=2 fail_timeout=3s;
}
```

---

## 3. Lifecycle state machine

```text
Serving ──SIGTERM / drain()──> Draining ──connections empty or deadline──> exit
   │
   └──store/listener failure──> Failed (readiness 503; operator restart)
```

`ServerHandle::state()` exposes a `watch::Receiver<LifecycleState>` for the
health server.

`ServerHandle::drain(deadline, reason)` waits until the actor has observed the
request and flipped readiness; it does not wait for every connection to close.
The caller then awaits the actor (or uses `serve_listener_with_shutdown`).

---

## 4. Drain sequence

1. The process receives SIGTERM/SIGINT (`server::shutdown_signal`) or an
   operator calls `ServerHandle::drain`.
2. Readiness immediately becomes `503`; the proxy stops sending new requests
   and node connections to this instance.
3. The control listener stops accepting new connections.
4. The actor sends `Drain { epoch, deadline, jitter_ms, reason }` to every
   registered node connection.
5. Each node:
   * checks the epoch;
   * flushes a final report of unreported usage;
   * keeps its data plane on the last snapshot/throttle;
   * closes the control connection and reconnects to the green instance after
     jitter.
6. The old actor keeps processing existing connections' messages
   (reports/heartbeats) until they disconnect or the deadline is reached.
7. At the deadline the actor drops the remaining outbound queues; connection
   tasks close. The actor returns and the process exits.

The actor continues ticking/persisting during the drain window, so reports
from still-connected nodes are not lost.

### Why the data plane survives

The node's user traffic is not carried by the control connection. During the
handoff it continues enforcing the last snapshot and throttle. The control
plane reconnects to green and receives a fresh authoritative snapshot. The only
billing cost is the documented bounded undercharge: reports in flight when the
old connection closes may not be acknowledged, so the node drops them on
`begin_session` and keeps its unreported usage for the new epoch.

---

## 5. Node-side behavior

`NodeSession::on_message(Message::Drain)` checks the session epoch and returns
`NodeError::Drain`. `run_node_connection` then calls `flush_report` to emit any
currently unreported bytes, writes that report, and returns the drain signal.

`sheed_control::run_node_forever` is the reconnect supervisor:

1. call `session.begin_session(new_epoch, now)` (drops in-flight reports, keeps
   unreported usage and the last throttle);
2. wait a jittered delay (derived from `jitter_ms`, avoids a thundering herd);
3. reconnect and send `Hello`;
4. wait for `Welcome`/assignments/snapshots.

Other failures use exponential backoff (1s, 2s, 4s, capped at 30s). The data
plane is not touched during any of this.

`flush_report` is best-effort: the old process may exit before acknowledging
it. This is the same bounded undercharge as a normal disconnect.

---

## 6. Blue/green runbook

1. **Start green** on spare ports or with the proxy not yet routing to it.
   Wait for `GET /readyz` to return 200 and `/healthz` to return 200.
2. **Add green** to the proxy upstream and reload/refresh. New HTTP requests
   and new control connections now prefer green.
3. **Mark blue not ready** by sending SIGTERM. Its `/readyz` flips to 503; the
   proxy removes it from rotation.
4. **Blue sends `Drain`** to its nodes. They reconnect through the proxy,
   which now routes new control connections to green.
5. **Wait for blue to exit** (connections empty or `DEFAULT_DRAIN_TIMEOUT`).
   Existing HTTP requests finish on blue.
6. **Remove blue** from the upstream. Keep green; repeat with the roles
   reversed for the next deployment.

If the proxy can preserve existing connections while draining, use its
slow-start/connection-draining settings in addition to `/readyz`; the
application-level drain is safe regardless.

### Control TLS passthrough

The production control listener is `serve_tls_with_shutdown`, which requires a
client certificate and passes its fingerprint into the service for the
per-node token check. `serve_tcp_insecure` is for local tests only.

An nginx `stream` passthrough configuration is:

```nginx
stream {
    upstream sheed_control {
        server 127.0.0.1:54331;
    }
    server {
        listen 8443;
        proxy_pass sheed_control;
        proxy_timeout 1h;
    }
}
```

---

## 7. Wiring the listeners

Production wiring is packaged by `sheed`:

```bash
sheed -C /srv/sheed/one serve
```

It binds the configured API and control listeners, shares the actor's lifecycle
state between `/readyz` and drain, writes `run/sheed.pid`, and removes it on
exit. `sheed -C /srv/sheed/one service unit` renders the matching systemd unit.
See [`instances.md`](instances.md).

The equivalent library wiring, for embedders:

```rust
let (handle, actor) = server::spawn(service).await?;
let api_state = sheed_master::ApiState::new(
    store.clone(),
    key.clone(),
    handle.state(),
    Some(handle.clone()),
);
tokio::spawn(sheed_master::serve_api(
    api_listener,
    api_state,
    server::shutdown_signal(),
));

server::serve_tls_listener_with_shutdown(
    control_listener,
    handle,
    actor,
    tls_config,
    server::shutdown_signal(),
    server::DEFAULT_DRAIN_TIMEOUT,
)
.await?;
```

`serve_api` serves `/healthz`, `/readyz`, `/api/v1/*`, and the web shell on one
listener and shares the actor's lifecycle state, so readiness flips to `503`
during drain. `serve_health` remains available for health-only deployments that
do not expose the panel. `serve_tls_listener_with_shutdown` takes an existing
`ServerHandle`/actor so the API and control listeners share the same lifecycle.
`serve_listener_with_shutdown` and `serve_tcp_insecure_with_shutdown` are the
unauthenticated local/test helpers.

## 8. Failure behavior

| Failure | Behavior |
|---|---|
| Postgres unavailable | `/readyz` 503; in-flight DB operations fail; the actor fails closed and stops connections. |
| Notification listener dies | readiness becomes `Failed` (503); local control still works but cross-process fan-out is degraded; restart the process. |
| A node ignores `Drain` | The connection is force-closed at the deadline; the node reconnects on its next attempt. |
| Slow client fills its queue | The actor drops the queue and closes that connection; the node reconnects and gets a fresh snapshot. |
| Store transaction fails mid-report | The actor stops; the process should be restarted from Postgres. |

Liveness remains 200 during drain and listener degradation; use `/readyz` for
routing decisions, not `/healthz`.

---

## 9. Tests

`crates/sheed-master/tests/server.rs` covers:

* `Drain` delivery and actor completion when the last connection closes;
* drain deadline forcing a stuck connection to finish;
* readiness 200 while serving and 503 while draining;
* health/liveness responses;
* the TCP listener helper shutting down through a shutdown future;
* full mTLS + token + report/ack + drain over a real TLS stream.

`crates/sheed-control/src/node.rs` covers:

* `Drain` epoch checking and `NodeError::Drain`;
* final report flushing.

The CI test job runs against a Postgres service, so the readiness probe's DB
check is exercised for real.
