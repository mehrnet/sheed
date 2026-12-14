import { createMemo, createSignal, For, onCleanup, onMount, Show } from "solid-js";
import { errorMessage, eventTicket, fetchLiveMetrics, liveMetricsUrl, runAction } from "../api";
import type { LiveNode, LivePoint, LiveSnapshot, NodeSummary } from "../types";
import { Icon } from "../components/Icon";
import { PageHeader } from "../components/PageHeader";
import { ErrorPanel, Loading, bytes, relative } from "../components/ui";
import { num, t } from "../i18n";
import { locationLabel } from "../location";

type Status = "connecting" | "live" | "polling" | "offline";

export function Fleet() {
  const [snapshot, setSnapshot] = createSignal<LiveSnapshot | null>(null);
  const [status, setStatus] = createSignal<Status>("connecting");
  const [error, setError] = createSignal<string | null>(null);
  const [nodeLabels, setNodeLabels] = createSignal<Record<string, string>>({});

  async function loadNodeLabels() {
    try {
      const response = await runAction<{ nodes: NodeSummary[] }>("nodes.list", {});
      setNodeLabels(
        Object.fromEntries(
          response.nodes.map((node) => [
            node.node_id,
            locationLabel(node) || node.address || node.node_id,
          ]),
        ),
      );
    } catch {
      // The live snapshot still renders; labels are an enhancement.
    }
  }

  let stopped = false;
  let socket: WebSocket | null = null;
  let reconnect: number | null = null;
  let poller: number | null = null;
  let lastMessage = 0;

  async function connect() {
    if (stopped) return;
    setStatus("connecting");
    try {
      const { ticket } = await eventTicket();
      if (stopped) return;
      socket = new WebSocket(liveMetricsUrl(ticket));
      socket.onopen = () => setStatus("live");
      socket.onmessage = (event) => {
        lastMessage = Date.now();
        setStatus("live");
        setError(null);
        try {
          setSnapshot(JSON.parse(event.data) as LiveSnapshot);
        } catch {
          // Ignore malformed frames; the next one is a full snapshot.
        }
      };
      socket.onerror = () => socket?.close();
      socket.onclose = () => {
        socket = null;
        if (stopped) return;
        setStatus("offline");
        reconnect = window.setTimeout(() => void connect(), 2_000);
      };
    } catch (cause) {
      setStatus("offline");
      setError(errorMessage(cause));
      reconnect = window.setTimeout(() => void connect(), 5_000);
    }
  }

  async function poll() {
    try {
      const next = await fetchLiveMetrics();
      lastMessage = Date.now();
      setSnapshot(next);
      setError(null);
      if (status() !== "live") setStatus("polling");
    } catch (cause) {
      if (snapshot() === null) setError(errorMessage(cause));
      setStatus("offline");
    }
  }

  onMount(() => {
    void loadNodeLabels();
    void connect();
    poller = window.setInterval(() => {
      if (!stopped && Date.now() - lastMessage > 3_000) void poll();
    }, 2_000);
    onCleanup(() => {
      stopped = true;
      socket?.close();
      if (reconnect !== null) window.clearTimeout(reconnect);
      if (poller !== null) window.clearInterval(poller);
    });
  });

  const nodes = createMemo(() => snapshot()?.nodes ?? []);
  const online = createMemo(() => nodes().filter((node) => node.online).length);
  const totals = createMemo(() =>
    nodes().reduce(
      (sum, node) => ({
        rx: sum.rx + node.latest.rx_bps,
        tx: sum.tx + node.latest.tx_bps,
        sessions: sum.sessions + node.cores.reduce((n, core) => n + core.sessions, 0),
        drops: sum.drops + node.latest.drops,
        requests: sum.requests + node.cores.reduce((n, core) => n + core.requests, 0),
        auth: sum.auth + node.cores.reduce((n, core) => n + core.auth_failures, 0),
      }),
      { rx: 0, tx: 0, sessions: 0, drops: 0, requests: 0, auth: 0 },
    ),
  );

  return (
    <div class="stack">
      <PageHeader title={t("nav.fleet")} info={t("fleet.subtitle")}>
        <span class={`fleet-live ${status()}`}>
          <span class="status-dot" />
          {t(`fleet.status.${status()}`)}
        </span>
        <button class="secondary compact" onClick={() => void poll()}>
          <Icon name="refresh" size={15} /> {t("common.refresh")}
        </button>
      </PageHeader>

      <Show when={error()}>
        <ErrorPanel message={error()!} retry={() => void poll()} />
      </Show>

      <Show when={snapshot() === null && !error()}>
        <Loading label={t("fleet.loading")} rows={3} />
      </Show>

      <Show when={snapshot() !== null}>
        <section class="fleet-summary">
          <Stat icon="server" label={t("fleet.nodesOnline")} value={`${online()}/${nodes().length}`} />
          <Stat icon="arrow-down" label={t("fleet.rx")} value={`${bytes(totals().rx)}/s`} />
          <Stat icon="arrow-up" label={t("fleet.tx")} value={`${bytes(totals().tx)}/s`} />
          <Stat icon="users" label={t("fleet.sessions")} value={num(totals().sessions)} />
          <Stat icon="alert" label={t("fleet.drops")} value={num(totals().drops)} tone="danger" />
          <Stat icon="activity" label={t("fleet.requests")} value={num(totals().requests)} />
          <Stat icon="shield" label={t("fleet.authFailures")} value={num(totals().auth)} tone="warn" />
        </section>

        <Show
          when={nodes().length > 0}
          fallback={<div class="empty-state"><p class="muted">{t("fleet.empty")}</p></div>}
        >
          <section class="fleet-grid">
            <For each={nodes()}>
              {(node) => <NodeCard node={node} label={nodeLabels()[node.node_id]} />}
            </For>
          </section>
        </Show>
      </Show>
    </div>
  );
}

function Stat(props: {
  icon: string;
  label: string;
  value: string;
  tone?: "danger" | "warn";
}) {
  return (
    <div class={`fleet-stat ${props.tone ?? ""}`}>
      <span class="fleet-stat-icon"><Icon name={props.icon} size={17} /></span>
      <div>
        <div class="stat-label">{props.label}</div>
        <div class="fleet-stat-value">{props.value}</div>
      </div>
    </div>
  );
}

function NodeCard(props: { node: LiveNode; label?: string }) {
  const mem = createMemo(() => {
    const { mem_used_bytes, mem_total_bytes } = props.node.health;
    return mem_total_bytes > 0 ? (mem_used_bytes / mem_total_bytes) * 100 : 0;
  });
  return (
    <article class={`fleet-card ${props.node.online ? "online" : "offline"}`}>
      <header>
        <div class="fleet-node-id" title={props.node.node_id}>
          <span class={`status-dot ${props.node.online ? "ok" : "bad"}`} />
          <div>
            <span class="strong">{props.label ?? props.node.node_id.slice(0, 12)}</span>
            <span class="muted small mono">{props.node.node_id.slice(0, 12)}</span>
          </div>
        </div>
        <span class="muted small">
          {props.node.online ? relative(props.node.updated_at) : t("fleet.offline")}
        </span>
      </header>

      <Convergence node={props.node} />

      <div class="fleet-rates">
        <div>
          <span class="muted small">{t("fleet.rx")}</span>
          <strong>{bytes(props.node.latest.rx_bps)}/s</strong>
        </div>
        <div>
          <span class="muted small">{t("fleet.tx")}</span>
          <strong>{bytes(props.node.latest.tx_bps)}/s</strong>
        </div>
      </div>

      <Sparkline points={props.node.history} />

      <dl class="fleet-facts">
        <div><dt>{t("fleet.load")}</dt><dd>{(props.node.health.load1_centi / 100).toFixed(2)}</dd></div>
        <div><dt>{t("fleet.memory")}</dt><dd>{mem().toFixed(0)}%</dd></div>
        <div><dt>{t("fleet.uptime")}</dt><dd>{duration(props.node.health.uptime_secs)}</dd></div>
        <div><dt>{t("fleet.routes")}</dt><dd>{num(props.node.routes.length)}</dd></div>
        <div><dt>{t("fleet.drops")}</dt><dd>{num(props.node.latest.drops)}</dd></div>
        <div>
          <dt>{t("fleet.blackholed")}</dt>
          <dd>{num(props.node.state?.blackholed_routes ?? 0)}</dd>
        </div>
        <div>
          <dt>{t("fleet.apply")}</dt>
          <dd>
            {props.node.state ? `${num(props.node.state.apply_ms)} ms` : "—"}
          </dd>
        </div>
      </dl>

      <Show when={props.node.cores.length > 0}>
        <div class="fleet-cores">
          <For each={props.node.cores}>
            {(core) => (
              <span class={`fleet-core ${core.running ? "ok" : "bad"}`}>
                <span class="status-dot" />
                <span class="mono">{core.core}</span>
                <span class="muted">
                  {num(core.sessions)} {t("fleet.sessions")}
                  <Show when={core.auth_failures > 0}>
                    {" · "}{num(core.auth_failures)} {t("fleet.authShort")}
                  </Show>
                </span>
              </span>
            )}
          </For>
        </div>
      </Show>
    </article>
  );
}

/** Applied-state badge for one node. */
function Convergence(props: { node: LiveNode }) {
  const tone = () => {
    if (!props.node.online) return "bad";
    if (props.node.state?.last_error) return "bad";
    if (props.node.policy_matches === true) return "ok";
    if (props.node.policy_matches === false) return "warn";
    return "idle";
  };
  const label = () => {
    if (!props.node.online) return t("fleet.offline");
    if (props.node.state?.last_error) return t("fleet.applyError");
    if (props.node.policy_matches === true) {
      return `${t("fleet.converged")} · ${t("fleet.generation")} ${
        props.node.state?.applied_policy_generation ?? 0
      }`;
    }
    if (props.node.policy_matches === false) {
      return `${t("fleet.drift")} · ${
        props.node.state?.applied_policy_generation ?? "—"
      }/${props.node.expected_policy_generation ?? "—"}`;
    }
    return t("fleet.pending");
  };
  return (
    <div class={`fleet-convergence ${tone()}`} title={props.node.state?.last_error ?? undefined}>
      <span class="status-dot" />
      <span>{label()}</span>
    </div>
  );
}

function Sparkline(props: { points: LivePoint[] }) {
  const path = createMemo(() => {
    const recent = props.points.slice(-60);
    if (recent.length < 2) return "M0,15 L100,15";
    const max = Math.max(1, ...recent.map((point) => point.rx_bps + point.tx_bps));
    if (max <= 1) return "M0,15 L100,15";
    return recent
      .map((point, index) => {
        const x = (index / (recent.length - 1)) * 100;
        const y = 28 - ((point.rx_bps + point.tx_bps) / max) * 26;
        return `${index === 0 ? "M" : "L"}${x.toFixed(1)},${y.toFixed(1)}`;
      })
      .join(" ");
  });
  return (
    <svg class="fleet-spark" viewBox="0 0 100 30" preserveAspectRatio="none" aria-hidden="true">
      <path d={path()} />
    </svg>
  );
}

function duration(seconds: number): string {
  if (seconds < 60) return `${seconds}s`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)}h`;
  return `${Math.floor(seconds / 86400)}d`;
}
