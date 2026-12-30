# sheed billing specification — snapshot v5 (legacy voucher v1 frozen)

Status: **frozen for implementation**. This document is normative for
`src/billing` and `src/muv.rs`. Any semantic change requires a new
contract/version field or an explicit migration note; silently changing a
rule here is a billing bug.

Migration note (fixed billing mode): migration `0061_fixed_billing_mode.sql`
adds the subscription-scoped `subscriptions.billing_mode` column
(`stacked` default, `fixed`). The snapshot v5 encoding is unchanged;
`Subscription::set_fixed_quota` provides the fixed-quota mutation rules in
§3.1.

The crate is a pure, deterministic library. It does not read the clock, open
sockets, or touch a database. Callers supply Unix timestamps and byte counts;
the library decides which quota is charged and when the next decision boundary
is.

---

## 1. Scope

In scope:

* voucher envelope and legacy v1 voucher redemption (`muv` + `sheed-billing::redemption`);
* quota terms with arbitrary byte allowances, absolute expiry, or unlimited;
* activation, priority selection, calendar windows, validity;
* quota consumption, absolute expiry, and unlimited data;
* burn, throttling;
* soft multi-node accounting.

Out of scope:

* account/panel UI, databases, HTTP, WireGuard/OpenVPN plumbing;
* per-hour pricing, proration, refunds, currency conversion, or a general
  monetary price list (product-plan vouchers only resolve a fixed quota plan);

* DST or more than one daily window per quota;
* strict single-node quota leases.

---

## 2. Time model

* All timestamps are **Unix seconds, UTC** (`u64`).
* A quota has a fixed UTC offset in **15-minute units**
  (`tz_offset_15m`, `-48..=56`, i.e. `-12:00..=+14:00`).
* There is no DST. The offset is constant for the quota's lifetime.
* Day arithmetic is done on the shifted timeline
  `local = now + tz_offset_15m * 900`, then `day = local.div_euclid(86400)`,
  `second_of_day = local.rem_euclid(86400)`.
* Day-of-week: **Monday = bit 0**, …, **Sunday = bit 6**.

---

## 3. Quota model (snapshot v5)

A current quota is:

```rust
struct Quota {
    bytes: Option<u64>,        // None = unlimited data; Some(n) = n bytes, n >= 1
    expires_at: Option<u64>,   // None = never expires; Some(unix seconds)
    schedule: Option<Schedule>,
    priority: u8,              // 0 = highest
    burnable: bool,
}
```

* `bytes = Some(0)` and `expires_at = Some(0)` are invalid.
* Quota state tracks `remaining_bytes: Option<u64>` (`None` only for unlimited
  data), explicit `used_bytes: u64`, `burned`, and `exhausted`.
* There is no relative `duration_h` field in current quotas. Callers that accept
  relative validity (templates, legacy vouchers) convert it to an absolute
  `expires_at` at creation/redemption time.
* The legacy voucher token codec (`order_opts` v1) is frozen in
  `src/billing/legacy.rs`; see §14. It still encodes GiB + hours and is decoded
  only for backward-compatible redemption.

### 3.1 Billing modes (fixed quota #0)

A subscription row carries a `billing_mode` (`stacked` default, or `fixed`).
The mode is master/store metadata outside the postcard snapshot.

* **Stacked** keeps the additive quota-list behavior described in this
  document. Activation appends a quota; templates and voucher top-ups may add
  more.
* **Fixed** exposes one mutable quota with id `#0` only. Stacked activation
  (`subscriptions.activate_quota`, batch activation), a provisioning-template
  quota when quota #0 already exists, and voucher top-ups are rejected with
  `FixedBillingNoStacking`. Switching a subscription from stacked to fixed is
  allowed only when its quota list is empty or contains only quota #0;
  otherwise it is rejected with `FixedQuotaInvariant`. Switching from fixed
  back to stacked is always allowed and keeps the existing quota #0.
* `Subscription::set_fixed_quota(bytes, expires_at, now)` creates quota #0 when
  the list is empty, or mutates quota #0 in place:
  * `None` leaves that field unchanged;
  * `Some(None)` sets unlimited data (`bytes`) or never-expires (`expires_at`);
  * `Some(Some(n))` sets the byte allowance or absolute Unix expiry.
  * `used_bytes` is preserved. A new byte limit recomputes
    `remaining_bytes = limit.saturating_sub(used_bytes)` and
    `exhausted = remaining_bytes == 0`; increasing the limit revives an
    exhausted quota. Unlimited data has `remaining_bytes = None` and is not
    exhausted.
  * A burned fixed quota cannot be edited (`FixedQuotaBurned`). Clock
    monotonicity still applies.
  * `Subscription::reset_quota_usage(id, now)` clears a quota's `used_bytes`
    and restores `remaining_bytes` from its terms (used by the explicit reset
    endpoints; the burned flag is preserved).
* Store-only callers and actions must not bypass these rules with a generic
  `activate` on a fixed subscription.

## 4. Schedule semantics

A window is a recurring daily interval on a day-of-week bitmask.

* Slots are 15 minutes: `slot * 900` seconds.
* `start_slot` is inclusive, `end_slot` is exclusive.
* `start_slot < end_slot`: the window is on the selected local day,
  `[start, end)`.
* `start_slot > end_slot`: the window wraps midnight. The day bit belongs to
  the day the window **starts**. It is open from `start` to 24:00 on the
  selected day and from 00:00 to `end` on the following local day.
* `start_slot == end_slot` is invalid.
* `end_slot = 96` means 24:00.
* `days = 0x7f`, `start = 0`, `end = 96` is a permanently open window; it has
  no transitions.
* Only **one** daily window per quota. Disjoint windows require separate
  tokens/quotas.
* At most 15-minute granularity; there are no arbitrary seconds.

`next_transition(now)` returns the first instant **strictly after** `now`
where `is_open` flips. Adjacent open days (e.g. Thursday 24:00 followed by
Friday 00:00) are **not** transitions; openness does not change.

`next_transition_within(now, until)` returns:

* `None` if `until <= now`;
* the first transition in `(now, until)`, else `until`.

The slot oracle in `tests/properties.rs` verifies these rules by scanning every
15-minute boundary.

---

## 5. Activation and validity

* Activation is **immediate**. There is no queue, no stacking delay, and no
  clock-start on selection.
* Validity is the half-open interval `(-inf, expires_at)` for a quota with an
  absolute expiry; a quota with `expires_at = None` never expires.
* The quota may be activated outside its daily window; it becomes usable at
  the next window opening. A quota whose expiry ends before its next window
  opens is simply never usable.
* A quota ends at the first of: absolute expiry or quota exhaustion. Unlimited
  data (`bytes = None`) never exhausts from charging.
* Activating a quota does not retroactively charge bytes; the caller must
  settle bytes up to `now` first.
* Legacy v1 vouchers carry relative hours; redemption computes
  `expires_at = redemption_time + duration_h * 3600`.

---

## 6. Selection

A quota is **eligible** at `now` when all hold:

1. not burned and not exhausted;
2. `expires_at` is `None` or `now < expires_at`;
3. if a schedule exists, the window is open;
4. `remaining_bytes` is `None` (unlimited) or `Some(n)` with `n > 0`.

Among eligible quotas, choose the minimum key:

```text
(priority, expires_at.unwrap_or(u64::MAX), activation_seq)
```

* `priority` is an explicit minter field; `0` is highest.
* Same priority → earliest expiry is consumed first.
* Same priority and expiry → lower `activation_seq` (earlier successful
  activation) wins. This is a deterministic tie-break only; it is not a queue
  and does not delay activation.
* `active` is canonical: after every event or charge it is either the minimum
  eligible quota or `None`. An exhausted quota is never left selected.

---

## 7. Consumption and settlement

The accounting API is event-driven:

```rust
subscription.advance(now, bytes); // charge then move time / re-select
subscription.charge(bytes);       // charge without moving time
```

Attribution rule: an aggregate `bytes` count belongs to the quota selected
at `last_event_at` (the start of the interval). The engine cannot split a byte
count by time, so callers **must** settle at every `next_event(boundary)`:

```text
next = min(report_interval, subscription.next_event(now))
```

At the boundary, call `advance(boundary, bytes_since_last_event)`; all those
bytes occurred before the boundary by construction. Then continue in the new
window/quota. Crossing a boundary with pending bytes attributes them to the
old selection; this is the documented, deterministic rule, not a guess.

Charging spills: when a quota exhausts, the engine re-selects and continues
with the next eligible quota. `ChargeReport` aggregates per quota and
reports `unconsumed` bytes when no quota can pay. The store records those bytes
as overusage against the last quota charged in the report (or the most recently
activated exhausted quota), so the ledger can display a negative remaining
allowance without rewriting the billing snapshot.

Conservation within one charge:

```text
sum(report.entries.bytes) + report.unconsumed == requested_bytes
```

---

## 8. Quota sizing

* Current quotas carry byte allowances directly (`bytes: Option<u64>`), or
  `None` for unlimited data. There is no whole-GiB quantization.
* A charge takes `min(requested, remaining)` bytes exactly, or all requested
  bytes from an unlimited quota; no rounding.
* At zero, a finite quota is marked exhausted and the engine spills.
* `used_bytes` tracks all bytes charged to the quota.
* No per-hour or per-second pricing exists.

---

## 9. Roaming and balance (removed)

Roaming passes and the shared monetary balance were removed. A subscription
has only prepaid data quotas.

* Billing amounts are bytes; there is no centi/currency unit.
* There is no credit, debit, wallet, or low-balance state.
* `order_opts` kind bit `1` is rejected with
  `InvalidOrderOpts("roaming vouchers are no longer supported")`.
* Snapshot schema version 5 stores bytes, absolute/unlimited expiry, and used
  bytes. Version 4, 3, and 2 snapshots are converted on read; version 4 GiB
  quotas become bytes and its queued quotas get an expiry measured from
  `last_event_at`. The store converts version 2 rows only when the balance and
  roaming fields are zero and every quota is a data quota; otherwise loading
  fails explicitly.

## 10. Burn

* `burnable` is set by the minter. A non-burnable quota rejects `burn` with
  `NotBurnable`.
* Burning forfeits the remaining quota.
* Burning is immediate and re-selects the next quota.
* Burning an unknown, already-burned, or exhausted quota is a no-op
  (`Ok(false)`), not an error.
* Admin revocation is out of scope; `burn` is the user-facing operation.

---

## 11. Throttling

The engine computes a target rate; the node applies it to its kernel
meter/limiter. `ThrottlePolicy` is a table of absolute thresholds:

* tiers are sorted by `remaining_at_most_bytes` ascending;
* thresholds are non-zero and unique;
* rates are non-decreasing as remaining grows;
* the full rate (above the last threshold) is at least the last tier rate.

`rate_for(remaining)`:

1. `remaining == 0` → `0` (hard stop; the node installs a drop filter);
2. first tier with `remaining <= threshold` → that tier's rate;
3. otherwise → full rate.

Throttling is deliberately hysteretic-free and stateless.

---

## 12. Soft multi-node accounting

There is no strict lease. WireGuard on node A and OpenVPN on node B may both
serve the same subscription. The master ledger is authoritative; nodes keep a
soft estimate.

Snapshot delivered per node:

```rust
SoftSnapshot {
    remaining_bytes,    // per subscription; u64::MAX = unlimited data
    version,            // monotonic per subscription
    acked_report_seq,   // this node's highest applied report
}
```

Node accounting:

* `unreported_bytes` — recorded locally, not yet sent;
* `in_flight` — reports sent but not acknowledged;
* `estimated_remaining = snapshot.remaining_bytes - (unreported + in_flight)`
  (saturating at zero).

Rules:

* A report has a node-local monotonic `seq` and a byte count.
* A snapshot with `version <= current` or a regressing `acked_report_seq` is
  ignored.
* An accepted snapshot drops in-flight reports with `seq <= acked_report_seq`
  and advances the next sequence past the ack. Reports taken after the
  snapshot remain pending and continue to lower the estimate.
* An acknowledged report's bytes are already included in
  `remaining_bytes`; they must not be subtracted twice.
* The estimate is a **lower bound** in normal operation (in-flight bytes are
  subtracted early). Other nodes' unreported usage is invisible, so the
  estimate can still exceed the true aggregate; that is the accepted soft
  risk.
* If a report arrives when less remains than it claims, the master charges
  what it can and reports the rest as `unconsumed`. It never charges beyond
  the ledger.
* Partition damage is bounded by `throttle_rate * report_interval` plus the
  convergence delay, not by the whole quota.

The wire protocol that carries these snapshots and reports is specified in
[`control-protocol.md`](control-protocol.md).

On restart a node starts from the latest snapshot; its report sequence starts
at `acked_report_seq + 1`.

---

## 13. Redemption

### 14.1 Envelope (`muv`)

* Shared **512-bit** key (64 bytes), AES-256-SIV, deterministic, no nonce.
* 31-byte payload; 16-byte SIV tag; 47-byte ciphertext; exactly **64 Base62**
  characters (`0-9a-zA-Z`), zero-padded.
* Payload: `contract_id u8 | created_ts u32 | expiry_hr u16 | provider_id u16
  | product_id u16 | order_id u32 | order_opts [u8;16]`, all big-endian.
* Contract v1 (`contract_id = 1`) remains frozen for existing tokens: its
  16-byte `order_opts` encodes GiB + relative hours and converts to current
  byte/absolute-expiry quota terms at redemption time.
* Contract v2 (`contract_id = 2`) is product-plan based: `order_opts` must be
  all zero, and the panel resolves the Access Group and quota plan
  (`quota_bytes`, `validity_seconds`) from its `voucher_products` mapping at
  redemption time. `quota_bytes = 0` means unlimited data; omitted plan means
  the token is rejected. The resulting quota expiry is
  `redemption_time + validity_seconds` (or never when absent).
* `created_ts` is seconds since `FIXED_EPOCH = 1_790_022_600`.
* Claim window: `created_at + expiry_hr * 3600`, valid at the exact boundary,
  expired one second later. `expiry_hr = 0` means never expires.
* Future-skew tolerance for `created_ts`: **300 seconds**.
* The muv reference vector in the `muv` README is an envelope test vector; its
  `order_opts` is a generic muv example, **not** a valid sheed v1 quota.

### 14.2 Claim rules

* `(provider_id, order_id)` is the uniqueness key. `provider_id = 0` is the
  master/panel channel; other providers have independent order namespaces.
* A token is redeemable **once**. The claim record stores the exact token and
  the subscription it was applied to.
* Validation order: authenticate → contract/quota validation → existing
  record lookup → (for a new claim) claim-window/future check → atomic insert.
* A rejected token never inserts a record and never consumes an order slot.
* `already_redeemed` (same token + same subscription) is idempotent. The
  caller must **not** activate the quota again.
* Replay after the claim window: an already-redeemed token still returns
  `already_redeemed` for its owning subscription. An expired token that was
  never redeemed is rejected.
* Same token + different subscription → `RedeemedElsewhere`.
* Different token + same `(provider_id, order_id)` → `TokenMismatch`.
* `expiry_hr > 8760` → `ClaimWindowTooLong`.
* Unsupported `contract_id` → `UnsupportedContract`.
* Claim expiry range is `0..=8760` hours (one year), keeping outstanding
  voucher liability finite. This is a sheed policy (`MAX_CLAIM_WINDOW_HOURS`),
  independent of the quota validity cap; `muv` itself allows a wider field.

### 14.3 Store contract

`RedemptionStore::insert_if_absent` must be atomic (a unique constraint in a
real database). `get` is a read-only lookup used for idempotent replay. The
in-memory implementation uses a mutex.

The master owns bootstrap vs top-up:

* bootstrap: allocate a new, stable subscription id, then claim;
* top-up: target an existing account id and claim against it;
* retries must first look up `(provider_id, order_id)` so a bootstrap retry
  reuses the original account instead of allocating a new one.

Claim and account mutation should be one transaction in a production master.
The library makes `claim` the atomic double-spend guard and leaves account
storage to the caller.

---

## 14. Invariants

The test suite enforces these:

1. **Selection minimality** — the selected quota has the minimum
   `(priority, expires_at, activation_seq)` among eligible quotas.
2. **Canonical active** — after an event/charge, `active` is eligible or
   `None`; never a burned/exhausted/expired quota.
3. **Byte conservation** — `charged + unconsumed == requested`; quota
   `remaining + charged == initial`.
4. **No overcharge** — a quota never charges more than its allowance.
5. **No double redemption** — one winner per `(provider_id, order_id)`; a
   rejected token never inserts.
6. **Clock monotonicity** — `now` may not go backwards; the caller gets
   `ClockWentBackwards`.
7. **Schedule exactness** — `next_transition` is verified against a 15-minute
   slot oracle; adjacent open days do not generate phantom transitions.
8. **Canonical encoding** — a decoded quota re-encodes canonically, normalizing reserved byte 5 to zero.
9. **Master never overcharges** — a report larger than the ledger charges the
   remainder and reports the excess as `unconsumed`.
10. **Soft estimate safety** — acknowledged reports are not subtracted twice;
    a higher local sequence is never reused after an ack.

---

## 15. Error and clock policy

* No silent fallbacks in the accounting path.
* Arithmetic is checked where an overflow is representable; invalid
  timestamps/parameters return `BillingError`.
* `ClockWentBackwards` is returned for any API that would move a
  subscription's time backwards.
* A malformed token returns a `muv::Error` wrapped as `BillingError::Token`.
* `Quota::encode` cannot emit an invalid quota.
* The library never panics on untrusted token bytes; the decoder fuzz tests
  cover arbitrary input.

---

## 16. Test matrix

| Area | Tests |
|---|---|
| Token envelope, base62, SIV vector | `src/muv.rs`, `tests/muv_properties.rs` |
| Quota encoding/validation | `src/billing/quota.rs`, `tests/properties.rs` |
| Schedule boundaries, wrap, offsets, adjacent days | `src/time.rs`, `tests/schedule.rs`, `tests/properties.rs` |
| Priority/expiry/sequence selection | `src/state.rs`, `tests/selection.rs`, `tests/properties.rs` |
| Quota spill and conservation | `src/state.rs`, `tests/consumption.rs`, `tests/properties.rs` |
| Burn | `src/state.rs`, `tests/selection.rs` |
| Fixed billing mode / quota #0 mutation | `src/billing/state.rs`, `tests/store.rs`, `tests/panel_fixed_billing.rs` |
| Frozen Marzban v0.8.4 compatibility facade (`/mb`) | `src/panel/api/marzban`, `tests/marzban_compat.rs`, `tests/marzban_compat_contract.rs` |
| Frozen PasarGuard v5.6.0 compatibility facade (`/pg`) | `src/panel/api/pasarguard`, `tests/pasarguard_compat.rs`, `tests/pasarguard_compat_contract.rs` |
| Redemption/replay/concurrency | `src/redemption.rs`, `tests/redemption_flow.rs`, `tests/properties.rs` |
| Throttle tiers | `src/throttle.rs`, `tests/soft_accounting.rs` |
| Soft multi-node accounting | `src/node.rs`, `tests/soft_accounting.rs` |

CI runs `cargo fmt --check`, `cargo clippy --all-targets -- -D
warnings`, and `cargo test --all-targets`.

---

## 17. Versioning

* `contract_id = 1` is frozen. Any change to the `order_opts` layout or
  semantics requires a new `contract_id`; current quotas no longer use this
  encoding directly.
* Durable state uses `SubscriptionSnapshot` schema version 5; see
  [`persistence.md`](persistence.md). The roaming removal retired contract v1
  kind bit `1`; older snapshot schemas are converted on read.
* Reserved flag bits and bytes 13–15 must stay zero in v1 and are rejected if
  set. Byte 5 is reserved and written as zero; legacy values are ignored on
  decode for token compatibility.
* Old tokens remain redeemable only while their contract version is
  implemented. The current implementation supports contract 1 (legacy) and
  contract 2 (product-plan).
* `priority` is assigned by the minter; the master never invents a priority.
* Billing mode is stored in `subscriptions.billing_mode` and does not alter
  the snapshot v5 byte layout.
