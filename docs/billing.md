# sheed billing specification — contract v1

Status: **frozen for implementation**. This document is normative for
`crates/sheed-billing` and `crates/muv`. Any semantic change requires a new
contract/version field or an explicit migration note; silently changing a
rule here is a billing bug.

The crate is a pure, deterministic library. It does not read the clock, open
sockets, or touch a database. Callers supply Unix timestamps and byte counts;
the library decides which quota is charged, how much balance is spent, and
when the next decision boundary is.

---

## 1. Scope

In scope:

* voucher envelope and redemption (`muv` + `sheed-billing::redemption`);
* self-describing quotas carried in the token (`order_opts` v1);
* activation, priority selection, calendar windows, validity;
* quota and roaming consumption, balance accounting;
* burn, device limits, throttling;
* soft multi-node accounting.

Out of scope:

* account/panel UI, databases, HTTP, WireGuard/OpenVPN plumbing;
* a product catalog or price list — the token *is* the quota;
* per-hour pricing, proration, refunds, currency conversion;
* DST or more than one daily window per quota;
* strict single-node balance leases.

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

## 3. Quota (`order_opts` v1)

A quota is 16 bytes inside the voucher payload. `contract_id` **must** be
`1`. `muv` treats these bytes as opaque; `sheed-billing` gives them meaning.

| Byte(s) | Field | Encoding | Validation |
|---|---|---|---|
| 0 | `flags` | bit 0: kind (`0` quota, `1` roaming); bit 1: has schedule; bit 2: burnable; bits 3–7 reserved | reserved bits must be zero |
| 1 | `tz_offset_15m` | `i8` | `-48..=56` if a schedule is present; `0` otherwise |
| 2 | `days` | `u8` bitmask | bits 0–6 only, at least one bit; `0` otherwise |
| 3 | `start_slot` | `u8` | `0..=95`; `0` otherwise |
| 4 | `end_slot` | `u8` | `1..=96`; `0` otherwise |
| 5 | `device_limit` | `u8` | `0` = unlimited |
| 6–7 | `duration_h` | `u16` big-endian | `1..=8760` (one year) |
| 8–11 | `amount` | `u32` big-endian | quota: GiB, `>=1`; roaming: centi per GiB, `>=1` |
| 12 | `priority` | `u8` | `0` = highest |
| 13–15 | reserved | zero | must be zero |

Rules:

* If the schedule flag is clear, bytes 1–4 **must** be zero. Non-canonical
  encodings are rejected.
* `Quota::encode` validates before writing; `Quota::decode` validates
  after reading. A decoded quota re-encodes to exactly the same bytes.
* Quota is stored in **GiB**; `1 GiB = 2^30` bytes.
* Roaming is stored in **centi-units per GiB**.
* `product_id` is reporting metadata only. The master has no catalog and no
  price tag.

---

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

* Activation is **immediate**. There is no queue and no stacking delay.
* `activated_at = now`; `expires_at = activated_at + duration_h * 3600`.
* Validity is the half-open interval `[activated_at, expires_at)`.
* The quota may be activated outside its daily window; it becomes usable at
  the next window opening, and its calendar validity is already running. A
  quota whose validity ends before its next window opens is simply never
  usable; choosing a compatible duration/offset is the minter's job.
* A quota ends at the first of: validity end, quota exhaustion, or (for a
  roaming pass) inability to buy another byte from the balance.
* Activating a quota does not retroactively charge bytes; the caller must
  settle bytes up to `now` first.

---

## 6. Selection

A quota is **eligible** at `now` when all hold:

1. not burned and not exhausted;
2. `activated_at <= now < expires_at`;
3. if a schedule exists, the window is open;
4. `device_limit == 0` or `active_devices <= device_limit`;
5. quota: `remaining_bytes > 0`;
   roaming: `affordable_bytes(balance, rate, remainder) >= 1`.

Among eligible quotas, choose the minimum key:

```text
(priority, expires_at, activation_seq)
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
balance without rewriting the billing snapshot.

Conservation within one charge:

```text
sum(report.entries.bytes) + report.unconsumed == requested_bytes
sum(report.entries.centi) + balance_after == balance_before
```

---

## 8. Quota sizing

* `quota_bytes = amount_gb * 2^30`.
* A charge takes `min(requested, remaining)` bytes exactly; no rounding.
* At zero, the quota is marked exhausted and the engine spills.
* No per-hour or per-second pricing exists.

---

## 9. Roaming passes and balance

A roaming pass has **no own quota**. It drains the subscription's shared
balance at its rate.

* Balance unit: centi (1/100 unit).
* Rate unit: centi per GiB.
* State: `remainder_num` in `0..2^30`, carried across charges.

On charging `bytes`:

```text
numerator   = remainder_num + rate * bytes
cost        = floor(numerator / 2^30)
new_remainder_num = numerator mod 2^30
balance    -= cost
```

The largest affordable byte count is:

```text
max_take = floor(((balance + 1) * 2^30 - 1 - remainder_num) / rate)
affordable = min(max_take, u64::MAX)
```

with `affordable = 0` when `balance == 0` or `rate == 0`.

Rounding policy: `cost` is floored, so the last fractional centi is delivered
in the user's favor. A balance can over-deliver **less than one centi worth**
of bytes; the balance never goes negative. This policy is deliberate and
tested by `roaming_cost_is_exact_floor` and
`affordable_is_the_largest_purchase`.

A roaming pass ends at validity or when the balance cannot buy one more byte.
If the balance is credited later while the pass is still valid, it becomes
eligible again automatically at the next event.

The balance is credited externally (admin/panel). It cannot buy plans; plans
arrive only through vouchers.

---

## 10. Burn

* `burnable` is set by the minter. A non-burnable quota rejects `burn` with
  `NotBurnable`.
* Burning forfeits the remaining quota or balance-buying ability.
* Burning is immediate and re-selects the next quota.
* Burning an unknown, already-burned, or exhausted quota is a no-op
  (`Ok(false)`), not an error.
* Admin revocation is out of scope; `burn` is the user-facing operation.

---

## 11. Device limit

`device_limit` is the maximum concurrent device count for the quota.

* `0` means unlimited.
* Eligibility requires `active_devices <= device_limit`.
* `active_devices` is supplied by the caller (master/node aggregate); the
  billing core does not discover devices.
* Changing the count immediately re-evaluates selection.

---

## 12. Throttling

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

For a roaming pass, "remaining" is the balance converted to bytes at the pass
rate. Throttling is deliberately hysteretic-free and stateless.

---

## 13. Soft multi-node accounting

There is no strict lease. WireGuard on node A and OpenVPN on node B may both
serve the same subscription. The master ledger is authoritative; nodes keep a
soft estimate.

Snapshot delivered per node:

```rust
SoftSnapshot {
    remaining_bytes,    // per subscription, authoritative at `version`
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
  convergence delay, not by the whole balance.

The wire protocol that carries these snapshots and reports is specified in
[`control-protocol.md`](control-protocol.md).

On restart a node starts from the latest snapshot; its report sequence starts
at `acked_report_seq + 1`.

---

## 14. Redemption

### 14.1 Envelope (`muv`)

* Shared **512-bit** key (64 bytes), AES-256-SIV, deterministic, no nonce.
* 31-byte payload; 16-byte SIV tag; 47-byte ciphertext; exactly **64 Base62**
  characters (`0-9a-zA-Z`), zero-padded.
* Payload: `contract_id u8 | created_ts u32 | expiry_hr u16 | provider_id u16
  | product_id u16 | order_id u32 | order_opts [u8;16]`, all big-endian.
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

## 15. Invariants

The test suite enforces these:

1. **Selection minimality** — the selected quota has the minimum
   `(priority, expires_at, activation_seq)` among eligible quotas.
2. **Canonical active** — after an event/charge, `active` is eligible or
   `None`; never a burned/exhausted/expired quota.
3. **Byte conservation** — `charged + unconsumed == requested`; quota
   `remaining + charged == initial`.
4. **Balance conservation** — `balance_after + cost == balance_before` and the
   balance never goes negative.
5. **No overcharge** — a quota never charges more than its allowance; a roaming
   pass never charges more than the balance can pay.
6. **No double redemption** — one winner per `(provider_id, order_id)`; a
   rejected token never inserts.
7. **Clock monotonicity** — `now` may not go backwards; the caller gets
   `ClockWentBackwards`.
8. **Schedule exactness** — `next_transition` is verified against a 15-minute
   slot oracle; adjacent open days do not generate phantom transitions.
9. **Canonical encoding** — a decoded quota re-encodes byte-for-byte.
10. **Master never overcharges** — a report larger than the ledger charges the
    remainder and reports the excess as `unconsumed`.
11. **Soft estimate safety** — acknowledged reports are not subtracted twice;
    a higher local sequence is never reused after an ack.

---

## 16. Error and clock policy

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

## 17. Test matrix

| Area | Tests |
|---|---|
| Token envelope, base62, SIV vector | `crates/muv/src/lib.rs`, `crates/muv/tests/properties.rs` |
| Quota encoding/validation | `crates/sheed-billing/src/quota.rs`, `tests/properties.rs` |
| Schedule boundaries, wrap, offsets, adjacent days | `src/time.rs`, `tests/schedule.rs`, `tests/properties.rs` |
| Priority/expiry/sequence selection | `src/state.rs`, `tests/selection.rs`, `tests/properties.rs` |
| Quota spill and conservation | `src/state.rs`, `tests/consumption.rs`, `tests/properties.rs` |
| Roaming arithmetic and balance | `src/state.rs`, `tests/consumption.rs`, `tests/properties.rs` |
| Burn and device limits | `src/state.rs`, `tests/selection.rs` |
| Redemption/replay/concurrency | `src/redemption.rs`, `tests/redemption_flow.rs`, `tests/properties.rs` |
| Throttle tiers | `src/throttle.rs`, `tests/soft_accounting.rs` |
| Soft multi-node accounting | `src/node.rs`, `tests/soft_accounting.rs` |

CI runs `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D
warnings`, and `cargo test --workspace --all-targets`.

---

## 18. Versioning

* `contract_id = 1` is frozen. Any change to the `order_opts` layout or
  semantics requires a new `contract_id`.
* Durable state uses `SubscriptionSnapshot` schema version 1; see
  [`persistence.md`](persistence.md).
* Reserved bits/bytes must stay zero in v1. They are rejected, not ignored.
* Old tokens remain redeemable only while their contract version is
  implemented. The current implementation supports contract 1 only.
* `priority` is assigned by the minter; the master never invents a priority.
