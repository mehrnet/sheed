// Public subscription page.
//
// End users see packages, per-package quota rings, and one section per
// protocol. Each endpoint is its own config file; the inbound/outbound
// plumbing stays in the panel.
import {
  createEffect,
  createResource,
  createSignal,
  For,
  onCleanup,
  onMount,
  Show,
} from "solid-js";
import qrcode from "qrcode-generator";
import type {
  SubscriptionEndpoint,
  SubscriptionPackageView,
  SubscriptionProfile,
  SubscriptionProfileOption,
  SubscriptionView,
} from "../types";
import { BrandMark } from "../components/BrandMark";
import { Icon } from "../components/Icon";
import { IconSprite } from "../components/IconSprite";
import { copyText } from "../clipboard";

type Viewer =
  | { kind: "url" }
  | { kind: "profile"; label: string; url: string; filename: string };

interface EndpointCard {
  profile: SubscriptionProfile;
  endpoint: SubscriptionEndpoint;
  index: number;
  base: string;
}

interface ConfigRow extends EndpointCard {
  option: SubscriptionProfileOption;
}

interface ProtocolSection {
  protocol: string;
  rows: ConfigRow[];
}

const SUPERSCRIPTS = "⁰¹²³⁴⁵⁶⁷⁸⁹";
const PROTOCOL_ORDER = ["amneziawg", "wireguard", "openvpn"];
const RING_RADIUS = 52;
const RING_CIRCUMFERENCE = 2 * Math.PI * RING_RADIUS;

function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  let value = bytes;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit += 1;
  }
  return `${value.toFixed(value >= 10 || unit === 0 ? 0 : 2)} ${units[unit]}`;
}

function formatDate(seconds: number | null): string {
  if (!seconds) return "No expiry";
  return new Date(seconds * 1000).toLocaleDateString(undefined, {
    year: "numeric",
    month: "short",
    day: "numeric",
  });
}

function protocolLabel(protocol: string): string {
  switch (protocol) {
    case "wireguard":
      return "WireGuard";
    case "amneziawg":
      return "AmneziaWG";
    case "openvpn":
      return "OpenVPN";
    case "vless":
      return "VLESS";
    case "l2tp":
      return "L2TP";
    case "mtproto":
      return "MTProto";
    default:
      return protocol;
  }
}

function packageDuration(pkg: SubscriptionPackageView): string {
  return pkg.duration_h ? `${pkg.duration_h}h` : "No expiry";
}

function packageDevices(pkg: SubscriptionPackageView): string {
  return pkg.device_limit ? `${pkg.device_limit} devices` : "Unlimited devices";
}

function packageStatus(pkg: SubscriptionPackageView): {
  label: string;
  tone: string;
} {
  if (pkg.revoked) return { label: "revoked", tone: "bad" };
  if (pkg.burned) return { label: "burned", tone: "bad" };
  if (pkg.exhausted) return { label: "exhausted", tone: "bad" };
  if (pkg.expired) return { label: "expired", tone: "bad" };
  if (pkg.active) return { label: "active", tone: "ok" };
  return { label: "queued", tone: "" };
}

function packageTotal(pkg: SubscriptionPackageView): number {
  return pkg.total_bytes ?? 0;
}

// Bytes the user can still spend. A revoked, burned, or expired package keeps
// its historical usage but contributes nothing to the remaining balance.
function packageRemaining(pkg: SubscriptionPackageView): number {
  if (pkg.revoked || pkg.burned || pkg.expired) return 0;
  return Math.min(pkg.remaining_bytes ?? 0, packageTotal(pkg));
}

function percent(remaining: number, total: number): number {
  if (total <= 0) return 100;
  return Math.min(100, Math.max(0, (remaining / total) * 100));
}

function countryFlag(code: string | null): string {
  if (!code || !/^[A-Za-z]{2}$/.test(code)) return "";
  return String.fromCodePoint(
    ...[...code.toUpperCase()].map((char) => 0x1f1e6 + char.charCodeAt(0) - 65),
  );
}

function superscript(value: number): string {
  return String(value)
    .split("")
    .map((digit) => SUPERSCRIPTS[Number(digit)] ?? digit)
    .join("");
}

function slug(value: string): string {
  return (
    value
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, "-")
      .replace(/^-+|-+$/g, "") || "profile"
  );
}

function profileBase(profile: SubscriptionProfile): string {
  return (
    profile.country_name ??
    profile.display_name?.split("·")[0]?.trim() ??
    profile.name
  ).trim();
}

function profileDetail(profile: SubscriptionProfile): string {
  const display = profile.display_name;
  if (!display) return "";
  const parts = display.split("·");
  return parts.length > 1 ? parts.slice(1).join("·").trim() : "";
}

function configFilename(
  profile: SubscriptionProfile,
  index: number,
  option: SubscriptionProfileOption,
): string {
  const openvpn = option.protocol === "openvpn";
  const kind = openvpn ? "openvpn" : "wireguard";
  const ext = openvpn ? "ovpn" : "conf";
  return `${slug(profileBase(profile))}-${index}-${kind}.${ext}`;
}

function downloadText(text: string, filename: string) {
  const blob = new Blob([text], { type: "text/plain;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  anchor.click();
  URL.revokeObjectURL(url);
}

function QuotaRing(props: {
  total: number;
  remaining: number;
  gradientId: string;
  center: string;
  caption: string;
  size?: "lg" | "sm";
}) {
  const ratio = () => percent(props.remaining, props.total);
  return (
    <div class={`quota-ring-wrap ${props.size === "sm" ? "sm" : ""}`}>
      <svg
        class="quota-ring"
        viewBox="0 0 120 120"
        role="img"
        aria-label="Remaining quota"
      >
        <defs>
          <linearGradient
            id={props.gradientId}
            x1="0%"
            y1="0%"
            x2="100%"
            y2="100%"
          >
            <stop offset="0%" stop-color="#4f46e5" />
            <stop offset="100%" stop-color="#e879f9" />
          </linearGradient>
        </defs>
        <circle
          class="quota-ring-track"
          cx="60"
          cy="60"
          r={RING_RADIUS}
        />
        <circle
          class="quota-ring-value"
          cx="60"
          cy="60"
          r={RING_RADIUS}
          stroke={`url(#${props.gradientId})`}
          stroke-dasharray={`${RING_CIRCUMFERENCE}`}
          stroke-dashoffset={`${RING_CIRCUMFERENCE * (1 - ratio() / 100)}`}
        />
      </svg>
      <div class="quota-ring-center">
        <span class="quota-ring-value-text">{props.center}</span>
        <span class="muted small">{props.caption}</span>
      </div>
    </div>
  );
}

export function SubscriptionPage(props: { grantId: string; token: string }) {
  const [data] = createResource(async () => {
    const response = await fetch(
      `/sub/${encodeURIComponent(props.grantId)}/${encodeURIComponent(props.token)}?format=json`,
      { headers: { Accept: "application/json" } },
    );
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    return (await response.json()) as SubscriptionView;
  });

  onMount(() => {
    document.title = "sheed · subscription";
  });

  const [viewer, setViewer] = createSignal<Viewer | null>(null);
  const [config, setConfig] = createSignal<string | null>(null);
  const [configLoading, setConfigLoading] = createSignal(false);
  const [configError, setConfigError] = createSignal<string | null>(null);
  const [qrSvg, setQrSvg] = createSignal<string | null>(null);
  const [qrError, setQrError] = createSignal<string | null>(null);

  const endpointCards = (): EndpointCard[] => {
    const counters = new Map<string, number>();
    const cards: EndpointCard[] = [];
    for (const profile of data()?.profiles ?? []) {
      const base = profileBase(profile);
      for (const endpoint of profile.endpoints) {
        const index = (counters.get(base) ?? 0) + 1;
        counters.set(base, index);
        cards.push({ profile, endpoint, index, base });
      }
    }
    return cards;
  };

  // One section per protocol; inside a section each endpoint is one row with
  // its own Download and View/QR actions.
  const protocolSections = (): ProtocolSection[] => {
    const sections = new Map<string, ConfigRow[]>();
    for (const card of endpointCards()) {
      for (const option of card.endpoint.options) {
        const rows = sections.get(option.protocol) ?? [];
        rows.push({ ...card, option });
        sections.set(option.protocol, rows);
      }
    }
    const order = (protocol: string) => {
      const index = PROTOCOL_ORDER.indexOf(protocol);
      return index === -1 ? PROTOCOL_ORDER.length : index;
    };
    return [...sections.entries()]
      .sort(([left], [right]) => order(left) - order(right) || left.localeCompare(right))
      .map(([protocol, rows]) => ({ protocol, rows }));
  };

  const viewerTitle = () => {
    const current = viewer();
    if (!current) return "";
    return current.kind === "url" ? "Subscription URL" : current.label;
  };

  const viewerFilename = () => {
    const current = viewer();
    return current?.kind === "profile" ? current.filename : "sheed.conf";
  };

  function makeQr(text: string) {
    try {
      const qr = qrcode(0, "L");
      qr.addData(text);
      qr.make();
      setQrSvg(qr.createSvgTag({ cellSize: 4, margin: 2, scalable: true }));
    } catch {
      setQrError(
        "This profile is too large for a QR code. Use the download button instead.",
      );
    }
  }

  async function openProfile(row: ConfigRow) {
    setViewer({
      kind: "profile",
      label: `${row.base}${superscript(row.index)} · ${protocolLabel(row.option.protocol)}`,
      url: row.option.url,
      filename: configFilename(row.profile, row.index, row.option),
    });
    setConfig(null);
    setConfigError(null);
    setQrSvg(null);
    setQrError(null);
    setConfigLoading(true);
    let text: string;
    try {
      const response = await fetch(row.option.url);
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      text = await response.text();
      setConfig(text);
    } catch (error) {
      setConfigError(error instanceof Error ? error.message : String(error));
      setConfigLoading(false);
      return;
    } finally {
      setConfigLoading(false);
    }
    makeQr(text);
  }

  function openUrl() {
    const view = data();
    if (!view) return;
    setViewer({ kind: "url" });
    setConfig(null);
    setConfigError(null);
    setQrSvg(null);
    setQrError(null);
    makeQr(`${window.location.origin}${view.subscription_url}`);
  }

  createEffect(() => {
    if (!viewer()) return;
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") setViewer(null);
    };
    window.addEventListener("keydown", onKey);
    onCleanup(() => window.removeEventListener("keydown", onKey));
  });

  const copyUrl = () => {
    const view = data();
    if (view) void copyText(`${window.location.origin}${view.subscription_url}`);
  };

  return (
    <div class="sub-page">
      <IconSprite />
      <header class="sub-header">
        <div class="sub-brand">
          <span class="brand-mark">
            <BrandMark />
          </span>
          <span class="brand-name">sheed</span>
        </div>
        <a class="sub-header-link" href="/">
          Panel
        </a>
      </header>

      <Show
        when={data()}
        fallback={
          <main class="sub-main">
            <div class="card">
              <Show
                when={data.error}
                fallback={<p class="muted">Loading subscription…</p>}
              >
                {(error) => (
                  <p class="muted">
                    Could not load this subscription ({String(error())}). Check
                    that the link is complete and still active.
                  </p>
                )}
              </Show>
            </div>
          </main>
        }
      >
        {(view) => (
          <main class="sub-main">
            <section class="card sub-hero">
              <div>
                <p class="sub-eyebrow">Subscription</p>
                <h1 class="sub-title">
                  {view().name ?? `Subscription #${view().subscription_id}`}
                </h1>
                <p class="muted small mono">{view().grant_id}</p>
                <div class="sub-actions">
                  <button type="button" class="sub-action" onClick={copyUrl}>
                    <Icon name="copy" size={15} /> Copy link
                  </button>
                </div>
              </div>
              <div class="sub-quota">
                <QuotaRing
                  total={view().quota.total_bytes}
                  remaining={view().quota.remaining_bytes}
                  gradientId="quota-gradient"
                  center={
                    view().quota.total_bytes > 0
                      ? formatBytes(view().quota.remaining_bytes)
                      : "Unlimited"
                  }
                  caption="remaining"
                />
                <Show when={view().quota.total_bytes > 0}>
                  <p class="muted small">
                    {formatBytes(view().quota.used_bytes)} used of{" "}
                    {formatBytes(view().quota.total_bytes)}
                  </p>
                </Show>
                <p class="muted small">
                  Expires {formatDate(view().quota.expires_at)}
                </p>
              </div>
            </section>

            <section class="card">
              <div class="card-head">
                <div>
                  <h2>Packages</h2>
                  <p class="muted small">
                    Each package has its own quota and expiry.
                  </p>
                </div>
                <span class="sub-count">{view().packages.length}</span>
              </div>
              <div class="sub-list">
                <For each={view().packages}>
                  {(pkg) => {
                    const status = packageStatus(pkg);
                    return (
                      <article class="sub-item sub-package">
                        <div class="sub-package-body">
                          <div class="sub-item-head">
                            <strong>{pkg.name ?? pkg.package_id}</strong>
                            <span class={`sub-badge ${status.tone}`}>
                              {status.label}
                            </span>
                          </div>
                          <Show when={pkg.description}>
                            <p class="muted small">{pkg.description}</p>
                          </Show>
                          <div class="sub-meta">
                            <Show when={packageTotal(pkg) > 0}>
                              <span>
                                {formatBytes(packageTotal(pkg) - packageRemaining(pkg))}{" "}
                                used of {formatBytes(packageTotal(pkg))}
                              </span>
                            </Show>
                            <span>{packageDuration(pkg)}</span>
                            <span>{packageDevices(pkg)}</span>
                            <Show when={pkg.expires_at}>
                              <span>Expires {formatDate(pkg.expires_at)}</span>
                            </Show>
                          </div>
                        </div>
                        <Show when={packageTotal(pkg) > 0}>
                          <QuotaRing
                            total={packageTotal(pkg)}
                            remaining={packageRemaining(pkg)}
                            size="sm"
                            gradientId={`quota-gradient-${pkg.grant_id}`}
                            center={`${Math.round(
                              percent(packageRemaining(pkg), packageTotal(pkg)),
                            )}%`}
                            caption="remaining"
                          />
                        </Show>
                      </article>
                    );
                  }}
                </For>
                <Show when={view().packages.length === 0}>
                  <p class="muted small">No packages attached.</p>
                </Show>
              </div>
            </section>

            <For each={protocolSections()}>
              {(section) => (
                <section class="card">
                  <div class="card-head">
                    <div>
                      <h2>{protocolLabel(section.protocol)}</h2>
                      <p class="muted small">
                        One config file per location. Pick the one closest to
                        you.
                      </p>
                    </div>
                    <span class="sub-count">{section.rows.length}</span>
                  </div>
                  <div class="sub-list">
                    <For each={section.rows}>
                      {(row) => (
                        <div class="sub-config-row">
                          <div class="sub-config-name">
                            <strong>
                              <Show when={countryFlag(row.profile.country)}>
                                {countryFlag(row.profile.country)}{" "}
                              </Show>
                              {row.base}
                              {superscript(row.index)}
                            </strong>
                            <Show when={profileDetail(row.profile)}>
                              <span class="muted small">
                                {profileDetail(row.profile)}
                              </span>
                            </Show>
                          </div>
                          <div class="sub-config-actions">
                            <a
                              class="sub-action"
                              href={row.option.url}
                              download={configFilename(
                                row.profile,
                                row.index,
                                row.option,
                              )}
                            >
                              <Icon name="download" size={15} /> Download
                            </a>
                            <button
                              type="button"
                              class="sub-action"
                              onClick={() => void openProfile(row)}
                            >
                              <Icon name="eye" size={15} /> View / QR
                            </button>
                          </div>
                        </div>
                      )}
                    </For>
                  </div>
                </section>
              )}
            </For>

            <Show when={protocolSections().length === 0}>
              <section class="card">
                <div class="card-head">
                  <div>
                    <h2>Configs</h2>
                    <p class="muted small">No configs available yet.</p>
                  </div>
                </div>
              </section>
            </Show>

            <section class="card">
              <div class="card-head">
                <div>
                  <h2>Subscription URL</h2>
                  <p class="muted small">
                    Use this URL in your client or share it with your devices.
                  </p>
                </div>
              </div>
              <div class="sub-url">
                <code class="mono">
                  {window.location.origin}
                  {view().subscription_url}
                </code>
                <button type="button" class="sub-action" onClick={copyUrl}>
                  <Icon name="copy" size={15} /> Copy
                </button>
                <button type="button" class="sub-action" onClick={openUrl}>
                  <Icon name="eye" size={15} /> QR
                </button>
              </div>
              <div class="sub-actions">
                <a class="sub-action" href={view().links}>
                  <Icon name="link" size={15} /> v2rayNG links
                </a>
              </div>
            </section>
          </main>
        )}
      </Show>

      <Show when={viewer()}>
        <div
          class="sub-modal-backdrop"
          role="presentation"
          onClick={() => setViewer(null)}
        >
          <div
            class="sub-modal"
            role="dialog"
            aria-modal="true"
            aria-label={viewerTitle()}
            onClick={(event) => event.stopPropagation()}
          >
            <header class="sub-modal-head">
              <div>
                <h2>{viewerTitle()}</h2>
                <p class="muted small">
                  {viewer()?.kind === "url"
                    ? "Scan this to import the subscription on a device."
                    : "Scan this with the app, or use the text below."}
                </p>
              </div>
              <button
                type="button"
                class="sub-action"
                onClick={() => setViewer(null)}
              >
                <Icon name="x" size={15} /> Close
              </button>
            </header>
            <Show when={configLoading()}>
              <p class="muted small">Loading profile…</p>
            </Show>
            <Show when={configError()}>
              {(error) => (
                <p class="muted small">Could not load the profile: {error()}</p>
              )}
            </Show>
            <Show when={qrSvg()}>
              {(svg) => <div class="sub-qr" innerHTML={svg()} />}
            </Show>
            <Show when={!qrSvg() && qrError()}>
              {(error) => <p class="muted small">{error()}</p>}
            </Show>
            <Show when={viewer()?.kind === "url"}>
              <div class="sub-url">
                <code class="mono">
                  {window.location.origin}
                  {data()?.subscription_url}
                </code>
                <button
                  type="button"
                  class="sub-action"
                  onClick={() =>
                    void copyText(
                      `${window.location.origin}${data()?.subscription_url ?? ""}`,
                    )
                  }
                >
                  <Icon name="copy" size={15} /> Copy
                </button>
              </div>
            </Show>
            <Show when={config()}>
              {(text) => (
                <>
                  <pre class="sub-config">{text()}</pre>
                  <div class="sub-actions">
                    <button
                      type="button"
                      class="sub-action"
                      onClick={() => void copyText(text())}
                    >
                      <Icon name="copy" size={15} /> Copy
                    </button>
                    <button
                      type="button"
                      class="sub-action"
                      onClick={() => downloadText(text(), viewerFilename())}
                    >
                      <Icon name="download" size={15} /> Download
                    </button>
                  </div>
                </>
              )}
            </Show>
          </div>
        </div>
      </Show>

      <footer class="sub-footer muted small">
        Powered by sheed · quota is updated as your devices report usage.
      </footer>
    </div>
  );
}
