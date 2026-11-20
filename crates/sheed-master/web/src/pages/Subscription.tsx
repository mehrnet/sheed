// Public subscription page.
//
// A subscription can hold several packages (for example economy and VIP) with
// completely different quotas, locations, and protocols. Each package gets its
// own card, one unified quota ring, its own link, and its own config sections.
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
  SubscriptionGrantView,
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
  | { kind: "url"; package: SubscriptionPackageView }
  | { kind: "profile"; label: string; url: string; filename: string }
  | { kind: "details"; package: SubscriptionPackageView };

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
  if (pkg.expired) return { label: "expired", tone: "bad" };
  if (pkg.exhausted) return { label: "exhausted", tone: "bad" };
  if (pkg.active) return { label: "active", tone: "ok" };
  return { label: "queued", tone: "" };
}

function grantStatus(grant: SubscriptionGrantView): {
  label: string;
  tone: string;
} {
  if (grant.revoked) return { label: "revoked", tone: "bad" };
  if (grant.burned) return { label: "burned", tone: "bad" };
  if (grant.expired) return { label: "expired", tone: "bad" };
  if (grant.exhausted) return { label: "exhausted", tone: "bad" };
  if (grant.active) return { label: "active", tone: "ok" };
  return { label: "queued", tone: "" };
}

function packageQuotaLabel(pkg: SubscriptionPackageView): string | null {
  if (pkg.total_bytes > 0) return null;
  if (pkg.revoked) return "Revoked";
  if (pkg.burned) return "Burned";
  return "Access only";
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
        <circle class="quota-ring-track" cx="60" cy="60" r={RING_RADIUS} />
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
  const requestedPackage = new URLSearchParams(window.location.search).get(
    "package",
  );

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

  const packages = (): SubscriptionPackageView[] => {
    const all = data()?.packages ?? [];
    if (!requestedPackage) return all;
    return all.filter((pkg) => pkg.package_id === requestedPackage);
  };

  const endpointCards = (pkg: SubscriptionPackageView): EndpointCard[] => {
    const counters = new Map<string, number>();
    const cards: EndpointCard[] = [];
    for (const profile of pkg.profiles) {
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
  const protocolSections = (pkg: SubscriptionPackageView): ProtocolSection[] => {
    const sections = new Map<string, ConfigRow[]>();
    for (const card of endpointCards(pkg)) {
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
      .sort(
        ([left], [right]) => order(left) - order(right) || left.localeCompare(right),
      )
      .map(([protocol, rows]) => ({ protocol, rows }));
  };

  const detailsPackage = () => {
    const current = viewer();
    return current?.kind === "details" ? current.package : null;
  };

  const urlPackage = () => {
    const current = viewer();
    return current?.kind === "url" ? current.package : null;
  };

  const viewerTitle = () => {
    const current = viewer();
    if (!current) return "";
    if (current.kind === "url") return "Package link";
    if (current.kind === "details") {
      return `${current.package.name ?? current.package.package_id} details`;
    }
    return current.label;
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

  function openPackageUrl(pkg: SubscriptionPackageView) {
    setViewer({ kind: "url", package: pkg });
    setConfig(null);
    setConfigError(null);
    setQrSvg(null);
    setQrError(null);
    makeQr(packageShareUrl(pkg));
  }

  function openDetails(pkg: SubscriptionPackageView) {
    setViewer({ kind: "details", package: pkg });
    setConfig(null);
    setConfigError(null);
    setQrSvg(null);
    setQrError(null);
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

  // A package's shareable link is the client subscription (base64 links) when
  // the package has link-compatible inbounds; otherwise it is the package page.
  // `pkg.links` is a query string, so resolve it against the current page.
  const packageShareUrl = (pkg: SubscriptionPackageView) =>
    pkg.has_links
      ? new URL(pkg.links, window.location.href).href
      : `${window.location.origin}${pkg.subscription_url}`;

  const copyPackageUrl = (pkg: SubscriptionPackageView) => {
    void copyText(packageShareUrl(pkg));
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
                    <Icon name="copy" size={15} /> Copy page link
                  </button>
                </div>
              </div>
            </section>

            <For each={packages()}>
              {(pkg) => {
                const status = packageStatus(pkg);
                const quotaLabel = packageQuotaLabel(pkg);
                return (
                  <section class="card sub-package-card">
                    <div class="sub-package-head">
                      <div class="sub-package-title">
                        <p class="sub-eyebrow">Package</p>
                        <h2>{pkg.name ?? pkg.package_id}</h2>
                        <Show when={pkg.description}>
                          <p class="muted small">{pkg.description}</p>
                        </Show>
                        <div class="sub-meta">
                          <Show
                            when={pkg.total_bytes > 0}
                            fallback={
                              <span>{quotaLabel ?? "No byte quota"}</span>
                            }
                          >
                            <span>
                              {formatBytes(pkg.used_bytes)} used of{" "}
                              {formatBytes(pkg.total_bytes)}
                            </span>
                            <span>
                              {formatBytes(pkg.remaining_bytes)} remaining
                            </span>
                          </Show>
                          <span>{packageDuration(pkg)}</span>
                          <span>{packageDevices(pkg)}</span>
                          <Show when={pkg.expires_at}>
                            <span>Expires {formatDate(pkg.expires_at)}</span>
                          </Show>
                        </div>
                        <div class="sub-actions">
                          <button
                            type="button"
                            class="sub-action"
                            onClick={() => openDetails(pkg)}
                          >
                            <Icon name="eye" size={15} /> Details
                          </button>
                          <button
                            type="button"
                            class="sub-action"
                            onClick={() => copyPackageUrl(pkg)}
                          >
                            <Icon name="copy" size={15} />{" "}
                            {pkg.has_links ? "Copy v2ray link" : "Copy page link"}
                          </button>
                          <button
                            type="button"
                            class="sub-action"
                            onClick={() => openPackageUrl(pkg)}
                          >
                            <Icon name="eye" size={15} /> QR
                          </button>
                          <Show when={pkg.has_links}>
                            <a class="sub-action" href={pkg.links}>
                              <Icon name="link" size={15} /> v2rayNG links
                            </a>
                          </Show>
                        </div>
                      </div>
                      <div class="sub-package-quota">
                        <Show
                          when={pkg.total_bytes > 0}
                          fallback={
                            <span class={`sub-badge ${status.tone}`}>
                              {status.label}
                            </span>
                          }
                        >
                          <QuotaRing
                            total={pkg.total_bytes}
                            remaining={pkg.remaining_bytes}
                            gradientId={`quota-gradient-${pkg.package_id}`}
                            center={`${Math.round(
                              percent(pkg.remaining_bytes, pkg.total_bytes),
                            )}%`}
                            caption="remaining"
                          />
                          <span class={`sub-badge ${status.tone}`}>
                            {status.label}
                          </span>
                        </Show>
                      </div>
                    </div>

                    <Show
                      when={protocolSections(pkg).length > 0}
                      fallback={
                        <p class="muted small">
                          No configs available for this package yet.
                        </p>
                      }
                    >
                      <For each={protocolSections(pkg)}>
                        {(section) => (
                          <div class="sub-protocol">
                            <div class="sub-protocol-head">
                              <h3>{protocolLabel(section.protocol)}</h3>
                              <span class="sub-count">
                                {section.rows.length}
                              </span>
                            </div>
                            <div class="sub-list">
                              <For each={section.rows}>
                                {(row) => (
                                  <div class="sub-config-row">
                                    <div class="sub-config-name">
                                      <strong>
                                        <Show
                                          when={countryFlag(row.profile.country)}
                                        >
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
                                        <Icon name="download" size={15} />{" "}
                                        Download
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
                          </div>
                        )}
                      </For>
                    </Show>
                  </section>
                );
              }}
            </For>

            <Show when={packages().length === 0}>
              <section class="card">
                <p class="muted">
                  {requestedPackage
                    ? "This package is not available on this subscription."
                    : "No packages are attached to this subscription."}
                </p>
              </section>
            </Show>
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
                    ? "Scan this with your client, or copy the link."
                    : viewer()?.kind === "details"
                      ? "Every quota attached to this package."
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

            <Show when={detailsPackage()}>
              {(pkg) => (
                <div class="sub-list">
                  <For each={pkg().grants}>
                    {(grant) => {
                      const status = grantStatus(grant);
                      return (
                        <article class="sub-item">
                          <div class="sub-item-head">
                            <strong class="mono">{grant.grant_id}</strong>
                            <span class={`sub-badge ${status.tone}`}>
                              {status.label}
                            </span>
                          </div>
                          <div class="sub-meta">
                            <Show
                              when={grant.total_bytes !== null}
                              fallback={<span>Access only</span>}
                            >
                              <span>
                                {formatBytes(grant.used_bytes ?? 0)} used of{" "}
                                {formatBytes(grant.total_bytes ?? 0)}
                              </span>
                              <span>
                                {formatBytes(grant.remaining_bytes ?? 0)}{" "}
                                remaining
                              </span>
                            </Show>
                            <span>
                              Expires {formatDate(grant.expires_at)}
                            </span>
                            <span>
                              Created {formatDate(grant.created_at)}
                            </span>
                          </div>
                        </article>
                      );
                    }}
                  </For>
                </div>
              )}
            </Show>

            <Show when={urlPackage()}>
              {(pkg) => (
                <div class="sub-url">
                  <code class="mono">{packageShareUrl(pkg())}</code>
                  <button
                    type="button"
                    class="sub-action"
                    onClick={() => copyPackageUrl(pkg())}
                  >
                    <Icon name="copy" size={15} /> Copy
                  </button>
                </div>
              )}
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
