// Public subscription page.
//
// This is intentionally a standalone SolidJS page (not part of the admin
// shell) so it can be restyled or restructured without touching the panel.
// The data comes from `/sub/<grant>/<token>?format=json`; the page is served
// for the same URL when the browser sends `Accept: text/html`.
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
  SubscriptionInboundView,
  SubscriptionPackageView,
  SubscriptionView,
} from "../types";
import { BrandMark } from "../components/BrandMark";
import { Icon } from "../components/Icon";
import { IconSprite } from "../components/IconSprite";
import { copyText } from "../clipboard";

type ViewerKind = "wireguard" | "openvpn" | "url";

function downloadText(text: string, filename: string) {
  const blob = new Blob([text], { type: "text/plain;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  anchor.click();
  URL.revokeObjectURL(url);
}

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

function packageQuota(pkg: SubscriptionPackageView): string {
  return pkg.quota_gb ? `${pkg.quota_gb} GiB` : "Access only";
}

function packageDuration(pkg: SubscriptionPackageView): string {
  return pkg.duration_h ? `${pkg.duration_h}h` : "No expiry";
}

function packageDevices(pkg: SubscriptionPackageView): string {
  return pkg.device_limit ? `${pkg.device_limit} devices` : "Unlimited devices";
}

function InboundRow(props: { inbound: SubscriptionInboundView }) {
  return (
    <article class="sub-item">
      <div class="sub-item-head">
        <strong>{props.inbound.name}</strong>
        <span class="sub-badge">{protocolLabel(props.inbound.protocol)}</span>
      </div>
      <div class="sub-chips">
        <For each={props.inbound.nodes}>
          {(node) => <span class="chip mono">{node.address}</span>}
        </For>
        <Show when={props.inbound.nodes.length === 0}>
          <span class="muted small">No endpoint advertised yet.</span>
        </Show>
      </div>
    </article>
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

  const [viewer, setViewer] = createSignal<ViewerKind | null>(null);
  const [config, setConfig] = createSignal<string | null>(null);
  const [configLoading, setConfigLoading] = createSignal(false);
  const [configError, setConfigError] = createSignal<string | null>(null);
  const [qrSvg, setQrSvg] = createSignal<string | null>(null);
  const [qrError, setQrError] = createSignal<string | null>(null);
  const [node, setNode] = createSignal("");

  const nodeOptions = () => {
    const seen = new Set<string>();
    const options: Array<{ id: string; address: string }> = [];
    for (const inbound of data()?.inbounds ?? []) {
      for (const endpoint of inbound.nodes) {
        if (seen.has(endpoint.id)) continue;
        seen.add(endpoint.id);
        options.push(endpoint);
      }
    }
    return options;
  };

  const profileUrl = (kind: "wireguard" | "openvpn") => {
    const base = data()?.profiles[kind] ?? "";
    const selected = node();
    return selected ? `${base}&node=${encodeURIComponent(selected)}` : base;
  };

  const viewerTitle = () => {
    switch (viewer()) {
      case "wireguard":
        return "WireGuard / AmneziaWG profile";
      case "openvpn":
        return "OpenVPN profile";
      case "url":
        return "Subscription URL";
      default:
        return "";
    }
  };

  const viewerFilename = () => (viewer() === "openvpn" ? "sheed.ovpn" : "sheed.conf");

  async function openViewer(kind: ViewerKind) {
    const view = data();
    if (!view) return;
    setViewer(kind);
    setConfig(null);
    setConfigError(null);
    setQrSvg(null);
    setQrError(null);
    let text: string;
    if (kind === "url") {
      text = `${window.location.origin}${view.subscription_url}`;
    } else {
      setConfigLoading(true);
      try {
        const response = await fetch(
          kind === "wireguard" ? profileUrl("wireguard") : profileUrl("openvpn"),
        );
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
    }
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

  createEffect(() => {
    if (!viewer()) return;
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") setViewer(null);
    };
    window.addEventListener("keydown", onKey);
    onCleanup(() => window.removeEventListener("keydown", onKey));
  });

  const quotaPercent = () => {
    const quota = data()?.quota;
    if (!quota || quota.total_bytes <= 0) return 0;
    return Math.min(100, Math.max(0, (quota.used_bytes / quota.total_bytes) * 100));
  };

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
                  <a
                    class="sub-action"
                    href={profileUrl("wireguard")}
                    download="sheed.conf"
                  >
                    <Icon name="download" size={15} /> WireGuard / AmneziaWG
                  </a>
                  <a
                    class="sub-action"
                    href={profileUrl("openvpn")}
                    download="sheed.ovpn"
                  >
                    <Icon name="download" size={15} /> OpenVPN
                  </a>
                  <button type="button" class="sub-action" onClick={copyUrl}>
                    <Icon name="copy" size={15} /> Copy link
                  </button>
                </div>
              </div>
              <div class="sub-quota">
                <p class="sub-eyebrow">Remaining</p>
                <p class="sub-quota-value">
                  {view().quota.total_bytes > 0
                    ? formatBytes(view().quota.remaining_bytes)
                    : "Unlimited"}
                </p>
                <Show when={view().quota.total_bytes > 0}>
                  <div
                    class="sub-bar"
                    role="progressbar"
                    aria-valuenow={quotaPercent()}
                    aria-valuemin={0}
                    aria-valuemax={100}
                  >
                    <span style={{ width: `${quotaPercent()}%` }} />
                  </div>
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

            <section class="sub-grid">
              <div class="card">
                <div class="card-head">
                  <div>
                    <h2>Packages</h2>
                    <p class="muted small">Access currently attached to you.</p>
                  </div>
                  <span class="sub-count">{view().packages.length}</span>
                </div>
                <div class="sub-list">
                  <For each={view().packages}>
                    {(pkg) => (
                      <article class="sub-item">
                        <div class="sub-item-head">
                          <strong>{pkg.name ?? pkg.package_id}</strong>
                          <span
                            class={`sub-badge ${pkg.revoked ? "bad" : "ok"}`}
                          >
                            {pkg.revoked ? "revoked" : "active"}
                          </span>
                        </div>
                        <Show when={pkg.description}>
                          <p class="muted small">{pkg.description}</p>
                        </Show>
                        <div class="sub-meta">
                          <span>{packageQuota(pkg)}</span>
                          <span>{packageDuration(pkg)}</span>
                          <span>{packageDevices(pkg)}</span>
                        </div>
                      </article>
                    )}
                  </For>
                  <Show when={view().packages.length === 0}>
                    <p class="muted small">No packages attached.</p>
                  </Show>
                </div>
              </div>

              <div class="card">
                <div class="card-head">
                  <div>
                    <h2>Inbounds</h2>
                    <p class="muted small">
                      Protocols and endpoints available to you.
                    </p>
                  </div>
                  <span class="sub-count">{view().inbounds.length}</span>
                </div>
                <div class="sub-list">
                  <For each={view().inbounds}>
                    {(inbound) => <InboundRow inbound={inbound} />}
                  </For>
                  <Show when={view().inbounds.length === 0}>
                    <p class="muted small">No inbounds assigned.</p>
                  </Show>
                </div>
              </div>
            </section>

            <Show when={view().outbounds.length > 0}>
              <section class="card">
                <div class="card-head">
                  <div>
                    <h2>Outbounds</h2>
                    <p class="muted small">
                      Where your traffic leaves the network.
                    </p>
                  </div>
                  <span class="sub-count">{view().outbounds.length}</span>
                </div>
                <div class="sub-chips">
                  <For each={view().outbounds}>
                    {(outbound) => (
                      <span class="chip">
                        {outbound.name} · {outbound.protocol}
                      </span>
                    )}
                  </For>
                </div>
              </section>
            </Show>

            <section class="card">
              <div class="card-head">
                <div>
                  <h2>Connect</h2>
                  <p class="muted small">
                    Download a profile, inspect it, or scan its QR code.
                  </p>
                </div>
              </div>
              <div class="sub-node-select">
                <label for="sub-node">Endpoint</label>
                <select
                  id="sub-node"
                  value={node()}
                  onChange={(event) => setNode(event.currentTarget.value)}
                >
                  <option value="">All / failover</option>
                  <For each={nodeOptions()}>
                    {(endpoint) => (
                      <option value={endpoint.id}>{endpoint.address}</option>
                    )}
                  </For>
                </select>
              </div>
              <div class="sub-list">
                <article class="sub-item sub-client">
                  <div>
                    <strong>WireGuard / AmneziaWG</strong>
                    <p class="muted small">
                      Full-tunnel profile for the WireGuard or AmneziaWG app.
                    </p>
                  </div>
                  <div class="sub-actions">
                    <a
                      class="sub-action"
                      href={profileUrl("wireguard")}
                      download="sheed.conf"
                    >
                      <Icon name="download" size={15} /> Download
                    </a>
                    <button
                      type="button"
                      class="sub-action"
                      onClick={() => void openViewer("wireguard")}
                    >
                      <Icon name="eye" size={15} /> View / QR
                    </button>
                  </div>
                </article>
                <article class="sub-item sub-client">
                  <div>
                    <strong>OpenVPN</strong>
                    <p class="muted small">
                      Profile for OpenVPN Connect or another OpenVPN client.
                    </p>
                  </div>
                  <div class="sub-actions">
                    <a
                      class="sub-action"
                      href={profileUrl("openvpn")}
                      download="sheed.ovpn"
                    >
                      <Icon name="download" size={15} /> Download
                    </a>
                    <button
                      type="button"
                      class="sub-action"
                      onClick={() => void openViewer("openvpn")}
                    >
                      <Icon name="eye" size={15} /> View / QR
                    </button>
                  </div>
                </article>
                <article class="sub-item sub-client">
                  <div>
                    <strong>Subscription URL</strong>
                    <p class="muted small mono sub-url-text">
                      {window.location.origin}
                      {view().subscription_url}
                    </p>
                  </div>
                  <div class="sub-actions">
                    <button type="button" class="sub-action" onClick={copyUrl}>
                      <Icon name="copy" size={15} /> Copy
                    </button>
                    <button
                      type="button"
                      class="sub-action"
                      onClick={() => void openViewer("url")}
                    >
                      <Icon name="eye" size={15} /> QR
                    </button>
                  </div>
                </article>
              </div>
              <div class="sub-actions">
                <a class="sub-action" href={view().profiles.links}>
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
                  {viewer() === "url"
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
            <Show when={viewer() === "url"}>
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
