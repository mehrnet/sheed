// Public subscription page.
//
// The page is intentionally about the end user's view: packages, quota, and
// named exit profiles. Inbound/outbound plumbing stays in the panel; a profile
// is labeled by its exit location (name/country) and exposes the protocols and
// endpoints available for it.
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

interface ProtocolGroup {
  protocol: string;
  options: SubscriptionProfileOption[];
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

function countryFlag(code: string | null): string {
  if (!code || !/^[A-Za-z]{2}$/.test(code)) return "";
  return String.fromCodePoint(
    ...[...code.toUpperCase()].map((char) => 0x1f1e6 + char.charCodeAt(0) - 65),
  );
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

function groupOptions(options: SubscriptionProfileOption[]): ProtocolGroup[] {
  const groups = new Map<string, SubscriptionProfileOption[]>();
  for (const option of options) {
    const list = groups.get(option.protocol) ?? [];
    list.push(option);
    groups.set(option.protocol, list);
  }
  return [...groups.entries()].map(([protocol, options]) => ({
    protocol,
    options,
  }));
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
  const [endpointChoice, setEndpointChoice] = createSignal<Record<string, string>>(
    {},
  );

  const choiceKey = (profile: SubscriptionProfile, group: ProtocolGroup) =>
    `${profile.id}:${group.protocol}`;

  const selectedOption = (
    profile: SubscriptionProfile,
    group: ProtocolGroup,
  ): SubscriptionProfileOption => {
    const selected = endpointChoice()[choiceKey(profile, group)];
    return (
      group.options.find((option) => option.node_id === selected) ??
      group.options[0]
    );
  };

  const chooseEndpoint = (
    profile: SubscriptionProfile,
    group: ProtocolGroup,
    nodeId: string,
  ) => {
    setEndpointChoice((current) => ({
      ...current,
      [choiceKey(profile, group)]: nodeId,
    }));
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

  async function openViewer(
    kind: "url" | "profile",
    profile?: SubscriptionProfile,
    group?: ProtocolGroup,
  ) {
    const view = data();
    if (!view) return;
    setConfig(null);
    setConfigError(null);
    setQrSvg(null);
    setQrError(null);
    let text: string;
    if (kind === "url") {
      setViewer({ kind: "url" });
      text = `${window.location.origin}${view.subscription_url}`;
    } else if (profile && group) {
      const option = selectedOption(profile, group);
      setViewer({
        kind: "profile",
        label: `${profile.display_name ?? profile.name} · ${protocolLabel(group.protocol)}`,
        url: option.url,
        filename: group.protocol === "openvpn" ? "sheed.ovpn" : "sheed.conf",
      });
      setConfigLoading(true);
      try {
        const response = await fetch(option.url);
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
    } else {
      return;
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
    return Math.min(
      100,
      Math.max(0, (quota.used_bytes / quota.total_bytes) * 100),
    );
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

            <section class="card">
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
            </section>

            <section class="card">
              <div class="card-head">
                <div>
                  <h2>Profiles</h2>
                  <p class="muted small">
                    Choose an exit location and protocol.
                  </p>
                </div>
                <span class="sub-count">{view().profiles.length}</span>
              </div>
              <div class="sub-list">
                <For each={view().profiles}>
                  {(profile) => (
                    <article class="sub-item">
                      <div class="sub-item-head">
                        <strong>
                          <Show when={countryFlag(profile.country)}>
                            {countryFlag(profile.country)}{" "}
                          </Show>
                          {profile.display_name ?? profile.name}
                        </strong>
                        <Show when={profile.country}>
                          <span class="sub-badge">{profile.country}</span>
                        </Show>
                      </div>
                      <div class="sub-list">
                        <For each={groupOptions(profile.options)}>
                          {(group) => {
                            const option = () => selectedOption(profile, group);
                            return (
                              <div class="sub-option">
                                <span class="sub-option-label">
                                  {protocolLabel(group.protocol)}
                                </span>
                                <Show when={group.options.length > 1}>
                                  <select
                                    aria-label={`${protocolLabel(group.protocol)} endpoint`}
                                    value={option().node_id}
                                    onChange={(event) =>
                                      chooseEndpoint(
                                        profile,
                                        group,
                                        event.currentTarget.value,
                                      )
                                    }
                                  >
                                    <For each={group.options}>
                                      {(entry, index) => (
                                        <option value={entry.node_id}>
                                          Endpoint {index() + 1}
                                        </option>
                                      )}
                                    </For>
                                  </select>
                                </Show>
                                <a
                                  class="sub-action"
                                  href={option().url}
                                  download={
                                    group.protocol === "openvpn"
                                      ? "sheed.ovpn"
                                      : "sheed.conf"
                                  }
                                >
                                  <Icon name="download" size={15} /> Download
                                </a>
                                <button
                                  type="button"
                                  class="sub-action"
                                  onClick={() =>
                                    void openViewer("profile", profile, group)
                                  }
                                >
                                  <Icon name="eye" size={15} /> View / QR
                                </button>
                              </div>
                            );
                          }}
                        </For>
                      </div>
                    </article>
                  )}
                </For>
                <Show when={view().profiles.length === 0}>
                  <p class="muted small">No profiles available yet.</p>
                </Show>
              </div>
            </section>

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
                <button
                  type="button"
                  class="sub-action"
                  onClick={() => void openViewer("url")}
                >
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
