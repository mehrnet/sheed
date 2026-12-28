// Public subscription page.
//
// A subscription owns one Access Group and one or more stacked quotas. It gets
// one unified quota ring, one link, and config sections per protocol.
import {
  createEffect,
  createResource,
  createSignal,
  For,
  onCleanup,
  Show,
} from "solid-js";
import qrcode from "qrcode-generator";
import type {
  SubscriptionEndpoint,
  SubscriptionQuotaView,
  SubscriptionProfile,
  SubscriptionProfileOption,
  SubscriptionView,
} from "../types";
import { BrandMark } from "../components/BrandMark";
import { AmneziaWgIcon } from "../components/AmneziaWgIcon";
import { PublicSettingsMenu } from "../components/PublicSettingsMenu";
import { Icon } from "../components/Icon";
import { IconSprite } from "../components/IconSprite";
import { copyText } from "../clipboard";
import { locale } from "../i18n";
import { pt, publicProtocolGuide } from "../public-i18n";
import { cityLabel, countryLabel } from "../location";

type Viewer =
  | { kind: "share"; label: string; url: string; filename: string }
  | { kind: "profile"; label: string; url: string; filename: string }
  | {
      kind: "v2rayng";
      label: string;
      url: string;
      filename: string;
    }
  | { kind: "details" }
  | { kind: "protocol"; protocol: string };

interface EndpointCard {
  profile: SubscriptionProfile;
  endpoint: SubscriptionEndpoint;
  index: number;
  base: string;
  subscriptionName: string;
}

interface ConfigRow extends EndpointCard {
  option: SubscriptionProfileOption;
}

interface ProtocolSection {
  protocol: string;
  rows: ConfigRow[];
}

const SUPERSCRIPTS = "⁰¹²³⁴⁵⁶⁷⁸⁹";
const PROTOCOL_ORDER = [
  "amneziawg",
  "wireguard",
  "openvpn",
  "shadowsocks",
  "hysteria2",
  "socks",
  "http",
  "mixed",
];
const RING_RADIUS = 52;
const RING_CIRCUMFERENCE = 2 * Math.PI * RING_RADIUS;

function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes === 0) return "0 B";
  const negative = bytes < 0;
  let value = Math.abs(bytes);
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit += 1;
  }
  const amount = value.toFixed(value >= 10 || unit === 0 ? 0 : 2);
  return `${negative ? "-" : ""}${amount} ${units[unit]}`;
}

function formatDate(seconds: number | null): string {
  if (!seconds) return pt("noExpiry");
  return new Date(seconds * 1000).toLocaleDateString(
    locale() === "fa" ? "fa-IR" : undefined,
    {
      year: "numeric",
      month: "short",
      day: "numeric",
    },
  );
}

function formatDateTime(seconds: number): string {
  return new Date(seconds * 1000).toLocaleString(
    locale() === "fa" ? "fa-IR" : undefined,
    {
      month: "short",
      day: "numeric",
      hour: "2-digit",
      minute: "2-digit",
    },
  );
}

function protocolLabel(protocol: string): string {
  switch (protocol) {
    case "wireguard":
      return "WireGuard";
    case "amneziawg":
      return "AmneziaWG";
    case "shadowsocks":
      return "Shadowsocks";
    case "hysteria2":
      return "Hysteria 2";
    case "socks":
      return "SOCKS5";
    case "http":
      return "HTTP";
    case "mixed":
      return "SOCKS5 / HTTP";
    case "openvpn":
      return "OpenVPN";
    case "l2tp":
      return "L2TP";
    default:
      return protocol;
  }
}

function subscriptionStatus(view: SubscriptionView): {
  label: string;
  tone: string;
} {
  if (view.active) return { label: pt("status.active"), tone: "ok" };
  if (view.quotas.length === 0) {
    return {
      label: view.access_group_id ? pt("status.active") : pt("status.paused"),
      tone: view.access_group_id ? "ok" : "",
    };
  }
  if (view.quotas.every((quota) => quota.burned)) {
    return { label: pt("status.burned"), tone: "bad" };
  }
  if (view.quotas.every((quota) => quota.exhausted)) {
    return { label: pt("status.exhausted"), tone: "bad" };
  }
  if (view.quotas.every((quota) => quota.expired)) {
    return { label: pt("status.expired"), tone: "bad" };
  }
  return { label: pt("status.queued"), tone: "" };
}

function quotaStatus(quota: SubscriptionQuotaView): {
  label: string;
  tone: string;
} {
  if (quota.burned) return { label: pt("status.burned"), tone: "bad" };
  if (quota.exhausted) return { label: pt("status.exhausted"), tone: "bad" };
  if (quota.expired) return { label: pt("status.expired"), tone: "bad" };
  if (quota.active) return { label: pt("status.active"), tone: "ok" };
  return { label: pt("status.paused"), tone: "" };
}

function quotaRemaining(quota: SubscriptionQuotaView): number | null {
  if (quota.burned || quota.expired) return 0;
  if (quota.remaining_bytes === null) return null;
  if (quota.net_remaining_bytes != null) return quota.net_remaining_bytes;
  if (quota.total_bytes !== null) return Math.min(quota.remaining_bytes, quota.total_bytes);
  return quota.remaining_bytes;
}

function quotaUsed(quota: SubscriptionQuotaView): number {
  return quota.used_bytes;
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
    countryLabel(profile.country, profile.country_name) ||
    profile.display_name?.split("·")[0]?.trim() ||
    profile.name
  ).trim();
}

function profileDetail(profile: SubscriptionProfile): string {
  const display = profile.display_name;
  if (!display) return "";
  const parts = display.split("·");
  return parts.length > 1 ? cityLabel(parts.slice(1).join("·").trim()) : "";
}

function profileExtension(protocol: string): string {
  if (protocol === "openvpn") return "ovpn";
  if (
    protocol === "shadowsocks" ||
    protocol === "hysteria2" ||
    protocol === "socks" ||
    protocol === "http" ||
    protocol === "mixed"
  ) {
    return "txt";
  }
  return "conf";
}

function protocolShareUrl(value: string): string {
  const url = new URL(value, window.location.origin);
  url.searchParams.delete("node");
  return url.toString();
}

function protocolFilename(
  view: SubscriptionView,
  protocol: string,
): string {
  return `${slug(view.name ?? "subscription")}-${slug(protocol)}-global.${profileExtension(protocol)}`;
}

function configFilename(
  profile: SubscriptionProfile,
  index: number,
  option: SubscriptionProfileOption,
  subscriptionName: string,
): string {
  const extension = profileExtension(option.protocol);
  const kind =
    option.protocol === "openvpn"
      ? "openvpn"
      : option.protocol === "wireguard" || option.protocol === "amneziawg"
        ? "wireguard"
        : option.protocol;
  const location = [profileBase(profile), profileDetail(profile)]
    .filter(Boolean)
    .map(slug)
    .join("-");
  return `${slug(subscriptionName)}-${location}-${index}-${kind}.${extension}`;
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
        aria-label={pt("remainingQuota")}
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

function ProtocolIcon(props: { protocol: string; size?: number }) {
  const size = () => props.size ?? 24;
  if (props.protocol === "openvpn") {
    return (
      <svg
        width={size()}
        height={size()}
        viewBox="0 0 32 32"
        fill="#EA7E20"
        aria-hidden="true"
      >
        <path d="M16 0.484c-8.818 0-16 7.109-16 15.865 0 5.813 3.146 10.87 7.859 13.604l1.026-6.766c-1.568-1.724-2.448-3.964-2.458-6.292 0-5.198 4.24-9.438 9.505-9.438s9.5 4.24 9.5 9.438c0 2.458-0.953 4.646-2.458 6.359l1.026 6.771c4.786-2.734 8-7.87 8-13.677 0-8.755-7.182-15.865-16-15.865zM15.932 11.359c-2.797-0.005-5.068 2.266-5.063 5.063-0.010 2.109 1.302 4 3.281 4.719l-1.979 10.391h7.521l-1.911-10.391c1.844-0.755 3.214-2.531 3.214-4.719 0.005-2.797-2.266-5.068-5.063-5.063z" />
      </svg>
    );
  }
  if (props.protocol === "amneziawg") {
    return <AmneziaWgIcon size={size()} />;
  }
  if (props.protocol === "wireguard") {
    return (
      <svg
        width={size()}
        height={size()}
        viewBox="0 0 48 48"
        fill="none"
        stroke="currentColor"
        stroke-width="2"
        stroke-linecap="round"
        stroke-linejoin="round"
        aria-hidden="true"
      >
        <path d="M30.93,28.16c2.24,1.08,3.36,3.67,3.63,5.83a8.27,8.27,0,0,1-4.43,8.55,8.38,8.38,0,1,1-5.72-15.61,8.14,8.14,0,0,0,4.5-2.39,6.61,6.61,0,0,0,1.3-1.91,5.35,5.35,0,0,0,.37-1.94,4.54,4.54,0,0,0-.4-1.66,11.31,11.31,0,0,0-2.41-2.78L24,13.31c-.13-.11-.28-.1-.6-.07a7.7,7.7,0,0,1-1.79,0c.34-.25,1.27-.63,1.67-.93-1.21-.83-2.6-.53-3.88-.77A4.6,4.6,0,0,1,22,10a12.41,12.41,0,0,0-.23-1.38,1,1,0,0,0-.44-.48c-.44-.25-.91-.46-1.41-.72A2.84,2.84,0,0,1,21.45,7,5.57,5.57,0,0,1,23,7.11c2.34.55,2.15-.26,2.89-1.06A7.27,7.27,0,0,1,23,4.61a20.83,20.83,0,0,1,2.21-.11h0a8.06,8.06,0,0,1,3.46.76c.5.24,1,.44,1.5.72a3.07,3.07,0,0,1,.58.61,2.17,2.17,0,0,0,.46.49,4.49,4.49,0,0,0,2.29.37c0-.09,0-.17,0-.27.8.26,1.71,1.18,1.7,1.86H31.3c-.14,0,2.88,0,3.06,0-.16.26-.64,1.3-.85,1.53s-.57.49-1,.11c-.09-.09-.31-.07-.48-.07-.74,0-1.49,0-2.24,0a14,14,0,0,0-1.94.2c-.12,0-.29.42-.24.57.13.35.34.43.62.65,1,.82,2.14,1.56,3.18,2.37A8.07,8.07,0,0,1,34,17.23a7.48,7.48,0,0,1,.45,4.82,10.54,10.54,0,0,1-4.16,6.64,17,17,0,0,1-3.05,1.51c-.91.42-1.85.78-2.76,1.2a4.1,4.1,0,0,0-2.29,4.38,4.25,4.25,0,0,0,3.45,3.41,4.13,4.13,0,0,0,4.66-3.06,4.07,4.07,0,0,0-3.09-5.07L26,30.74m-1.33-3.86A5.41,5.41,0,0,0,26.2,24a3.56,3.56,0,0,0-.61-2.81,3.62,3.62,0,0,0-4.14-1.26,3.58,3.58,0,0,0-2.3,3.85c.14,1.66,1.85,3,4.21,3.46m-4.09,3.3c-6.3-2.87-5.81-10.79-.64-14a8.15,8.15,0,0,1,4-1.2h0c2.95-.1,6.91,1.45,8,5.31M17.5,34c-.85.15-1.64.26-2.42.46s-1.5.48-2.27.73a6,6,0,0,1,5.45-4.68h0c.16,0,.85,0,1,0" />
        <circle cx="28.81" cy="7.51" r="0.75" />
      </svg>
    );
  }
  if (props.protocol === "shadowsocks") {
    return (
      <svg
        width={size()}
        height={size()}
        viewBox="0 0 150 163"
        aria-hidden="true"
      >
        <path
          fill="#1a7dc0"
          d="M139.7 19l-24 100.8s-37-10.5-50.5-15l44-53.6-61 48.2L7.5 86zm-74.2 97.3l15.4 5L65 145z"
        />
      </svg>
    );
  }
  if (props.protocol === "hysteria2") {
    return (
      <svg
        class="protocol-hysteria"
        width={size()}
        height={size()}
        viewBox="0 0 442.19 323.31"
        fill="currentColor"
        aria-hidden="true"
      >
        <polygon points="72.8 140.45 60.1 285.55 102.51 285.55 111.5 182.86 111.54 182.86 115.21 140.45 72.8 140.45" />
        <polygon points="124.16 37.75 81.76 37.75 76.19 101.36 118.59 101.36 124.16 37.75" />
        <polygon points="318.36 285.56 360.44 285.56 366.01 221.95 323.9 221.95 318.36 285.56" />
        <polygon points="382.09 37.76 340 37.76 329.16 161.66 221.09 161.66 206.95 323.31 292.78 201.84 438.67 201.84 442.19 161.66 371.25 161.66 382.09 37.76" />
        <polygon
          fill="#ffbc00"
          points="149.41 121.47 3.52 121.47 0 161.66 221.09 161.66 235.23 0 149.41 121.47"
        />
      </svg>
    );
  }
  return null;
}

export function SubscriptionPage(props: { token: string }) {
  const [data] = createResource(async () => {
    const encodedToken = props.token
      .split("/")
      .map((part) => encodeURIComponent(part))
      .join("/");
    const response = await fetch(`/sub/${encodedToken}?format=json`, {
      headers: { Accept: "application/json" },
    });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    return (await response.json()) as SubscriptionView;
  });

  const setting = (key: string): string | null => {
    const value = data()?.settings?.[key];
    return typeof value === "string" && value.trim() ? value : null;
  };

  createEffect(() => {
    document.title = setting("title") ?? pt("page.title");
  });

  const [viewer, setViewer] = createSignal<Viewer | null>(null);
  const [config, setConfig] = createSignal<string | null>(null);
  const [configLoading, setConfigLoading] = createSignal(false);
  const [configError, setConfigError] = createSignal<string | null>(null);
  const [qrSvg, setQrSvg] = createSignal<string | null>(null);
  const [qrError, setQrError] = createSignal<string | null>(null);
  const [qrNote, setQrNote] = createSignal<string | null>(null);

  const subscriptionName = () =>
    data()?.name ?? pt("subscriptionNumber", { id: data()?.subscription_id ?? 0 });

  const endpointCards = (): EndpointCard[] => {
    const counters = new Map<string, number>();
    const cards: EndpointCard[] = [];
    for (const profile of data()?.profiles ?? []) {
      const base = profileBase(profile);
      for (const endpoint of profile.endpoints) {
        const index = (counters.get(base) ?? 0) + 1;
        counters.set(base, index);
        cards.push({
          profile,
          endpoint,
          index,
          base,
          subscriptionName: subscriptionName(),
        });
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
      .sort(
        ([left], [right]) => order(left) - order(right) || left.localeCompare(right),
      )
      .map(([protocol, rows]) => ({ protocol, rows }));
  };

  const protocolView = () => {
    const current = viewer();
    return current?.kind === "protocol" ? current : null;
  };

  const viewerTitle = () => {
    const current = viewer();
    if (!current) return "";
    if (current.kind === "share") return current.label;
    if (current.kind === "details") {
      return pt("subscriptionDetails", { name: subscriptionName() });
    }
    if (current.kind === "protocol") {
      return pt("connectTitle", {
        protocol: protocolLabel(current.protocol),
      });
    }
    return current.label;
  };

  const viewerFilename = () => {
    const current = viewer();
    return current?.kind === "profile" ||
      current?.kind === "share" ||
      current?.kind === "v2rayng"
      ? current.filename
      : "sheed-subscription.txt";
  };

  const viewerUrl = () => {
    const current = viewer();
    return current?.kind === "profile" ||
      current?.kind === "share" ||
      current?.kind === "v2rayng"
      ? current.url
      : "";
  };

  function makeQr(text: string): boolean {
    try {
      const qr = qrcode(0, "L");
      qr.addData(text);
      qr.make();
      setQrSvg(qr.createSvgTag({ cellSize: 4, margin: 2, scalable: true }));
      setQrError(null);
      return true;
    } catch {
      setQrError(null);
      return false;
    }
  }

  async function openProfile(row: ConfigRow) {
    setViewer({
      kind: "profile",
      label: `${row.base}${row.index > 1 ? superscript(row.index) : ""} · ${protocolLabel(row.option.protocol)}`,
      url: row.option.url,
      filename: configFilename(row.profile, row.index, row.option, row.subscriptionName),
    });
    setConfig(null);
    setConfigError(null);
    setQrSvg(null);
    setQrError(null);
    setQrNote(null);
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
    if (!makeQr(text)) setQrError(pt("qrTooLarge"));
  }

  async function openV2rayNg(row: ConfigRow) {
    const url = new URL(row.option.url, window.location.origin);
    url.searchParams.set("format", "xray");
    setViewer({
      kind: "v2rayng",
      label: `${row.base}${row.index > 1 ? superscript(row.index) : ""} · v2rayNG`,
      url: url.toString(),
      filename: `${slug(row.subscriptionName)}-${slug(row.base)}-${row.index}-xray.json`,
    });
    setConfig(null);
    setConfigError(null);
    setQrSvg(null);
    setQrError(null);
    setQrNote(null);
    setConfigLoading(true);
    try {
      const response = await fetch(url);
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      setConfig(await response.text());
    } catch (error) {
      setConfigError(error instanceof Error ? error.message : String(error));
    } finally {
      setConfigLoading(false);
    }
  }

  async function openProtocolShare(section: ProtocolSection) {
    const first = section.rows[0];
    if (!first) return;
    const url = protocolShareUrl(first.option.url);
    setViewer({
      kind: "share",
      label: `${subscriptionName()} · ${protocolLabel(section.protocol)} · ${first.base}${first.index > 1 ? superscript(first.index) : ""}`,
      url,
      filename: protocolFilename(data()!, section.protocol),
    });
    setConfig(null);
    setConfigError(null);
    setQrSvg(null);
    setQrError(null);
    setQrNote(null);
    setConfigLoading(true);
    try {
      const response = await fetch(url);
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      const text = await response.text();
      const importable =
        section.protocol === "wireguard" ||
        section.protocol === "amneziawg" ||
        section.protocol === "shadowsocks" ||
        section.protocol === "hysteria2" ||
        section.protocol === "socks" ||
        section.protocol === "http" ||
        section.protocol === "mixed";
      if (importable && text.length <= 1200 && makeQr(text)) return;
      if (makeQr(url)) {
        setQrNote(pt("qrUrlFallback"));
      } else {
        setQrError(pt("qrTooLarge"));
      }
    } catch (error) {
      setConfigError(error instanceof Error ? error.message : String(error));
      if (makeQr(url)) {
        setQrNote(pt("qrUrlFallback"));
      } else {
        setQrError(pt("qrTooLarge"));
      }
    } finally {
      setConfigLoading(false);
    }
  }

  function openDetails() {
    setViewer({ kind: "details" });
    setConfig(null);
    setConfigError(null);
    setQrSvg(null);
    setQrError(null);
    setQrNote(null);
  }

  function openProtocolInfo(protocol: string) {
    setViewer({ kind: "protocol", protocol });
    setConfig(null);
    setConfigError(null);
    setQrSvg(null);
    setQrError(null);
    setQrNote(null);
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
          <span class="brand-name">{setting("brand_name") ?? "sheed"}</span>
        </div>
        <PublicSettingsMenu />
      </header>

      <Show
        when={data()}
        fallback={
          <main class="sub-main">
            <div class="card">
              <Show
                when={data.error}
                fallback={<p class="muted">{pt("loading")}</p>}
              >
                {(error) => (
                  <p class="muted">
                    {pt("loadError", { error: String(error()) })}
                  </p>
                )}
              </Show>
            </div>
          </main>
        }
      >
        {(view) => (
          <main class="sub-main">
            <Show when={setting("custom_css")}>
              <style>{setting("custom_css")}</style>
            </Show>
            <section class="card sub-hero">
              <div>
                <p class="sub-eyebrow">{setting("eyebrow") ?? pt("subscription")}</p>
                <h1 class="sub-title">
                  {view().name ?? pt("subscriptionNumber", { id: view().subscription_id })}
                </h1>
                <Show when={setting("subtitle")}>
                  <p class="muted">{setting("subtitle")}</p>
                </Show>
                <p class="muted small mono sub-url-text">
                  {window.location.origin}
                  {view().subscription_url}
                </p>
                <div class="sub-actions">
                  <button type="button" class="sub-action" onClick={copyUrl}>
                    <Icon name="copy" size={15} /> {pt("copySubUrl")}
                  </button>
                </div>
              </div>
            </section>

            <section class="card sub-summary-card">
              <div class="sub-summary-head">
                <div class="sub-summary-title">
                  <p class="sub-eyebrow">{pt("subscription")}</p>
                  <h2>{subscriptionName()}</h2>
                  <div class="sub-meta">
                    <Show
                      when={view().total_bytes !== 0}
                      fallback={<span>{pt("noByteQuota")}</span>}
                    >
                      <span>
                        {pt("usedOf", {
                          used: formatBytes(view().used_bytes),
                          total:
                            view().total_bytes === null
                              ? pt("unlimited")
                              : formatBytes(view().total_bytes ?? 0),
                        })}
                      </span>
                      <Show
                        when={view().remaining_bytes !== null}
                        fallback={<span>{pt("unlimited")}</span>}
                      >
                        <span
                          classList={{
                            "negative-value":
                              (view().net_remaining_bytes ?? view().remaining_bytes ?? 0) < 0,
                          }}
                        >
                          {pt("remaining", {
                            value: formatBytes(
                              view().net_remaining_bytes ?? view().remaining_bytes ?? 0,
                            ),
                          })}
                        </span>
                      </Show>
                    </Show>
                    <span>
                      {pt("quotaCount", { count: view().quotas.length })}
                    </span>
                    <Show
                      when={view().expires_at}
                      fallback={<span>{pt("noExpiry")}</span>}
                    >
                      <span>{pt("expires", { date: formatDate(view().expires_at) })}</span>
                    </Show>
                  </div>
                  <div class="sub-actions">
                    <button type="button" class="sub-action" onClick={openDetails}>
                      <Icon name="eye" size={15} /> {pt("details")}
                    </button>
                    <a class="sub-action" href={`${view().subscription_url}?format=base64`}>
                      <Icon name="link" size={15} /> {pt("v2rayLinks")}
                    </a>
                  </div>
                </div>
                <div class="sub-summary-quota">
                  <Show
                    when={view().total_bytes !== null && (view().total_bytes ?? 0) > 0}
                    fallback={
                      <span class={`sub-badge ${subscriptionStatus(view()).tone}`}>
                        {subscriptionStatus(view()).label}
                      </span>
                    }
                  >
                    <QuotaRing
                      total={view().total_bytes ?? 0}
                      remaining={view().net_remaining_bytes ?? view().remaining_bytes ?? 0}
                      gradientId={`quota-gradient-${view().subscription_id}`}
                      center={`${Math.round(
                        percent(
                          view().net_remaining_bytes ?? view().remaining_bytes ?? 0,
                          view().total_bytes ?? 0,
                        ),
                      )}%`}
                      caption={pt("remainingCaption")}
                    />
                    <span class={`sub-badge ${subscriptionStatus(view()).tone}`}>
                      {subscriptionStatus(view()).label}
                    </span>
                  </Show>
                </div>
              </div>

              <Show
                when={protocolSections().length > 0}
                fallback={<p class="muted small">{pt("noConfigs")}</p>}
              >
                <For each={protocolSections()}>
                  {(section) => (
                    <div class="sub-protocol">
                      <div class="sub-protocol-head">
                        <h3>
                          <ProtocolIcon protocol={section.protocol} />
                          {protocolLabel(section.protocol)}
                        </h3>
                        <div class="sub-protocol-actions">
                          <button
                            type="button"
                            class="sub-action"
                            onClick={() => void openProtocolShare(section)}
                            title={pt("qr")}
                          >
                            <Icon name="qr" size={15} /> {pt("qr")}
                          </button>
                          <button
                            type="button"
                            class="sub-info-button"
                            onClick={() => openProtocolInfo(section.protocol)}
                            title={pt("about", {
                              protocol: protocolLabel(section.protocol),
                            })}
                            aria-label={pt("about", {
                              protocol: protocolLabel(section.protocol),
                            })}
                          >
                            <Icon name="info" size={15} />
                          </button>
                        </div>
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
                                  {row.index > 1 ? superscript(row.index) : ""}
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
                                    row.subscriptionName,
                                  )}
                                >
                                  <Icon name="download" size={15} /> {pt("download")}
                                </a>
                                <button
                                  type="button"
                                  class="sub-action"
                                  onClick={() => void openProfile(row)}
                                >
                                  <Icon name="eye" size={15} /> {pt("viewQr")}
                                </button>
                                <Show when={row.option.websocket}>
                                  <button
                                    type="button"
                                    class="sub-action"
                                    onClick={() => void openV2rayNg(row)}
                                  >
                                    <Icon name="code" size={15} /> v2rayNG
                                  </button>
                                </Show>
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

            <Show when={view().observations}>
              {(observations) => {
                const usage = () =>
                  [...observations().quota_usage_windows].slice(-24).reverse();
                const maxUsage = () =>
                  Math.max(1, ...usage().map((window) => window.bytes));
                const ipWindows = () => observations().ip_access_windows;
                return (
                  <section class="card sub-evidence">
                    <div class="sub-evidence-head">
                      <div>
                        <p class="sub-eyebrow">{pt("evidence.eyebrow")}</p>
                        <h2>{pt("evidence.title")}</h2>
                      </div>
                      <span class="muted small">
                        {pt("evidence.retention", {
                          days: observations().retention_days,
                        })}
                      </span>
                    </div>
                    <p class="muted small">{pt("evidence.note")}</p>

                    <h3>{pt("evidence.usageTitle")}</h3>
                    <Show
                      when={usage().length > 0}
                      fallback={
                        <p class="muted small">{pt("evidence.usageEmpty")}</p>
                      }
                    >
                      <div class="table-scroll">
                        <table>
                          <thead>
                            <tr>
                              <th>{pt("evidence.window")}</th>
                              <th>{pt("evidence.usage")}</th>
                            </tr>
                          </thead>
                          <tbody>
                            <For each={usage()}>
                              {(window) => (
                                <tr>
                                  <td class="small">
                                    {formatDateTime(window.started_at)} –{" "}
                                    {formatDateTime(window.ended_at)}
                                  </td>
                                  <td>
                                    <div class="sub-evidence-bar">
                                      <span
                                        style={{
                                          width: `${Math.max(
                                            2,
                                            (window.bytes / maxUsage()) * 100,
                                          )}%`,
                                        }}
                                      />
                                    </div>
                                    <span class="small">
                                      {formatBytes(window.bytes)}
                                    </span>
                                  </td>
                                </tr>
                              )}
                            </For>
                          </tbody>
                        </table>
                      </div>
                    </Show>

                    <h3>{pt("evidence.ipTitle")}</h3>
                    <Show
                      when={ipWindows().length > 0}
                      fallback={
                        <p class="muted small">{pt("evidence.ipEmpty")}</p>
                      }
                    >
                      <div class="table-scroll">
                        <table>
                          <thead>
                            <tr>
                              <th>{pt("evidence.protocol")}</th>
                              <th>{pt("evidence.ip")}</th>
                              <th>{pt("evidence.window")}</th>
                              <th>{pt("evidence.usage")}</th>
                            </tr>
                          </thead>
                          <tbody>
                            <For each={ipWindows()}>
                              {(window) => (
                                <tr>
                                  <td class="mono small">
                                    {protocolLabel(window.protocol)}
                                  </td>
                                  <td class="mono small">
                                    {window.ip}{" "}
                                    <span class="muted">v{window.version}</span>
                                  </td>
                                  <td class="small">
                                    {formatDateTime(window.started_at)} –{" "}
                                    {formatDateTime(window.ended_at)}
                                  </td>
                                  <td class="small">{formatBytes(window.bytes)}</td>
                                </tr>
                              )}
                            </For>
                          </tbody>
                        </table>
                      </div>
                    </Show>
                  </section>
                );
              }}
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
                  {viewer()?.kind === "share"
                    ? pt("shareSubtitle")
                    : viewer()?.kind === "v2rayng"
                      ? pt("v2rayngSubtitle")
                      : viewer()?.kind === "details"
                      ? pt("detailsSubtitle")
                      : viewer()?.kind === "protocol"
                        ? pt("protocolSubtitle")
                        : pt("profileSubtitle")}
                </p>
              </div>
              <button
                type="button"
                class="sub-action"
                onClick={() => setViewer(null)}
              >
                <Icon name="x" size={15} /> {pt("close")}
              </button>
            </header>
            <Show when={protocolView()}>
              {(current) => {
                const guide = publicProtocolGuide(current().protocol);
                return (
                  <div class="protocol-guide">
                    <p>{guide.summary}</p>
                    <ul class="protocol-guide-list">
                      <For each={guide.clients}>
                        {(client) => (
                          <li>
                            <strong>{client.name}</strong>
                            <span class="muted small">{client.note}</span>
                            <Show when={client.url}>
                              {(url) => (
                                <a
                                  href={url()}
                                  target="_blank"
                                  rel="noreferrer"
                                >
                                  {url()}
                                </a>
                              )}
                            </Show>
                          </li>
                        )}
                      </For>
                    </ul>
                    <p class="protocol-guide-import">{guide.importHint}</p>
                  </div>
                );
              }}
            </Show>
            <Show when={configLoading()}>
              <p class="muted small">{pt("loadingProfile")}</p>
            </Show>
            <Show when={configError()}>
              {(error) => (
                <p class="muted small">
                  {pt("profileError", { error: error() })}
                </p>
              )}
            </Show>
            <Show when={qrSvg()}>
              {(svg) => <div class="sub-qr" innerHTML={svg()} />}
            </Show>
            <Show when={qrNote()}>
              {(note) => <p class="muted small">{note()}</p>}
            </Show>
            <Show when={!qrSvg() && qrError()}>
              {(error) => <p class="muted small">{error()}</p>}
            </Show>

            <Show when={viewer()?.kind === "details"}>
              <div class="sub-list">
                <For each={data()?.quotas ?? []}>
                    {(quota) => {
                      const status = () => quotaStatus(quota);
                      return (
                        <article class="sub-item sub-grant-item">
                          <div class="sub-grant-body">
                            <div class="sub-item-head">
                              <strong class="mono">{pt("quota", { id: quota.quota_id })}</strong>
                              <span class={`sub-badge ${status().tone}`}>
                                {status().label}
                              </span>
                            </div>
                            <div class="sub-meta">
                              <Show
                                when={quota.total_bytes !== 0}
                                fallback={<span>{pt("accessOnly")}</span>}
                              >
                                <span>
                                  {pt("usedOf", {
                                    used: formatBytes(quotaUsed(quota)),
                                    total:
                                      quota.total_bytes === null
                                        ? pt("unlimited")
                                        : formatBytes(quota.total_bytes),
                                  })}
                                </span>
                                <Show
                                  when={quota.total_bytes !== null}
                                  fallback={<span>{pt("unlimited")}</span>}
                                >
                                  <span
                                    classList={{
                                      "negative-value": (quotaRemaining(quota) ?? 0) < 0,
                                    }}
                                  >
                                    {pt("remaining", {
                                      value: formatBytes(quotaRemaining(quota) ?? 0),
                                    })}
                                  </span>
                                </Show>
                              </Show>
                              <span>
                                {quota.expires_at === null
                                  ? pt("noExpiry")
                                  : pt("expires", {
                                      date: formatDate(quota.expires_at),
                                    })}
                              </span>
                            </div>
                          </div>
                          <Show when={quota.total_bytes !== null && (quota.total_bytes ?? 0) > 0}>
                            <QuotaRing
                              total={quota.total_bytes ?? 0}
                              remaining={quotaRemaining(quota) ?? 0}
                              size="sm"
                              gradientId={`quota-gradient-${quota.quota_id}`}
                              center={`${Math.round(
                                percent(
                                  quotaRemaining(quota) ?? 0,
                                  quota.total_bytes ?? 0,
                                ),
                              )}%`}
                              caption={pt("remainingCaption")}
                            />
                          </Show>
                        </article>
                      );
                    }}
                </For>
              </div>
            </Show>

            <Show
              when={
                viewer()?.kind === "share" || viewer()?.kind === "v2rayng"
              }
            >
              <div class="sub-url">
                <code class="mono">{viewerUrl()}</code>
                <button
                  type="button"
                  class="sub-action"
                  onClick={() => void copyText(viewerUrl())}
                >
                  <Icon name="copy" size={15} /> {pt("copy")}
                </button>
              </div>
              <Show when={viewer()?.kind === "share"}>
                <div class="sub-actions">
                  <a
                    class="sub-action"
                    href={viewerUrl()}
                    download={viewerFilename()}
                  >
                    <Icon name="download" size={15} /> {pt("download")}
                  </a>
                </div>
              </Show>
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
                      <Icon name="copy" size={15} /> {pt("copy")}
                    </button>
                    <a
                      class="sub-action"
                      href={viewerUrl()}
                      download={viewerFilename()}
                    >
                      <Icon name="download" size={15} /> {pt("download")}
                    </a>
                  </div>
                </>
              )}
            </Show>
          </div>
        </div>
      </Show>

      <footer class="sub-footer muted small">
        {pt("footer")}
      </footer>
    </div>
  );
}
