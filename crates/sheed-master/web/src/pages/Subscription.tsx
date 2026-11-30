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
  SubscriptionQuotaView,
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
  | { kind: "profile"; label: string; url: string; filename: string }
  | { kind: "details"; package: SubscriptionPackageView }
  | { kind: "protocol"; protocol: string };

interface ProtocolGuideClient {
  name: string;
  note: string;
  url?: string;
}

interface ProtocolGuide {
  summary: string;
  clients: ProtocolGuideClient[];
  importHint: string;
}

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

function protocolGuide(protocol: string): ProtocolGuide {
  switch (protocol) {
    case "amneziawg":
      return {
        summary:
          "AmneziaWG is a WireGuard-compatible tunnel with traffic obfuscation for restrictive networks. Use an AmneziaWG-capable client, not a plain WireGuard app.",
        clients: [
          {
            name: "AmneziaVPN",
            note: "Windows, macOS, Linux, Android, and iOS.",
            url: "https://amnezia.org/",
          },
          {
            name: "AmneziaWG-compatible client",
            note: "Use any client that supports the AmneziaWG obfuscation profile.",
          },
        ],
        importHint:
          "Download the .conf file and import it into the client. If your client accepts share links, you can use the wireguard:// link instead.",
      };
    case "openvpn":
      return {
        summary:
          "OpenVPN is a mature VPN protocol supported by most desktop and mobile operating systems. The client certificate and key are embedded in this profile.",
        clients: [
          {
            name: "OpenVPN Connect",
            note: "Official client for Windows, macOS, Android, and iOS.",
            url: "https://openvpn.net/client/",
          },
          {
            name: "Tunnelblick",
            note: "OpenVPN client for macOS.",
            url: "https://tunnelblick.net/",
          },
          {
            name: "OpenVPN GUI",
            note: "OpenVPN client for Windows.",
            url: "https://openvpn.net/community-downloads/",
          },
        ],
        importHint:
          "Download the .ovpn file and import it into your OpenVPN client. No separate certificate files are needed.",
      };
    case "shadowsocks":
      return {
        summary:
          "Shadowsocks is a lightweight encrypted proxy. This profile uses Shadowsocks 2022, so the client must support 2022-blake3 methods.",
        clients: [
          {
            name: "v2rayNG",
            note: "Android client with Shadowsocks 2022 support.",
            url: "https://github.com/2dust/v2rayNG",
          },
          {
            name: "Hiddify",
            note: "Windows, macOS, Linux, Android, and iOS.",
            url: "https://hiddify.com/",
          },
          {
            name: "NekoBox",
            note: "Android client with Shadowsocks 2022 support; NekoRay is the Windows counterpart.",
            url: "https://github.com/MatsuriDayo/NekoBoxForAndroid",
          },
        ],
        importHint:
          "Open the downloaded .txt in your client, import the ss:// link, or add the subscription URL.",
      };
    case "hysteria2":
      return {
        summary:
          "Hysteria 2 is a QUIC-based proxy designed for high speed on unstable or high-latency networks. The link includes the TLS server name and certificate pin.",
        clients: [
          {
            name: "Hiddify",
            note: "Windows, macOS, Linux, Android, and iOS.",
            url: "https://hiddify.com/",
          },
          {
            name: "NekoBox",
            note: "Android client with Hysteria 2 support; NekoRay is the Windows counterpart.",
            url: "https://github.com/MatsuriDayo/NekoBoxForAndroid",
          },
          {
            name: "sing-box",
            note: "Cross-platform client and core.",
            url: "https://sing-box.sagernet.org/",
          },
          {
            name: "Hysteria 2 client",
            note: "Official Hysteria client.",
            url: "https://v2.hysteria.network/",
          },
        ],
        importHint:
          "Import the hysteria2:// link or add the subscription URL. Keep the TLS server name and certificate pin exactly as provided.",
      };
    case "wireguard":
      return {
        summary:
          "WireGuard is a modern, fast VPN tunnel. Use any official WireGuard client that can import a .conf file.",
        clients: [
          {
            name: "WireGuard",
            note: "Official client for Windows, macOS, Linux, Android, and iOS.",
            url: "https://www.wireguard.com/install/",
          },
        ],
        importHint:
          "Download the .conf file and import it into the WireGuard app. If your client accepts share links, you can use the wireguard:// link instead.",
      };
    case "socks":
    case "http":
    case "mixed":
      return {
        summary:
          protocol === "mixed"
            ? "This endpoint accepts both SOCKS5 and HTTP proxy connections. It does not add encryption by itself."
            : `This endpoint is a ${protocolLabel(protocol)} proxy. It does not add encryption by itself.`,
        clients: [
          {
            name: "System proxy settings",
            note: "Use the proxy host, port, and credentials in your operating system or browser.",
          },
          {
            name: "v2rayNG / Hiddify / NekoBox",
            note: "Clients that can import a proxy URI or subscription URL.",
            url: "https://hiddify.com/",
          },
          {
            name: "Proxifier or SwitchyOmega",
            note: "Desktop tools for routing traffic through a proxy.",
          },
        ],
        importHint:
          "Import the proxy URI or enter the host and port manually. Add the username and password if the endpoint requires authentication.",
      };
    default:
      return {
        summary:
          "Import this profile in a client that supports the protocol shown above.",
        clients: [
          {
            name: "Compatible client",
            note: "Use the client recommended by the protocol maintainer.",
          },
        ],
        importHint:
          "Use the Download button for a config file, or import the share link shown in View / QR.",
      };
  }
}

function packageDuration(pkg: SubscriptionPackageView): string {
  if (!pkg.duration_h) return "No expiry";
  if (pkg.duration_h % 24 === 0) return `${pkg.duration_h / 24} days`;
  return `${pkg.duration_h}h`;
}

function packageDevices(pkg: SubscriptionPackageView): string {
  return pkg.device_limit ? `${pkg.device_limit} devices` : "Unlimited devices";
}

function packageStatus(pkg: SubscriptionPackageView): {
  label: string;
  tone: string;
} {
  if (pkg.revoked) return { label: "revoked", tone: "bad" };
  if (pkg.active) return { label: "active", tone: "ok" };
  if (pkg.quotas.length === 0) return { label: "active", tone: "ok" };
  if (pkg.quotas.every((quota) => quota.burned)) {
    return { label: "burned", tone: "bad" };
  }
  if (pkg.quotas.every((quota) => quota.exhausted)) {
    return { label: "exhausted", tone: "bad" };
  }
  if (pkg.quotas.every((quota) => quota.expired)) {
    return { label: "expired", tone: "bad" };
  }
  return { label: "queued", tone: "" };
}

function quotaStatus(quota: SubscriptionQuotaView): {
  label: string;
  tone: string;
} {
  if (quota.burned) return { label: "burned", tone: "bad" };
  if (quota.exhausted) return { label: "exhausted", tone: "bad" };
  if (quota.queued) return { label: "queued", tone: "" };
  if (quota.expired) return { label: "expired", tone: "bad" };
  if (quota.active) return { label: "active", tone: "ok" };
  return { label: "paused", tone: "" };
}

function quotaRemaining(quota: SubscriptionQuotaView): number {
  if (quota.burned || quota.expired) return 0;
  const total = quota.total_bytes ?? 0;
  return Math.min(quota.remaining_bytes ?? 0, total);
}

function quotaUsed(quota: SubscriptionQuotaView): number {
  const total = quota.total_bytes ?? 0;
  return Math.max(0, total - quotaRemaining(quota));
}

function packageQuotaLabel(pkg: SubscriptionPackageView): string | null {
  if (pkg.total_bytes > 0) return null;
  if (pkg.revoked) return "Revoked";
  if (pkg.quotas.length > 0 && pkg.quotas.every((quota) => quota.burned)) {
    return "Burned";
  }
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
  const extension =
    option.protocol === "openvpn"
      ? "ovpn"
      : option.protocol === "shadowsocks"
          || option.protocol === "hysteria2"
          || option.protocol === "socks"
          || option.protocol === "http"
          || option.protocol === "mixed"
        ? "txt"
        : "conf";
  const kind =
    option.protocol === "openvpn"
      ? "openvpn"
      : option.protocol === "wireguard" || option.protocol === "amneziawg"
        ? "wireguard"
        : option.protocol;
  return `${slug(profileBase(profile))}-${index}-${kind}.${extension}`;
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

function ProtocolIcon(props: { protocol: string; size?: number }) {
  const size = () => props.size ?? 24;
  if (props.protocol === "openvpn") {
    return (
      <svg
        width={size()}
        height={size()}
        viewBox="0 0 32 32"
        fill="currentColor"
        aria-hidden="true"
      >
        <path d="M16 0.484c-8.818 0-16 7.109-16 15.865 0 5.813 3.146 10.87 7.859 13.604l1.026-6.766c-1.568-1.724-2.448-3.964-2.458-6.292 0-5.198 4.24-9.438 9.505-9.438s9.5 4.24 9.5 9.438c0 2.458-0.953 4.646-2.458 6.359l1.026 6.771c4.786-2.734 8-7.87 8-13.677 0-8.755-7.182-15.865-16-15.865zM15.932 11.359c-2.797-0.005-5.068 2.266-5.063 5.063-0.010 2.109 1.302 4 3.281 4.719l-1.979 10.391h7.521l-1.911-10.391c1.844-0.755 3.214-2.531 3.214-4.719 0.005-2.797-2.266-5.068-5.063-5.063z" />
      </svg>
    );
  }
  if (props.protocol === "wireguard" || props.protocol === "amneziawg") {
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

export function SubscriptionPage(props: { packageId: string; token: string }) {
  const [data] = createResource(async () => {
    const response = await fetch(
      `/sub/${encodeURIComponent(props.packageId)}/${encodeURIComponent(props.token)}?format=json`,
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

  const packages = (): SubscriptionPackageView[] => data()?.packages ?? [];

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

  const protocolView = () => {
    const current = viewer();
    return current?.kind === "protocol" ? current : null;
  };

  const viewerTitle = () => {
    const current = viewer();
    if (!current) return "";
    if (current.kind === "url") return "Subscription URL";
    if (current.kind === "details") {
      return `${current.package.name ?? current.package.package_id} details`;
    }
    if (current.kind === "protocol") {
      return `How to connect · ${protocolLabel(current.protocol)}`;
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

  function openDetails(pkg: SubscriptionPackageView) {
    setViewer({ kind: "details", package: pkg });
    setConfig(null);
    setConfigError(null);
    setQrSvg(null);
    setQrError(null);
  }

  function openProtocolInfo(protocol: string) {
    setViewer({ kind: "protocol", protocol });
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
                <p class="muted small mono">
                  {window.location.origin}
                  {view().subscription_url}
                </p>
                <div class="sub-actions">
                  <button type="button" class="sub-action" onClick={copyUrl}>
                    <Icon name="copy" size={15} /> Copy sub URL
                  </button>
                  <a class="sub-action" href={`${view().subscription_url}?format=links`}>
                    <Icon name="link" size={15} /> v2rayNG links
                  </a>
                  <button type="button" class="sub-action" onClick={openUrl}>
                    <Icon name="eye" size={15} /> QR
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
                          <Show
                            when={pkg.expires_at}
                            fallback={
                              <Show when={pkg.total_bytes > 0}>
                                <span>Starts when active</span>
                              </Show>
                            }
                          >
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
                            gradientId={`quota-gradient-${pkg.channel_id}-${pkg.package_id}`}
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
                              <h3>
                                <ProtocolIcon protocol={section.protocol} />
                                {protocolLabel(section.protocol)}
                              </h3>
                              <button
                                type="button"
                                class="sub-info-button"
                                onClick={() => openProtocolInfo(section.protocol)}
                                title={`About ${protocolLabel(section.protocol)}`}
                                aria-label={`About ${protocolLabel(section.protocol)}`}
                              >
                                <Icon name="info" size={15} />
                              </button>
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
                  No packages are attached to this subscription.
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
                      ? "Every quota under this package."
                      : viewer()?.kind === "protocol"
                        ? "Use a compatible client to import this profile."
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
            <Show when={protocolView()}>
              {(current) => {
                const guide = protocolGuide(current().protocol);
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
                  <For each={pkg().quotas}>
                    {(quota) => {
                      const status = quotaStatus(quota);
                      return (
                        <article
                          class={`sub-item sub-grant-item ${quota.queued ? "queued" : ""}`}
                        >
                          <div class="sub-grant-body">
                            <div class="sub-item-head">
                              <strong class="mono">Quota #{quota.quota_id}</strong>
                              <span class={`sub-badge ${status.tone}`}>
                                {status.label}
                              </span>
                            </div>
                            <div class="sub-meta">
                              <Show
                                when={(quota.total_bytes ?? 0) > 0}
                                fallback={<span>Access only</span>}
                              >
                                <span>
                                  {formatBytes(quotaUsed(quota))} used of{" "}
                                  {formatBytes(quota.total_bytes ?? 0)}
                                </span>
                                <span>
                                  {formatBytes(quotaRemaining(quota))}{" "}
                                  remaining
                                </span>
                              </Show>
                              <Show
                                when={quota.queued}
                                fallback={
                                  <span>
                                    Expires {formatDate(quota.expires_at)}
                                  </span>
                                }
                              >
                                <span>Starts when active</span>
                              </Show>
                            </div>
                          </div>
                          <Show when={(quota.total_bytes ?? 0) > 0}>
                            <QuotaRing
                              total={quota.total_bytes ?? 0}
                              remaining={quotaRemaining(quota)}
                              size="sm"
                              gradientId={`quota-gradient-${quota.quota_id}`}
                              center={`${Math.round(
                                percent(
                                  quotaRemaining(quota),
                                  quota.total_bytes ?? 0,
                                ),
                              )}%`}
                              caption={quota.queued ? "queued" : "remaining"}
                            />
                          </Show>
                        </article>
                      );
                    }}
                  </For>
                </div>
              )}
            </Show>

            <Show when={viewer()?.kind === "url"}>
              <div class="sub-url">
                <code class="mono">
                  {window.location.origin}
                  {data()?.subscription_url}
                </code>
                <button type="button" class="sub-action" onClick={copyUrl}>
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
