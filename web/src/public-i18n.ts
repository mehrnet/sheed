import { locale } from "./i18n";

type Vars = Record<string, string | number>;

const en: Record<string, string> = {
  "page.title": "sheed · subscription",
  "language.label": "Language",
  "loading": "Loading subscription…",
  "loadError":
    "Could not load this subscription ({error}). Check that the link is complete and still active.",
  "subscription": "Subscription",
  "subscriptionNumber": "Subscription #{id}",
  "copySubUrl": "Copy sub URL",
  "v2rayLinks": "v2ray links",
  "qr": "QR",
  "noByteQuota": "No byte quota",
  "usedOf": "{used} used of {total}",
  "remaining": "{value} remaining",
  "remainingCaption": "remaining",
  "remainingQuota": "Remaining quota",
  "noExpiry": "No expiry",
  "unlimited": "Unlimited",
  "days": "{count} days",
  "hours": "{count}h",
  "expires": "Expires {date}",
  "startsWhenActive": "Starts when active",
  "status.revoked": "revoked",
  "status.active": "active",
  "status.burned": "burned",
  "status.exhausted": "exhausted",
  "status.expired": "expired",
  "status.queued": "queued",
  "status.paused": "paused",
  "accessOnly": "Access only",
  "details": "Details",
  "about": "About {protocol}",
  "download": "Download",
  "viewQr": "View / QR",
  "noConfigs": "No configs available for this subscription yet.",
  "noProfiles": "No profiles are attached to this subscription.",
  "subscriptionUrl": "Subscription URL",
  "subscriptionDetails": "{name} details",
  "quotaCount": "{count} quotas",
  "connectTitle": "How to connect · {protocol}",
  "urlSubtitle": "Scan this with your client, or copy the link.",
  "shareSubtitle": "Scan this with the app, or copy the URL.",
  "v2rayngSubtitle":
    "v2rayNG cannot import v2ray-plugin from an ss:// link. Import this Xray JSON config instead.",
  "qrUrlFallback":
    "This profile is too large for a practical QR code, so the QR contains the download URL.",
  "detailsSubtitle": "Every quota under this subscription.",
  "protocolSubtitle": "Use a compatible client to import this profile.",
  "profileSubtitle": "Scan this with the app, or use the text below.",
  "close": "Close",
  "loadingProfile": "Loading profile…",
  "profileError": "Could not load the profile: {error}",
  "qrTooLarge":
    "This profile is too large for a QR code. Use the download button instead.",
  "quota": "Quota #{id}",
  "copy": "Copy",
  "footer":
    "Powered by sheed · quota is updated from node usage reports.",
  "evidence.eyebrow": "Observed",
  "evidence.title": "Usage and access evidence",
  "evidence.note":
    "These are direct observations from the panel and node cores. Quota usage is aggregated hourly; source-IP visibility depends on the protocol, NAT, and any proxy in front of the node. No fetch-to-session pairing or device identity is inferred.",
  "evidence.retention": "Retained for {days} days",
  "evidence.usageTitle": "Quota usage windows",
  "evidence.usageEmpty": "No quota usage windows have been recorded yet.",
  "evidence.ipTitle": "Source-IP access windows",
  "evidence.ipEmpty":
    "No source-IP access windows have been recorded yet. Not every protocol reports client addresses.",
  "evidence.window": "Window",
  "evidence.usage": "Usage",
  "evidence.protocol": "Protocol",
  "evidence.ip": "Source IP",

  "guide.amneziawg.summary":
    "AmneziaWG is a WireGuard-compatible tunnel with traffic obfuscation for restrictive networks. Use the AmneziaWG app, not a plain WireGuard app.",
  "guide.amneziawg.compatible.note":
    "Use the AmneziaWG app on Windows, macOS, Linux, Android, or iOS.",
  "guide.amneziawg.hint":
    "Download the .conf file and import it into the client. If your client accepts share links, you can use the wireguard:// link instead.",

  "guide.openvpn.summary":
    "OpenVPN is a mature VPN protocol supported by most desktop and mobile operating systems. The client certificate and key are embedded in this profile.",
  "guide.openvpn.connect.note":
    "Official client for Windows, macOS, Android, and iOS.",
  "guide.openvpn.tunnelblick.note": "OpenVPN client for macOS.",
  "guide.openvpn.gui.note": "OpenVPN client for Windows.",
  "guide.openvpn.hint":
    "Download the .ovpn file and import it into your OpenVPN client. No separate certificate files are needed.",

  "guide.shadowsocks.summary":
    "Shadowsocks is a lightweight encrypted proxy. This profile uses Shadowsocks 2022, so the client must support 2022-blake3 methods.",
  "guide.shadowsocks.v2rayng.note":
    "Android client with Shadowsocks 2022 support.",
  "guide.shadowsocks.hiddify.note":
    "Windows, macOS, Linux, Android, and iOS.",
  "guide.shadowsocks.nekobox.note":
    "Android client with Shadowsocks 2022 support; NekoRay is the Windows counterpart.",
  "guide.shadowsocks.hint":
    "Import the ss:// link or add the subscription URL. If the link asks for v2ray-plugin/WebSocket support, use a client that bundles the plugin.",

  "guide.hysteria2.summary":
    "Hysteria 2 is a QUIC-based proxy designed for high speed on unstable or high-latency networks. The link includes the TLS server name and certificate pin.",
  "guide.hysteria2.hiddify.note":
    "Windows, macOS, Linux, Android, and iOS.",
  "guide.hysteria2.nekobox.note":
    "Android client with Hysteria 2 support; NekoRay is the Windows counterpart.",
  "guide.hysteria2.singbox.note": "Cross-platform client and core.",
  "guide.hysteria2.official.note": "Official Hysteria client.",
  "guide.hysteria2.hint":
    "Import the hysteria2:// link or add the subscription URL. Keep the TLS server name and certificate pin exactly as provided.",

  "guide.wireguard.summary":
    "WireGuard is a modern, fast VPN tunnel. Use any official WireGuard client that can import a .conf file.",
  "guide.wireguard.official.note":
    "Official client for Windows, macOS, Linux, Android, and iOS.",
  "guide.wireguard.hint":
    "Download the .conf file and import it into the WireGuard app. If your client accepts share links, you can use the wireguard:// link instead.",

  "guide.proxy.summary":
    "This endpoint is a SOCKS5 or HTTP proxy. It does not add encryption by itself.",
  "guide.mixed.summary":
    "This endpoint accepts both SOCKS5 and HTTP proxy connections. It does not add encryption by itself.",
  "guide.proxy.system.note":
    "Use the proxy host, port, and credentials in your operating system or browser.",
  "guide.proxy.client.note":
    "Clients that can import a proxy URI or subscription URL.",
  "guide.proxy.desktop.note":
    "Desktop tools for routing traffic through a proxy.",
  "guide.proxy.hint":
    "Import the proxy URI or enter the host and port manually. Add the username and password if the endpoint requires authentication.",

  "guide.generic.summary":
    "Import this profile in a client that supports the protocol shown above.",
  "guide.generic.client.note":
    "Use the client recommended by the protocol maintainer.",
  "guide.generic.hint":
    "Use the Download button for a config file, or import the share link shown in View / QR.",
};

const fa: Record<string, string> = {
  "page.title": "sheed · اشتراک",
  "language.label": "زبان",
  "loading": "در حال بارگذاری اشتراک…",
  "loadError":
    "بارگذاری این اشتراک ممکن نشد ({error}). مطمئن شوید پیوند کامل و هنوز فعال است.",
  "subscription": "اشتراک",
  "subscriptionNumber": "اشتراک #{id}",
  "copySubUrl": "کپی نشانی اشتراک",
  "v2rayLinks": "لینک‌های v2ray",
  "qr": "کد QR",
  "noByteQuota": "بدون سهمیه حجمی",
  "usedOf": "{used} مصرف‌شده از {total}",
  "remaining": "{value} باقی‌مانده",
  "remainingCaption": "باقی‌مانده",
  "remainingQuota": "سهمیه باقی‌مانده",
  "noExpiry": "بدون انقضا",
  "unlimited": "نامحدود",
  "days": "{count} روز",
  "hours": "{count} ساعت",
  "expires": "انقضا {date}",
  "startsWhenActive": "با فعال‌شدن آغاز می‌شود",
  "status.revoked": "لغوشده",
  "status.active": "فعال",
  "status.burned": "سوخته",
  "status.exhausted": "تمام‌شده",
  "status.expired": "منقضی‌شده",
  "status.queued": "در صف",
  "status.paused": "متوقف",
  "accessOnly": "فقط دسترسی",
  "details": "جزئیات",
  "about": "درباره {protocol}",
  "download": "دانلود",
  "viewQr": "نمایش / QR",
  "noConfigs": "هنوز پیکربندی‌ای برای این اشتراک موجود نیست.",
  "noProfiles": "هیچ پروفایلی به این اشتراک متصل نیست.",
  "subscriptionUrl": "نشانی اشتراک",
  "subscriptionDetails": "جزئیات {name}",
  "quotaCount": "{count} سهمیه",
  "connectTitle": "نحوه اتصال · {protocol}",
  "urlSubtitle": "این را با کلاینت خود اسکن کنید یا پیوند را کپی کنید.",
  "shareSubtitle": "این را با برنامه اسکن کنید یا نشانی را کپی کنید.",
  "v2rayngSubtitle":
    "v2rayNG نمی‌تواند v2ray-plugin را از پیوند ss:// وارد کند. این پیکربندی JSON Xray را وارد کنید.",
  "qrUrlFallback":
    "این پروفایل برای کد QR عملی بزرگ‌تر از حد است؛ بنابراین کد QR نشانی دانلود را در خود دارد.",
  "detailsSubtitle": "همه سهمیه‌های این اشتراک.",
  "protocolSubtitle": "این پروفایل را در یک کلاینت سازگار وارد کنید.",
  "profileSubtitle": "این را با برنامه اسکن کنید یا از متن زیر استفاده کنید.",
  "close": "بستن",
  "loadingProfile": "در حال بارگذاری پروفایل…",
  "profileError": "بارگذاری پروفایل ممکن نشد: {error}",
  "qrTooLarge":
    "این پروفایل برای کد QR بزرگ‌تر از حد است. از دکمه دانلود استفاده کنید.",
  "quota": "سهمیه #{id}",
  "copy": "کپی",
  "footer":
    "قدرت‌گرفته از sheed · سهمیه با گزارش مصرف نودها به‌روزرسانی می‌شود.",
  "evidence.eyebrow": "مشاهده‌شده",
  "evidence.title": "شواهد مصرف و دسترسی",
  "evidence.note":
    "این‌ها مشاهده‌های مستقیم پنل و هسته‌های نود هستند. مصرف سهمیه به‌صورت ساعتی تجمیع می‌شود؛ مشاهدهٔ آی‌پی مبدأ به پروتکل، NAT و پراکسی جلوی نود بستگی دارد. هیچ تطبیق دریافت اشتراک با نشست یا تشخیص هویت دستگاه انجام نمی‌شود.",
  "evidence.retention": "نگهداری برای {days} روز",
  "evidence.usageTitle": "بازه‌های مصرف سهمیه",
  "evidence.usageEmpty": "هنوز بازهٔ مصرف سهمیه‌ای ثبت نشده است.",
  "evidence.ipTitle": "بازه‌های دسترسی آی‌پی مبدأ",
  "evidence.ipEmpty":
    "هنوز بازهٔ دسترسی آی‌پی مبدأ ثبت نشده است. همهٔ پروتکل‌ها نشانی کلاینت را گزارش نمی‌کنند.",
  "evidence.window": "بازه",
  "evidence.usage": "مصرف",
  "evidence.protocol": "پروتکل",
  "evidence.ip": "آی‌پی مبدأ",

  "guide.amneziawg.summary":
    "AmneziaWG یک تونل سازگار با WireGuard همراه با پنهان‌سازی ترافیک برای شبکه‌های محدود است. از برنامه AmneziaWG استفاده کنید، نه WireGuard ساده.",
  "guide.amneziawg.compatible.note":
    "از هر کلاینتی استفاده کنید که پروفایل پنهان‌سازی AmneziaWG را پشتیبانی کند.",
  "guide.amneziawg.hint":
    "فایل .conf را دانلود و در کلاینت وارد کنید. اگر کلاینت پیوند اشتراک‌پذیر می‌پذیرد، می‌توانید از پیوند wireguard:// استفاده کنید.",

  "guide.openvpn.summary":
    "OpenVPN یک پروتکل VPN بالغ است که بیشتر سیستم‌عامل‌های دسکتاپ و موبایل از آن پشتیبانی می‌کنند. گواهی و کلید کلاینت داخل این پروفایل قرار دارد.",
  "guide.openvpn.connect.note":
    "کلاینت رسمی برای ویندوز، مک‌اواس، اندروید و iOS.",
  "guide.openvpn.tunnelblick.note": "کلاینت OpenVPN برای مک‌اواس.",
  "guide.openvpn.gui.note": "کلاینت OpenVPN برای ویندوز.",
  "guide.openvpn.hint":
    "فایل .ovpn را دانلود و در کلاینت OpenVPN وارد کنید. نیازی به فایل گواهی جداگانه نیست.",

  "guide.shadowsocks.summary":
    "Shadowsocks یک پروکسی سبک و رمزنگاری‌شده است. این پروفایل از Shadowsocks 2022 استفاده می‌کند، بنابراین کلاینت باید از روش‌های 2022-blake3 پشتیبانی کند.",
  "guide.shadowsocks.v2rayng.note":
    "کلاینت اندروید با پشتیبانی از Shadowsocks 2022.",
  "guide.shadowsocks.hiddify.note":
    "ویندوز، مک‌اواس، لینوکس، اندروید و iOS.",
  "guide.shadowsocks.nekobox.note":
    "کلاینت اندروید با پشتیبانی از Shadowsocks 2022؛ NekoRay نسخه ویندوز است.",
  "guide.shadowsocks.hint":
    "فایل .txt دانلودشده را در کلاینت باز کنید، پیوند ss:// را وارد کنید، یا نشانی اشتراک را اضافه کنید.",

  "guide.hysteria2.summary":
    "Hysteria 2 یک پروکسی مبتنی بر QUIC است که برای سرعت بالا در شبکه‌های ناپایدار یا با تأخیر بالا طراحی شده است. پیوند شامل نام سرور TLS و پین گواهی است.",
  "guide.hysteria2.hiddify.note":
    "ویندوز، مک‌اواس، لینوکس، اندروید و iOS.",
  "guide.hysteria2.nekobox.note":
    "کلاینت اندروید با پشتیبانی از Hysteria 2؛ NekoRay نسخه ویندوز است.",
  "guide.hysteria2.singbox.note": "کلاینت و هسته چندسکویی.",
  "guide.hysteria2.official.note": "کلاینت رسمی Hysteria.",
  "guide.hysteria2.hint":
    "پیوند hysteria2:// را وارد کنید یا نشانی اشتراک را اضافه کنید. نام سرور TLS و پین گواهی را دقیقاً همان‌طور که داده شده نگه دارید.",

  "guide.wireguard.summary":
    "WireGuard یک تونل VPN مدرن و سریع است. از هر کلاینت رسمی WireGuard که فایل .conf را وارد می‌کند استفاده کنید.",
  "guide.wireguard.official.note":
    "کلاینت رسمی برای ویندوز، مک‌اواس، لینوکس، اندروید و iOS.",
  "guide.wireguard.hint":
    "فایل .conf را دانلود و در برنامه WireGuard وارد کنید. اگر کلاینت پیوند اشتراک‌پذیر می‌پذیرد، می‌توانید از پیوند wireguard:// استفاده کنید.",

  "guide.proxy.summary":
    "این نقطه پایانی یک پروکسی SOCKS5 یا HTTP است و به‌خودی‌خود رمزنگاری اضافه نمی‌کند.",
  "guide.mixed.summary":
    "این نقطه پایانی هم SOCKS5 و هم HTTP را می‌پذیرد و به‌خودی‌خود رمزنگاری اضافه نمی‌کند.",
  "guide.proxy.system.note":
    "از میزبان، درگاه و اطلاعات ورود پروکسی در سیستم‌عامل یا مرورگر خود استفاده کنید.",
  "guide.proxy.client.note":
    "کلاینت‌هایی که می‌توانند نشانی پروکسی یا اشتراک را وارد کنند.",
  "guide.proxy.desktop.note":
    "ابزارهای دسکتاپ برای عبور ترافیک از پروکسی.",
  "guide.proxy.hint":
    "نشانی پروکسی را وارد کنید یا میزبان و درگاه را دستی بزنید. اگر نقطه پایانی احراز هویت دارد، نام کاربری و رمز عبور را اضافه کنید.",

  "guide.generic.summary":
    "این پروفایل را در کلاینتی وارد کنید که از پروتکل نشان‌داده‌شده پشتیبانی می‌کند.",
  "guide.generic.client.note":
    "از کلاینتی استفاده کنید که نگه‌دارنده پروتکل پیشنهاد می‌کند.",
  "guide.generic.hint":
    "برای دریافت فایل پیکربندی از دکمه دانلود استفاده کنید، یا پیوند اشتراک‌پذیر را از نمایش / QR وارد کنید.",
};

export function pt(key: string, vars?: Vars): string {
  const messages = locale() === "fa" ? fa : en;
  let text = messages[key] ?? en[key] ?? key;
  if (vars) {
    for (const [name, value] of Object.entries(vars)) {
      const rendered = String(value);
      const isolated =
        locale() === "fa" && /[A-Za-z0-9]/.test(rendered)
          ? `\u2066${rendered}\u2069`
          : rendered;
      text = text.replaceAll(`{${name}}`, isolated);
    }
  }
  return text;
}

interface GuideClientSpec {
  key: string;
  name: string;
  url?: string;
}

const guideSpecs: Record<
  string,
  { clients: GuideClientSpec[]; summaryKey: string; hintKey: string }
> = {
  amneziawg: {
    summaryKey: "guide.amneziawg.summary",
    hintKey: "guide.amneziawg.hint",
    clients: [
      {
        key: "guide.amneziawg.compatible.note",
        name: "AmneziaWG",
      },
    ],
  },
  openvpn: {
    summaryKey: "guide.openvpn.summary",
    hintKey: "guide.openvpn.hint",
    clients: [
      {
        key: "guide.openvpn.connect.note",
        name: "OpenVPN Connect",
        url: "https://openvpn.net/client/",
      },
      {
        key: "guide.openvpn.tunnelblick.note",
        name: "Tunnelblick",
        url: "https://tunnelblick.net/",
      },
      {
        key: "guide.openvpn.gui.note",
        name: "OpenVPN GUI",
        url: "https://openvpn.net/community-downloads/",
      },
    ],
  },
  shadowsocks: {
    summaryKey: "guide.shadowsocks.summary",
    hintKey: "guide.shadowsocks.hint",
    clients: [
      {
        key: "guide.shadowsocks.v2rayng.note",
        name: "v2rayNG",
        url: "https://github.com/2dust/v2rayNG",
      },
      {
        key: "guide.shadowsocks.hiddify.note",
        name: "Hiddify",
        url: "https://hiddify.com/",
      },
      {
        key: "guide.shadowsocks.nekobox.note",
        name: "NekoBox",
        url: "https://github.com/MatsuriDayo/NekoBoxForAndroid",
      },
    ],
  },
  hysteria2: {
    summaryKey: "guide.hysteria2.summary",
    hintKey: "guide.hysteria2.hint",
    clients: [
      {
        key: "guide.hysteria2.hiddify.note",
        name: "Hiddify",
        url: "https://hiddify.com/",
      },
      {
        key: "guide.hysteria2.nekobox.note",
        name: "NekoBox",
        url: "https://github.com/MatsuriDayo/NekoBoxForAndroid",
      },
      {
        key: "guide.hysteria2.singbox.note",
        name: "sing-box",
        url: "https://sing-box.sagernet.org/",
      },
      {
        key: "guide.hysteria2.official.note",
        name: "Hysteria 2 client",
        url: "https://v2.hysteria.network/",
      },
    ],
  },
  wireguard: {
    summaryKey: "guide.wireguard.summary",
    hintKey: "guide.wireguard.hint",
    clients: [
      {
        key: "guide.wireguard.official.note",
        name: "WireGuard",
        url: "https://www.wireguard.com/install/",
      },
    ],
  },
  proxy: {
    summaryKey: "guide.proxy.summary",
    hintKey: "guide.proxy.hint",
    clients: [
      {
        key: "guide.proxy.system.note",
        name: "System proxy settings",
      },
      {
        key: "guide.proxy.client.note",
        name: "Hiddify",
        url: "https://hiddify.com/",
      },
      {
        key: "guide.proxy.desktop.note",
        name: "Proxifier / SwitchyOmega",
      },
    ],
  },
  mixed: {
    summaryKey: "guide.mixed.summary",
    hintKey: "guide.proxy.hint",
    clients: [
      {
        key: "guide.proxy.system.note",
        name: "System proxy settings",
      },
      {
        key: "guide.proxy.client.note",
        name: "Hiddify",
        url: "https://hiddify.com/",
      },
      {
        key: "guide.proxy.desktop.note",
        name: "Proxifier / SwitchyOmega",
      },
    ],
  },
  generic: {
    summaryKey: "guide.generic.summary",
    hintKey: "guide.generic.hint",
    clients: [
      {
        key: "guide.generic.client.note",
        name: "Compatible client",
      },
    ],
  },
};

export interface PublicProtocolGuide {
  summary: string;
  clients: Array<{ name: string; note: string; url?: string }>;
  importHint: string;
}

export function publicProtocolGuide(protocol: string): PublicProtocolGuide {
  const spec = guideSpecs[protocol] ?? guideSpecs.generic;
  return {
    summary: pt(spec.summaryKey),
    clients: spec.clients.map((client) => ({
      name: client.name,
      note: pt(client.key),
      url: client.url,
    })),
    importHint: pt(spec.hintKey),
  };
}
