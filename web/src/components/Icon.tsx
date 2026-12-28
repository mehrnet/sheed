const icons: Record<string, string[]> = {
  dashboard: ["M3 3h7v7H3z", "M14 3h7v7h-7z", "M3 14h7v7H3z", "M14 14h7v7h-7z"],
  users: ["M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2", "M9 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8", "M22 21v-2a4 4 0 0 0-3-3.87", "M16 3.13a4 4 0 0 1 0 7.75"],
  ticket: ["M3 9a3 3 0 0 1 0-6h18a3 3 0 0 1 0 6", "M3 15a3 3 0 0 0 0 6h18a3 3 0 0 0 0-6", "M13 3v18", "M9 8h.01", "M9 16h.01"],
  server: ["M4 4h16v6H4z", "M4 14h16v6H4z", "M8 7h.01", "M8 17h.01"],
  key: ["M21 2l-2 2", "M15.5 8.5l3 3", "M10 14a5 5 0 1 1-7-7 5 5 0 0 1 7 7z", "M10 14l3 3", "M13 17l3-3", "M16 20l4-4"],
  lock: ["M5 11h14v10H5z", "M8 11V7a4 4 0 0 1 8 0v4"],
  code: ["M16 18l6-6-6-6", "M8 6l-6 6 6 6"],
  search: ["M11 19a8 8 0 1 0 0-16 8 8 0 0 0 0 16z", "M21 21l-4.35-4.35"],
  refresh: ["M21 12a9 9 0 0 1-15 6.7L3 16", "M3 12a9 9 0 0 1 15-6.7L21 8", "M3 21v-5h5", "M21 3v5h-5"],
  logout: ["M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4", "M16 17l5-5-5-5", "M21 12H9"],
  "chevron-left": ["M15 18l-6-6 6-6"],
  "chevron-right": ["M9 18l6-6-6-6"],
  alert: ["M10.3 3.9L1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z", "M12 9v4", "M12 17h.01"],
  check: ["M20 6L9 17l-5-5"],
  wifi: ["M5 12.5a10 10 0 0 1 14 0", "M8.5 16a5 5 0 0 1 7 0", "M2 9a15 15 0 0 1 20 0", "M12 20h.01"],
  "wifi-off": ["M2 2l20 20", "M8.5 16a5 5 0 0 1 7 0", "M5 12.5a10 10 0 0 1 4-2.3", "M15 10.2a10 10 0 0 1 4 2.3", "M2 9a15 15 0 0 1 4-2.7", "M18 6.3A15 15 0 0 1 22 9", "M12 20h.01"],
  activity: ["M22 12h-4l-3 9L9 3l-3 9H2"],
  plus: ["M12 5v14", "M5 12h14"],
  minus: ["M5 12h14"],
  x: ["M18 6L6 18", "M6 6l12 12"],
  "arrow-right": ["M5 12h14", "M13 6l6 6-6 6"],
  "arrow-up": ["M12 20V4", "M6 10l6-6 6 6"],
  "arrow-down": ["M12 4v16", "M6 14l6 6 6-6"],
  copy: ["M8 8h12v12H8z", "M16 8V4H4v12h4"],
  shield: ["M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"],
  database: ["M12 8c4.4 0 8-1.3 8-3s-3.6-3-8-3-8 1.3-8 3 3.6 3 8 3z", "M4 5v14c0 1.7 3.6 3 8 3s8-1.3 8-3V5", "M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3"],
  clock: ["M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20z", "M12 6v6l4 2"],
  sun: ["M12 17a5 5 0 1 0 0-10 5 5 0 0 0 0 10z", "M12 1v2", "M12 21v2", "M4.2 4.2l1.4 1.4", "M18.4 18.4l1.4 1.4", "M1 12h2", "M21 12h2", "M4.2 19.8l1.4-1.4", "M18.4 5.6l1.4-1.4"],
  moon: ["M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z"],
  globe: ["M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20z", "M2 12h20", "M12 2a15.3 15.3 0 0 1 0 20", "M12 2a15.3 15.3 0 0 0 0 20"],
  palette: ["M12 22a10 10 0 1 1 0-20c6 0 9 4 9 8 0 3-2 5-5 5h-2a2 2 0 0 0-1.5 3.3A2 2 0 0 1 12 22z", "M7.5 10.5h.01", "M10 7h.01", "M14 7h.01", "M16.5 10.5h.01"],
  "chevron-down": ["M6 9l6 6 6-6"],
  user: ["M20 21a8 8 0 0 0-16 0", "M12 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8"],
  template: ["M21 8l-9-5-9 5 9 5 9-5z", "M3 8v8l9 5 9-5V8", "M12 13v8"],
  list: ["M8 6h13", "M8 12h13", "M8 18h13", "M3 6h.01", "M3 12h.01", "M3 18h.01"],
  "user-plus": ["M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2", "M9 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8", "M19 8v6", "M22 11h-6"],
  "quota-plus": ["M21 8l-9-5-9 5 9 5 9-5z", "M3 8v8l9 5 9-5V8", "M12 13v8", "M16 16v6", "M19 19h-6"],
  wallet: ["M20 7H5a2 2 0 0 1 0-4h13v4", "M3 5v14a2 2 0 0 0 2 2h15V7H5a2 2 0 0 1-2-2z", "M16 13h.01"],
  flame: ["M12 22c4 0 7-3 7-7 0-4-3-6-4-9-1 2-2 3-4 4 0-3-2-5-3-7-1 4-5 7-5 12 0 4 3 7 6 7z"],
  link: ["M10 13a5 5 0 0 0 7.5.5l2-2a5 5 0 0 0-7-7l-1 1", "M14 11a5 5 0 0 0-7.5-.5l-2 2a5 5 0 0 0 7 7l1-1"],
  unlink: ["M9 17H7a5 5 0 0 1 0-10h2", "M15 7h2a5 5 0 0 1 0 10h-2", "M8 12h8", "M4 4l16 16"],
  "server-plus": ["M4 4h16v6H4z", "M4 14h9v6H4z", "M8 7h.01", "M8 17h.01", "M18 14v6", "M15 17h6"],
  "shield-off": ["M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z", "M4 4l16 16"],
  power: ["M18.36 6.64a9 9 0 1 1-12.73 0", "M12 2v10"],
  eye: ["M1 12s4-7 11-7 11 7 11 7-4 7-11 7S1 12 1 12z", "M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6z"],
  bell: ["M18 8a6 6 0 0 0-12 0c0 7-3 9-3 9h18s-3-2-3-9", "M13.7 21a2 2 0 0 1-3.4 0"],
  "key-plus": ["M21 2l-2 2", "M15.5 8.5l3 3", "M10 14a5 5 0 1 1-7-7 5 5 0 0 1 7 7z", "M10 14l3 3", "M13 17l3-3", "M16 20l4-4", "M19 2v6", "M22 5h-6"],
  info: ["M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20z", "M12 16v-4", "M12 8h.01"],
  download: ["M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4", "M7 10l5 5 5-5", "M12 15V3"],
  pause: ["M10 4H6v16h4z", "M18 4h-4v16h4z"],
  play: ["M6 4l14 8-14 8z"],
  fingerprint: ["M12 10a2 2 0 0 1 2 2c0 3-1 5-2 6", "M8.5 8.5A5 5 0 0 1 17 12c0 4-1.5 6.5-3 8", "M5 12a7 7 0 0 1 12-5", "M12 4a8 8 0 0 1 8 8c0 5-1 7-2 9", "M4 20c1-2 2-4 2-8a6 6 0 0 1 .5-2.5", "M8 20c.7-1.5 1-3 1-5a3 3 0 0 1 3-3"],
  receipt: ["M4 2v20l2-1 2 1 2-1 2 1 2-1 2 1 2-1 2 1V2l-2 1-2-1-2 1-2-1-2 1-2-1-2 1z", "M8 7h8", "M8 11h8", "M8 15h5"],
  more: ["M5 12h.01", "M12 12h.01", "M19 12h.01"],
  filter: ["M22 3H2l8 9.46V19l4 2v-8.54L22 3z"],
  route: ["M4 19h4a2 2 0 0 0 2-2v-4a2 2 0 0 1 2-2h4a2 2 0 0 0 2-2V5", "M4 19a2 2 0 1 0 0-4 2 2 0 0 0 0 4", "M20 5a2 2 0 1 0 0-4 2 2 0 0 0 0 4"],
};

// The visual language follows the old control app: most icons come from its
// Lucide-style sprite (see IconSprite), with a few app-specific fallbacks.
const OLD_ICON_IDS: Record<string, string> = {
  dashboard: "overview",
  users: "groups",
  ticket: "tag",
  server: "server",
  key: "key",
  search: "search",
  refresh: "refresh",
  logout: "logout",
  "chevron-left": "chevron-left",
  "chevron-right": "chevron-right",
  "chevron-down": "chevron-down",
  alert: "alert-circle",
  check: "check",
  activity: "activity",
  plus: "plus",
  minus: "minus",
  x: "x",
  "arrow-right": "arrow-right",
  shield: "shield",
  database: "server",
  clock: "clock",
  sun: "sun",
  moon: "moon",
  contrast: "contrast",
  globe: "globe",
  palette: "settings",
  settings: "settings",
  user: "user",
  template: "invoice",
  list: "book",
  "user-plus": "groups",
  wallet: "wallet",
  flame: "spark",
  link: "link",
  eye: "eye",
  "eye-off": "eye-off",
  info: "info",
  download: "download",
  play: "play",
  receipt: "invoice",
  more: "more-horizontal",
  filter: "sliders",
  route: "route",
  bell: "inbox",
};

export function actionIcon(id: string): string {
  switch (id) {
    case "server.status": return "activity";
    case "subscriptions.list": return "list";
    case "subscriptions.get": return "eye";
    case "subscriptions.create_empty": return "user-plus";
    case "subscriptions.activate_quota": return "quota-plus";
    case "subscriptions.update_quota": return "template";
    case "subscriptions.set_billing_mode": return "wallet";
    case "subscriptions.burn_quota": return "flame";
    case "subscriptions.void_quota": return "shield-off";
    case "subscriptions.apply_template": return "quota-plus";
    case "subscriptions.rotate_token": return "refresh";
    case "subscriptions.set_access_group": return "globe";
    case "subscriptions.assign": return "link";
    case "subscriptions.unassign": return "unlink";
    case "vouchers.redeem": return "ticket";
    case "vouchers.products.list": return "list";
    case "vouchers.redemptions.list": return "receipt";
    case "vouchers.products.set": return "link";
    case "vouchers.products.delete": return "x";
    case "nodes.list": return "server";
    case "nodes.provision": return "server-plus";
    case "api_keys.list": return "key";
    case "api_keys.update": return "key";
    case "api_keys.delete": return "trash";
    case "nodes.revoke": return "shield-off";
    case "nodes.drain": return "power";
    case "nodes.sync": return "refresh";
    case "nodes.update": return "download";
    case "panel.update.check": return "refresh";
    case "panel.update.set_mirror": return "link";
    case "panel.update.start": return "download";
    case "inbounds.list": return "globe";
    case "inbounds.get": return "eye";
    case "inbounds.import": return "plus";
    case "inbounds.assign": return "link";
    case "inbounds.set_enabled": return "power";
    case "inbounds.delete": return "x";
    case "jobs.list": return "list";
    case "jobs.get": return "eye";
    case "jobs.replay": return "refresh";
    case "routing.graph": return "route";
    case "api_keys.create": return "key-plus";
    case "access_groups.list": return "globe";
    case "access_groups.get": return "eye";
    case "access_groups.import": return "plus";
    case "access_groups.set_access": return "link";
    case "access_groups.delete": return "x";
    case "provisioning_templates.list": return "template";
    case "provisioning_templates.get": return "eye";
    case "provisioning_templates.import": return "plus";
    case "provisioning_templates.delete": return "x";
    default:
      if (id.startsWith("nodes.")) return "server";
      if (id.startsWith("inbounds.")) return "globe";
      if (id.startsWith("vouchers.")) return "ticket";
      if (id.startsWith("access.")) return "key";
      if (id.startsWith("jobs.")) return "activity";
      if (id.startsWith("routing.")) return "route";
      if (id.startsWith("subscriptions.")) return "users";
      if (id.startsWith("access_groups.")) return "globe";
      if (id.startsWith("provisioning_templates.")) return "template";
      return "activity";
  }
}

export function Icon(props: { name: string; size?: number; class?: string }) {
  const spriteId = () => OLD_ICON_IDS[props.name];
  const paths = () => icons[props.name] ?? icons.activity;
  return (
    <svg
      class={props.class}
      width={props.size ?? 20}
      height={props.size ?? 20}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      stroke-width="2"
      stroke-linecap="round"
      stroke-linejoin="round"
      aria-hidden="true"
    >
      {spriteId() ? (
        <use href={`#sheed-icon-${spriteId()}`} />
      ) : (
        paths().map((d) => <path d={d} />)
      )}
    </svg>
  );
}
