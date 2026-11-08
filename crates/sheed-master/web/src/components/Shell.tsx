import { For, Show, type JSX } from "solid-js";
import type { Manifest, NavItem } from "../types";
import type { RealtimeMode } from "../realtime";
import { path, navigate } from "../router";
import { ConnectionBadge } from "./ui";
import { Icon } from "./Icon";
import { AccountMenu } from "./AccountMenu";
import { NotificationBell } from "./Notifications";
import { t, tOr } from "../i18n";

export function Shell(props: {
  manifest: Manifest;
  mode: RealtimeMode;
  title: string;
  subtitle?: string;
  onLogout: () => void;
  refresh: number;
  children: JSX.Element;
}) {
  const navItems = () => [...props.manifest.navigation].sort((a, b) => a.order - b.order);
  const isActive = (item: NavItem) => {
    const current = path();
    if (item.id === "overview") return current === "/";
    if (item.id === "subscriptions") return current.startsWith("/subscriptions");
    return current === `/${item.id}` || current.startsWith(`/${item.id}/`);
  };

  return (
    <div class="app-shell">
      <header class="app-header">
        <button class="brand" onClick={() => navigate("/")} aria-label="sheed home">
          <span class="brand-mark"><Icon name="shield" size={20} /></span>
          <span class="brand-name">sheed</span>
        </button>

        <div class="header-center">
          <div class="header-title">{props.title}</div>
          <Show when={props.subtitle}>
            <div class="header-subtitle">{props.subtitle}</div>
          </Show>
        </div>

        <div class="header-actions">
          <ConnectionBadge mode={props.mode} />
          <NotificationBell manifest={props.manifest} refresh={props.refresh} />
          <AccountMenu principal={props.manifest.principal} onLogout={props.onLogout} />
        </div>
      </header>

      <main class="app-main">
        <div class="page">{props.children}</div>
      </main>

      <nav class="bottom-nav" aria-label={t("common.primaryNav")}>
        <div class="bottom-nav-inner">
          <For each={navItems()}>
            {(item) => (
              <button
                class={`bottom-nav-item ${isActive(item) ? "active" : ""}`}
                onClick={() => navigate(`/${item.id}`)}
                aria-current={isActive(item) ? "page" : undefined}
              >
                <Icon name={item.icon} size={20} />
                <span>{tOr(`nav.${item.id}`, item.label)}</span>
              </button>
            )}
          </For>
        </div>
      </nav>
    </div>
  );
}
