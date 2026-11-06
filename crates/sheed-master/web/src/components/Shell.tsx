import { For, Show, type JSX } from "solid-js";
import type { Manifest, NavItem } from "../types";
import type { RealtimeMode } from "../realtime";
import { path, navigate } from "../router";
import { ConnectionBadge } from "./ui";
import { Icon } from "./Icon";

export function Shell(props: {
  manifest: Manifest;
  mode: RealtimeMode;
  title: string;
  subtitle?: string;
  onLogout: () => void;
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
          <div class="user-chip" title={`${props.manifest.principal.username} · ${props.manifest.principal.role}`}>
            <span class="avatar">{props.manifest.principal.username.slice(0, 1).toUpperCase()}</span>
            <span class="user-meta">
              <span class="user-name">{props.manifest.principal.username}</span>
              <span class="user-role">{props.manifest.principal.role}</span>
            </span>
          </div>
          <button class="icon-button" onClick={props.onLogout} aria-label="Sign out" title="Sign out">
            <Icon name="logout" size={18} />
          </button>
        </div>
      </header>

      <main class="app-main">
        <div class="page">{props.children}</div>
      </main>

      <nav class="bottom-nav" aria-label="Primary">
        <div class="bottom-nav-inner">
          <For each={navItems()}>
            {(item) => (
              <button
                class={`bottom-nav-item ${isActive(item) ? "active" : ""}`}
                onClick={() => navigate(`/${item.id}`)}
                aria-current={isActive(item) ? "page" : undefined}
              >
                <Icon name={item.icon} size={20} />
                <span>{item.label}</span>
              </button>
            )}
          </For>
        </div>
      </nav>
    </div>
  );
}
