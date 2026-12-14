import { For, Show, createSignal, onCleanup, onMount } from "solid-js";
import { Portal } from "solid-js/web";
import {
  LOCALES,
  locale,
  setLocale,
  setTheme,
  t,
  theme,
  themeLabel,
  themes,
} from "../i18n";
import type { Manifest, Principal } from "../types";
import { Icon } from "./Icon";
import { AccountSettings } from "./AccountSettings";

function themeIcon(value: string): string {
  if (value === "system") return "contrast";
  if (value === "light") return "sun";
  if (value === "black") return "contrast";
  return "moon";
}

export function AccountMenu(props: {
  principal: Principal;
  manifest: Manifest;
  onLogout: () => void;
}) {
  const [open, setOpen] = createSignal(false);
  const [settingsOpen, setSettingsOpen] = createSignal(false);
  let root: HTMLDivElement | undefined;
  let trigger: HTMLButtonElement | undefined;
  let dropdown: HTMLDivElement | undefined;

  function menuItems(): HTMLElement[] {
    if (!dropdown) return [];
    const roleItems = [
      ...dropdown.querySelectorAll<HTMLElement>(
        '[role="menuitem"], [role="menuitemradio"]',
      ),
    ].filter((element) => element.getClientRects().length > 0);
    if (roleItems.length > 0) return roleItems;
    return [
      ...dropdown.querySelectorAll<HTMLElement>("button:not([disabled])"),
    ].filter((element) => element.getClientRects().length > 0);
  }

  function openMenu(last = false) {
    setOpen(true);
    window.requestAnimationFrame(() => {
      const list = menuItems();
      (last ? list[list.length - 1] : list[0])?.focus();
    });
  }

  function closeMenu(restore = true) {
    setOpen(false);
    if (restore) trigger?.focus();
  }

  function onMenuKeyDown(event: KeyboardEvent) {
    if (event.key === "Escape") {
      event.preventDefault();
      closeMenu();
      return;
    }
    if (event.key === "Tab") {
      setOpen(false);
      return;
    }
    const list = menuItems();
    if (list.length === 0) return;
    const active = document.activeElement as HTMLElement | null;
    const index = active ? list.indexOf(active) : -1;
    if (event.key === "ArrowDown") {
      event.preventDefault();
      list[(index + 1 + list.length) % list.length].focus();
    } else if (event.key === "ArrowUp") {
      event.preventDefault();
      list[(index - 1 + list.length) % list.length].focus();
    } else if (event.key === "Home") {
      event.preventDefault();
      list[0].focus();
    } else if (event.key === "End") {
      event.preventDefault();
      list[list.length - 1].focus();
    }
  }

  const onDocumentClick = (event: MouseEvent) => {
    if (open() && root && !root.contains(event.target as Node)) setOpen(false);
  };
  const onKeyDown = (event: KeyboardEvent) => {
    if (event.key === "Escape") setOpen(false);
  };

  onMount(() => {
    document.addEventListener("click", onDocumentClick);
    document.addEventListener("keydown", onKeyDown);
  });
  onCleanup(() => {
    document.removeEventListener("click", onDocumentClick);
    document.removeEventListener("keydown", onKeyDown);
  });

  return (
    <div class="account-menu" ref={root}>
      <button
        ref={trigger}
        class="account-trigger"
        onClick={() => (open() ? closeMenu(false) : openMenu())}
        onKeyDown={(event) => {
          if (event.key === "ArrowDown" || event.key === "ArrowUp") {
            event.preventDefault();
            openMenu(event.key === "ArrowUp");
          }
        }}
        aria-haspopup="menu"
        aria-expanded={open()}
      >
        <span class="avatar">{props.principal.username.slice(0, 1).toUpperCase()}</span>
        <span class="user-meta">
          <span class="user-name">{props.principal.username}</span>
          <span class="user-role">{t(`role.${props.principal.role}`)}</span>
        </span>
        <Icon name="chevron-down" size={15} class={`account-chevron ${open() ? "open" : ""}`} />
      </button>

      <Show when={open()}>
        <div class="account-dropdown" role="menu" ref={dropdown} onKeyDown={onMenuKeyDown}>
          <div class="account-head">
            <span class="avatar large">{props.principal.username.slice(0, 1).toUpperCase()}</span>
            <div class="account-head-copy">
              <div class="account-name">{props.principal.username}</div>
              <div class="account-role">
                {t(`role.${props.principal.role}`)}
                <span class="dot-sep">·</span>
                {t("common.account")}
              </div>
            </div>
            <button
              class="icon-button account-settings-trigger"
              onClick={() => {
                setOpen(false);
                setSettingsOpen(true);
              }}
              aria-label={t("settings.open")}
              title={t("settings.open")}
            >
              <Icon name="settings" size={17} />
            </button>
          </div>

          <div class="account-section">
            <div class="account-section-title">
              <Icon name="palette" size={15} /> {t("common.appearance")}
            </div>
            <div class="theme-grid">
              <For each={themes}>
                {(item) => (
                  <button
                    class={`appearance-choice ${theme() === item ? "active" : ""}`}
                    onClick={() => setTheme(item)}
                    role="menuitemradio"
                    aria-checked={theme() === item}
                  >
                    <Icon name={themeIcon(item)} size={14} />
                    <span>{themeLabel(item)}</span>
                    <Show when={theme() === item}>
                      <Icon name="check" size={14} />
                    </Show>
                  </button>
                )}
              </For>
            </div>
          </div>

          <div class="account-section">
            <div class="account-section-title">
              <Icon name="globe" size={15} /> {t("common.language")}
            </div>
            <div class="locale-list">
              <For each={LOCALES}>
                {(item) => (
                  <button
                    class={`locale-choice ${locale() === item.code ? "active" : ""}`}
                    onClick={() => setLocale(item.code)}
                    role="menuitemradio"
                    aria-checked={locale() === item.code}
                  >
                    <img class="flag" src={item.icon} alt="" />
                    <span class="locale-name">{item.nativeName}</span>
                    <span class="locale-code">{item.code.toUpperCase()}</span>
                    <Show when={locale() === item.code}>
                      <Icon name="check" size={14} />
                    </Show>
                  </button>
                )}
              </For>
            </div>
          </div>

          <button
            class="menu-item account-settings-item"
            onClick={() => {
              setOpen(false);
              setSettingsOpen(true);
            }}
            role="menuitem"
          >
            <Icon name="settings" size={16} /> {t("settings.open")}
          </button>

          <a
            class="menu-item account-docs-item"
            href="/docs"
            target="_blank"
            rel="noreferrer"
            role="menuitem"
          >
            <Icon name="code" size={16} /> {t("common.apiDocs")}
          </a>

          <button class="account-signout" onClick={props.onLogout} role="menuitem">
            <Icon name="logout" size={16} />
            {t("common.signOut")}
          </button>
        </div>
      </Show>

      <Show when={settingsOpen()}>
        <Portal>
          <AccountSettings
            principal={props.principal}
            manifest={props.manifest}
            onClose={() => setSettingsOpen(false)}
          />
        </Portal>
      </Show>
    </div>
  );
}
