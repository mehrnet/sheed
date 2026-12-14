import { createSignal, For, onCleanup, onMount, Show } from "solid-js";
import {
  LOCALES,
  locale,
  setLocale,
  setTheme,
  theme,
  themeLabel,
  themes,
  t,
} from "../i18n";
import { Icon } from "./Icon";

export function PublicSettingsMenu() {
  const [open, setOpen] = createSignal(false);
  let root: HTMLDivElement | undefined;

  const close = () => setOpen(false);
  const onDocumentClick = (event: MouseEvent) => {
    if (open() && root && !root.contains(event.target as Node)) close();
  };
  const onKeyDown = (event: KeyboardEvent) => {
    if (event.key === "Escape") close();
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
    <div class="sub-settings" ref={root}>
      <button
        class="sub-settings-trigger"
        type="button"
        aria-haspopup="menu"
        aria-expanded={open()}
        aria-label={t("common.language")}
        onClick={() => setOpen(!open())}
      >
        <Icon name="settings" size={15} />
        <span>{locale().toUpperCase()}</span>
        <Icon name="chevron-down" size={14} />
      </button>
      <Show when={open()}>
        <div class="sub-settings-menu" role="menu">
          <div class="sub-settings-label">{t("common.language")}</div>
          <For each={LOCALES}>
            {(item) => (
              <button
                class="sub-settings-choice"
                role="menuitemradio"
                aria-checked={locale() === item.code}
                onClick={() => {
                  setLocale(item.code);
                  close();
                }}
              >
                <img class="flag" src={item.icon} alt="" />
                <span class="sub-settings-name">{item.nativeName}</span>
                <span class="sub-settings-code">{item.code.toUpperCase()}</span>
                <Show when={locale() === item.code}>
                  <Icon name="check" size={14} />
                </Show>
              </button>
            )}
          </For>
          <div class="sub-settings-separator" />
          <div class="sub-settings-label">{t("common.theme")}</div>
          <For each={themes}>
            {(item) => (
              <button
                class="sub-settings-choice"
                role="menuitemradio"
                aria-checked={theme() === item}
                onClick={() => {
                  setTheme(item);
                  close();
                }}
              >
                <Icon name={item === "system" ? "contrast" : item === "light" ? "sun" : "moon"} size={15} />
                <span class="sub-settings-name">{themeLabel(item)}</span>
                <Show when={theme() === item}>
                  <Icon name="check" size={14} />
                </Show>
              </button>
            )}
          </For>
        </div>
      </Show>
    </div>
  );
}
