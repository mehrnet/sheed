import { createSignal, onCleanup, onMount, Show, type JSX } from "solid-js";
import { Icon } from "./Icon";
import { t } from "../i18n";

export function Menu(props: {
  title?: string;
  label?: string;
  icon?: string;
  active?: boolean;
  children: JSX.Element;
}) {
  const [open, setOpen] = createSignal(false);
  let root: HTMLDivElement | undefined;
  let trigger: HTMLButtonElement | undefined;
  let dropdown: HTMLDivElement | undefined;

  function items(): HTMLElement[] {
    if (!dropdown) return [];
    return [
      ...dropdown.querySelectorAll<HTMLElement>(
        'button:not([disabled]), input:not([disabled]), select:not([disabled]), [tabindex]:not([tabindex="-1"])',
      ),
    ].filter((element) => element.getClientRects().length > 0);
  }

  function openMenu(last = false) {
    setOpen(true);
    window.requestAnimationFrame(() => {
      const list = items();
      (last ? list[list.length - 1] : list[0])?.focus();
    });
  }

  function closeMenu(restore = true) {
    setOpen(false);
    if (restore) trigger?.focus();
  }

  function onMenuKeyDown(event: KeyboardEvent) {
    const list = items();
    if (event.key === "Escape") {
      event.preventDefault();
      closeMenu();
      return;
    }
    if (event.key === "Tab") {
      setOpen(false);
      return;
    }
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
    <div class="menu-root" ref={root}>
      <button
        ref={trigger}
        class={`icon-button menu-trigger ${props.label ? "with-label" : ""} ${props.active ? "active" : ""}`}
        onClick={() => (open() ? closeMenu(false) : openMenu())}
        onKeyDown={(event) => {
          if (event.key === "ArrowDown" || event.key === "ArrowUp") {
            event.preventDefault();
            openMenu(event.key === "ArrowUp");
          }
        }}
        aria-haspopup="menu"
        aria-expanded={open()}
        aria-label={props.title ?? t("common.moreActions")}
        title={props.title ?? t("common.moreActions")}
      >
        <Icon
          name={props.icon ?? (props.label ? "server" : "more")}
          size={props.label ? 16 : 19}
        />
        <Show when={props.label}>
          <span class="menu-trigger-label">{props.label}</span>
          <Icon name="chevron-down" size={14} />
        </Show>
      </button>
      <Show when={open()}>
        <div
          class="menu-dropdown"
          ref={dropdown}
          role="menu"
          onKeyDown={onMenuKeyDown}
          onClick={(event) => {
            if ((event.target as Element).closest("button")) setOpen(false);
          }}
        >
          {props.children}
        </div>
      </Show>
    </div>
  );
}
