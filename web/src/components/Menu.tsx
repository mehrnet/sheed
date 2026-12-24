import { Show, type JSX } from "solid-js";
import { Icon } from "./Icon";
import { t } from "../i18n";
import { createMenu } from "../menu";

export function Menu(props: {
  title?: string;
  label?: string;
  icon?: string;
  active?: boolean;
  children: JSX.Element;
}) {
  const menu = createMenu((dropdown) => {
    if (!dropdown) return [];
    return [
      ...dropdown.querySelectorAll<HTMLElement>(
        'button:not([disabled]), input:not([disabled]), select:not([disabled]), [tabindex]:not([tabindex="-1"])',
      ),
    ].filter((element) => element.getClientRects().length > 0);
  });
  const { open, setOpen, openMenu, closeMenu, onMenuKeyDown } = menu;

  return (
    <div class="menu-root" ref={menu.bindRoot}>
      <button
        ref={menu.bindTrigger}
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
          ref={menu.bindDropdown}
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
