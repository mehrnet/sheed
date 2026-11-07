import { createSignal, onCleanup, onMount, Show, type JSX } from "solid-js";
import { Icon } from "./Icon";
import { t } from "../i18n";

export function Menu(props: { badge?: number; title?: string; children: JSX.Element }) {
  const [open, setOpen] = createSignal(false);
  let root: HTMLDivElement | undefined;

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
        class="icon-button menu-trigger"
        onClick={() => setOpen((value) => !value)}
        aria-haspopup="menu"
        aria-expanded={open()}
        aria-label={props.title ?? t("common.moreActions")}
        title={props.title ?? t("common.moreActions")}
      >
        <Icon name="more" size={19} />
        <Show when={(props.badge ?? 0) > 0}>
          <span class="menu-badge">{props.badge}</span>
        </Show>
      </button>
      <Show when={open()}>
        <div
          class="menu-dropdown"
          role="menu"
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
