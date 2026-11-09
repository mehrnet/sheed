import { createEffect, createSignal, on, onCleanup, Show } from "solid-js";
import { Portal } from "solid-js/web";
import { Icon } from "./Icon";
import { t } from "../i18n";

export function InfoHint(props: {
  title: string;
  info: string;
  label?: string;
  class?: string;
}) {
  const [open, setOpen] = createSignal(false);
  let root: HTMLSpanElement | undefined;
  let button: HTMLButtonElement | undefined;
  let popover: HTMLDivElement | undefined;

  function place() {
    if (!button || !popover) return;
    const rect = button.getBoundingClientRect();
    const margin = 12;
    const width = Math.min(320, window.innerWidth - margin * 2);
    const height = popover.offsetHeight || 120;
    let left = Math.min(Math.max(margin, rect.left), window.innerWidth - width - margin);
    let top = rect.bottom + 8;
    if (top + height > window.innerHeight - margin) {
      top = Math.max(margin, rect.top - height - 8);
    }
    popover.style.left = `${left}px`;
    popover.style.top = `${top}px`;
    popover.style.width = `${width}px`;
  }

  createEffect(
    on(
      open,
      (isOpen) => {
        if (!isOpen) return;
        let frame = requestAnimationFrame(() => {
          frame = 0;
          place();
        });

        const onDocumentClick = (event: MouseEvent) => {
          const target = event.target as Node;
          if (root?.contains(target) || popover?.contains(target)) return;
          setOpen(false);
        };
        const onKeyDown = (event: KeyboardEvent) => {
          if (event.key !== "Escape") return;
          event.stopPropagation();
          setOpen(false);
        };
        const onViewportChange = () => place();

        document.addEventListener("click", onDocumentClick);
        document.addEventListener("keydown", onKeyDown, true);
        window.addEventListener("resize", onViewportChange);
        window.addEventListener("scroll", onViewportChange, true);
        onCleanup(() => {
          if (frame) cancelAnimationFrame(frame);
          document.removeEventListener("click", onDocumentClick);
          document.removeEventListener("keydown", onKeyDown, true);
          window.removeEventListener("resize", onViewportChange);
          window.removeEventListener("scroll", onViewportChange, true);
        });
      },
    ),
  );

  return (
    <span class="info-hint" ref={root}>
      <button
        ref={button}
        class={`icon-button info-hint-button ${props.class ?? ""}`}
        onClick={() => setOpen((value) => !value)}
        aria-label={props.label ?? t("common.pageInfo")}
        aria-expanded={open()}
        title={props.label ?? t("common.pageInfo")}
      >
        <Icon name="info" size={15} />
      </button>
      <Show when={open()}>
        <Portal>
          <div
            class="info-popover"
            ref={popover}
            role="dialog"
            aria-label={props.title}
          >
            <div class="info-popover-title">{props.title}</div>
            <p>{props.info}</p>
          </div>
        </Portal>
      </Show>
    </span>
  );
}
