import { createEffect, createSignal, For, on, onCleanup, onMount, Show } from "solid-js";
import { Portal } from "solid-js/web";
import { Icon } from "./Icon";
import { t } from "../i18n";
import { isTopModal, modalDepth, newModalId, registerModal } from "../modalStack";

export interface HintSection {
  title?: string;
  body?: string;
  items?: string[];
}

export interface HintExample {
  title?: string;
  body?: string;
  code?: string;
}

export interface HintFlow {
  title?: string;
  steps: string[];
}

export interface HintDetails {
  sections?: HintSection[];
  flow?: HintFlow;
  examples?: HintExample[];
  note?: string;
}

export function InfoHint(props: {
  title: string;
  info: string;
  details?: HintDetails;
  label?: string;
  class?: string;
}) {
  const [open, setOpen] = createSignal(false);
  const [docOpen, setDocOpen] = createSignal(false);
  let root: HTMLSpanElement | undefined;
  let button: HTMLButtonElement | undefined;
  let popover: HTMLDivElement | undefined;

  function place() {
    if (!button || !popover) return;
    const rect = button.getBoundingClientRect();
    const margin = 12;
    const width = Math.min(320, window.innerWidth - margin * 2);
    const height = popover.offsetHeight || 120;
    const left = Math.min(Math.max(margin, rect.left), window.innerWidth - width - margin);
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

  function openDocs() {
    setOpen(false);
    setDocOpen(true);
  }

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
            <Show when={props.details}>
              <button class="hint-learn-more" onClick={openDocs}>
                {t("hints.learnMore")}
                <Icon name="arrow-right" class="directional" size={13} />
              </button>
            </Show>
          </div>
        </Portal>
      </Show>
      <Show when={docOpen() && props.details}>
        <HintDocs
          title={props.title}
          summary={props.info}
          details={props.details!}
          onClose={() => setDocOpen(false)}
        />
      </Show>
    </span>
  );
}

function HintDocs(props: {
  title: string;
  summary: string;
  details: HintDetails;
  onClose: () => void;
}) {
  const id = newModalId("hint-docs");

  onMount(() => {
    const unregister = registerModal(id);
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape" && isTopModal(id)) props.onClose();
    };
    document.addEventListener("keydown", onKey);
    onCleanup(() => {
      document.removeEventListener("keydown", onKey);
      unregister();
    });
  });

  return (
    <Portal>
      <div
        class={`modal-backdrop action-backdrop modal-depth-${Math.min(modalDepth(id), 8)}`}
        onClick={(event) => {
          if (event.target === event.currentTarget) props.onClose();
        }}
      >
        <div
          class="modal detail-modal hint-doc-modal"
          role="dialog"
          aria-modal="true"
          aria-labelledby={`${id}-title`}
        >
          <header class="modal-bar">
            <span class="modal-bar-icon">
              <Icon name="info" size={21} />
            </span>
            <div class="modal-bar-copy">
              <h2 id={`${id}-title`}>{props.title}</h2>
              <p>{t("hints.documentation")}</p>
            </div>
            <div class="modal-bar-actions">
              <button
                class="icon-button"
                onClick={props.onClose}
                aria-label={t("common.close")}
              >
                <Icon name="x" size={18} />
              </button>
            </div>
          </header>
          <div class="modal-body hint-doc-body">
            <p class="hint-doc-summary">{props.summary}</p>

            <Show when={props.details.flow}>
              {(flow) => (
                <section class="hint-doc-section">
                  <Show when={flow().title}>
                    <h3>{flow().title}</h3>
                  </Show>
                  <div class="hint-flow">
                    <For each={flow().steps}>
                      {(step, index) => (
                        <>
                          <span class="hint-flow-step">{step}</span>
                          <Show when={index() < flow().steps.length - 1}>
                            <span class="hint-flow-arrow" aria-hidden="true">
                              <Icon name="arrow-right" class="directional" size={12} />
                            </span>
                          </Show>
                        </>
                      )}
                    </For>
                  </div>
                </section>
              )}
            </Show>

            <For each={props.details.sections ?? []}>
              {(section) => (
                <section class="hint-doc-section">
                  <Show when={section.title}>
                    <h3>{section.title}</h3>
                  </Show>
                  <Show when={section.body}>
                    <p>{section.body}</p>
                  </Show>
                  <Show when={section.items && section.items.length > 0}>
                    <ul>
                      <For each={section.items}>{(item) => <li>{item}</li>}</For>
                    </ul>
                  </Show>
                </section>
              )}
            </For>

            <For each={props.details.examples ?? []}>
              {(example) => (
                <section class="hint-example">
                  <Show when={example.title}>
                    <h4>{example.title}</h4>
                  </Show>
                  <Show when={example.body}>
                    <p>{example.body}</p>
                  </Show>
                  <Show when={example.code}>
                    <code>{example.code}</code>
                  </Show>
                </section>
              )}
            </For>

            <Show when={props.details.note}>
              <div class="hint-note">
                <Icon name="info" size={15} />
                <span>{props.details.note}</span>
              </div>
            </Show>
          </div>
        </div>
      </div>
    </Portal>
  );
}
