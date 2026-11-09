import { createSignal, onCleanup, onMount, Show, type JSX } from "solid-js";
import { Icon } from "./Icon";
import { isTopModal, modalDepth, newModalId, registerModal } from "../modalStack";
import { t } from "../i18n";

export function PageHeader(props: {
  title: string;
  info: string;
  children?: JSX.Element;
}) {
  const [open, setOpen] = createSignal(false);

  return (
    <>
      <section class="page-head">
        <div class="page-title">
          <h1>{props.title}</h1>
          <button
            class="icon-button page-info-button"
            onClick={() => setOpen(true)}
            aria-label={t("common.pageInfo")}
            title={t("common.pageInfo")}
          >
            <Icon name="info" size={17} />
          </button>
        </div>
        <Show when={props.children}>
          <div class="page-actions">{props.children}</div>
        </Show>
      </section>

      <Show when={open()}>
        <PageInfoModal
          title={props.title}
          info={props.info}
          onClose={() => setOpen(false)}
        />
      </Show>
    </>
  );
}

function PageInfoModal(props: {
  title: string;
  info: string;
  onClose: () => void;
}) {
  const id = newModalId("page-info");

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
    <div
      class={`modal-backdrop action-backdrop modal-depth-${Math.min(modalDepth(id), 8)}`}
      onClick={(event) => {
        if (event.target === event.currentTarget) props.onClose();
      }}
    >
      <div
        class="modal info-modal"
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
            <p>{t("common.pageInfo")}</p>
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
        <div class="modal-body">
          <p class="page-info-copy">{props.info}</p>
        </div>
      </div>
    </div>
  );
}
