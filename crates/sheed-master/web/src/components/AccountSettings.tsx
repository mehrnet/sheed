import { createSignal, onCleanup, onMount, Show } from "solid-js";
import { errorMessage, runAction } from "../api";
import type { ActionSpec, Manifest, Principal } from "../types";
import { Icon } from "./Icon";
import { ActionModal } from "./ActionModal";
import { showToast } from "../toast";
import { isTopModal, modalDepth, newModalId, registerModal } from "../modalStack";
import { t, tOr } from "../i18n";

export function AccountSettings(props: {
  principal: Principal;
  manifest: Manifest;
  onClose: () => void;
}) {
  const id = newModalId("account-settings");
  const [tab, setTab] = createSignal<"security" | "access">("security");
  const [selectedAction, setSelectedAction] = createSignal<ActionSpec | null>(null);
  const [current, setCurrent] = createSignal("");
  const [next, setNext] = createSignal("");
  const [confirm, setConfirm] = createSignal("");
  const [saving, setSaving] = createSignal(false);
  const [error, setError] = createSignal<string | null>(null);

  const tokenAction = () =>
    props.manifest.actions.find((action) => action.id === "access.token.create");
  const passwordAction = () =>
    props.manifest.actions.find((action) => action.id === "account.password.change");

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

  async function submit(event: SubmitEvent) {
    event.preventDefault();
    setError(null);
    if (!passwordAction()) {
      setError(t("settings.unavailable"));
      return;
    }
    if (next() !== confirm()) {
      setError(t("settings.passwordMismatch"));
      return;
    }
    if (next().length < 8) {
      setError(t("settings.passwordTooShort"));
      return;
    }
    setSaving(true);
    try {
      await runAction("account.password.change", {
        current_password: current(),
        new_password: next(),
      });
      setCurrent("");
      setNext("");
      setConfirm("");
      showToast(t("settings.passwordChanged"));
    } catch (cause) {
      setError(errorMessage(cause));
    } finally {
      setSaving(false);
    }
  }

  return (
    <div
      class={`modal-backdrop action-backdrop modal-depth-${Math.min(modalDepth(id), 8)}`}
      onClick={(event) => {
        if (event.target === event.currentTarget) props.onClose();
      }}
    >
      <div
        class="modal detail-modal account-settings-modal"
        role="dialog"
        aria-modal="true"
        aria-labelledby="account-settings-title"
      >
        <header class="modal-bar">
          <span class="modal-bar-icon"><Icon name="settings" size={22} /></span>
          <div class="modal-bar-copy">
            <h2 id="account-settings-title">{t("settings.title")}</h2>
            <p>{t("settings.subtitle")}</p>
          </div>
          <div class="modal-bar-actions">
            <button class="icon-button" onClick={props.onClose} aria-label={t("common.close")}>
              <Icon name="x" size={18} />
            </button>
          </div>
        </header>

        <div class="modal-body">
          <div class="settings-profile">
            <span class="avatar large">
              {props.principal.username.slice(0, 1).toUpperCase()}
            </span>
            <div>
              <div class="account-name">{props.principal.username}</div>
              <div class="account-role">{t(`role.${props.principal.role}`)}</div>
            </div>
          </div>

          <div class="tab-bar">
            <button
              class={`tab-item ${tab() === "security" ? "active" : ""}`}
              onClick={() => setTab("security")}
            >
              <Icon name="shield" size={15} /> {t("settings.security")}
            </button>
            <button
              class={`tab-item ${tab() === "access" ? "active" : ""}`}
              onClick={() => setTab("access")}
            >
              <Icon name="key" size={15} /> {t("settings.access")}
            </button>
          </div>

          <Show when={tab() === "security"}>
            <div class="settings-section">
              <div class="settings-section-head">
                <h3>{t("settings.changePassword")}</h3>
                <p class="muted">{t("settings.passwordHint")}</p>
              </div>
              <form class="stack-sm" onSubmit={submit}>
                <label class="field">
                  <span>{t("settings.currentPassword")}</span>
                  <input
                    type="password"
                    autocomplete="current-password"
                    value={current()}
                    onInput={(event) => setCurrent(event.currentTarget.value)}
                  />
                </label>
                <label class="field">
                  <span>{t("settings.newPassword")}</span>
                  <input
                    type="password"
                    autocomplete="new-password"
                    value={next()}
                    onInput={(event) => setNext(event.currentTarget.value)}
                  />
                </label>
                <label class="field">
                  <span>{t("settings.confirmPassword")}</span>
                  <input
                    type="password"
                    autocomplete="new-password"
                    value={confirm()}
                    onInput={(event) => setConfirm(event.currentTarget.value)}
                  />
                </label>
                <Show when={error()}>
                  <div class="inline-error" role="alert">
                    <Icon name="alert" size={16} /> {error()}
                  </div>
                </Show>
                <button
                  class="primary"
                  type="submit"
                  disabled={saving() || !current() || !next() || !confirm()}
                >
                  <Show
                    when={saving()}
                    fallback={
                      <>
                        <Icon name="shield" size={16} /> {t("settings.changePassword")}
                      </>
                    }
                  >
                    <span class="spinner" /> {t("common.loading")}
                  </Show>
                </button>
              </form>
            </div>
          </Show>

          <Show when={tab() === "access"}>
            <div class="settings-section">
              <div class="info-grid">
                <div class="card info-card">
                  <span class="info-icon"><Icon name="key" size={20} /></span>
                  <div>
                    <h3>{t("access.infoTitle")}</h3>
                    <p class="muted">{t("access.infoBody")}</p>
                  </div>
                </div>
                <div class="card info-card">
                  <span class="info-icon"><Icon name="shield" size={20} /></span>
                  <div>
                    <h3>{t("access.hashingTitle")}</h3>
                    <p class="muted">{t("access.hashingBody")}</p>
                  </div>
                </div>
              </div>
              <Show when={tokenAction()}>
                {(action) => (
                  <button class="primary" onClick={() => setSelectedAction(action())}>
                    <Icon name="key-plus" size={16} />{" "}
                    {tOr(`actions.${action().id}.title`, action().title)}
                  </button>
                )}
              </Show>
            </div>
          </Show>
        </div>
      </div>

      <Show when={selectedAction()}>
        {(action) => (
          <ActionModal
            action={action()}
            onClose={() => setSelectedAction(null)}
            onExecuted={() => undefined}
          />
        )}
      </Show>
    </div>
  );
}
