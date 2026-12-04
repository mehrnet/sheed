import { createSignal, onCleanup, onMount, Show } from "solid-js";
import { errorMessage, runAction } from "../api";
import type {
  AccountSettingsData,
  Manifest,
  Principal,
} from "../types";
import { Icon } from "./Icon";
import { ExtraActions } from "./ExtraActions";
import { relative } from "./ui";
import { showToast } from "../toast";
import { navigate } from "../router";
import { isTopModal, modalDepth, newModalId, registerModal } from "../modalStack";
import { t } from "../i18n";

export function AccountSettings(props: {
  principal: Principal;
  manifest: Manifest;
  onClose: () => void;
}) {
  const id = newModalId("account-settings");
  const [data, setData] = createSignal<AccountSettingsData | null>(null);
  const [loading, setLoading] = createSignal(true);
  const [loadError, setLoadError] = createSignal<string | null>(null);
  const [passwordOpen, setPasswordOpen] = createSignal(false);

  const apiKeysAction = () =>
    props.manifest.actions.find((action) => action.id === "api_keys.list");
  const passwordAction = () =>
    props.manifest.actions.find((action) => action.id === "account.password.change");

  const passwordDescription = () => {
    if (loading()) return t("settings.loading");
    const changedAt = data()?.password_changed_at;
    return t("settings.lastPasswordChange", {
      when: changedAt ? relative(changedAt) : t("settings.neverChanged"),
    });
  };

  async function load() {
    setLoadError(null);
    try {
      setData(await runAction<AccountSettingsData>("account.settings.get", {}));
    } catch (cause) {
      setLoadError(errorMessage(cause));
    } finally {
      setLoading(false);
    }
  }

  onMount(() => {
    const unregister = registerModal(id);
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape" && isTopModal(id)) props.onClose();
    };
    document.addEventListener("keydown", onKey);
    void load();
    onCleanup(() => {
      document.removeEventListener("keydown", onKey);
      unregister();
    });
  });

  return (
    <>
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
              <ExtraActions
                manifest={props.manifest}
                ids={[
                  "account.mfa.enroll",
                  "account.mfa.enable",
                  "account.mfa.disable",
                ]}
                onExecuted={() => void load()}
              />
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

            <Show when={loadError()}>
              <div class="inline-error" role="alert">
                <Icon name="alert" size={16} /> {loadError()}
              </div>
            </Show>

            <div class="settings-cards">
              <article class="settings-card">
                <span class="settings-card-icon"><Icon name="lock" size={20} /></span>
                <div class="settings-card-copy">
                  <div class="settings-card-title">{t("settings.passwordTitle")}</div>
                  <p class="settings-card-desc">{passwordDescription()}</p>
                </div>
                <div class="settings-card-actions">
                  <button
                    class="secondary compact"
                    onClick={() => setPasswordOpen(true)}
                    disabled={!passwordAction() || loading()}
                  >
                    <Icon name="lock" size={14} /> {t("settings.changePassword")}
                  </button>
                </div>
              </article>

              <Show when={apiKeysAction()}>
                <article class="settings-card">
                  <span class="settings-card-icon"><Icon name="key" size={20} /></span>
                  <div class="settings-card-copy">
                    <div class="settings-card-title">{t("settings.apiKeys")}</div>
                    <p class="settings-card-desc">{t("settings.apiKeysHint")}</p>
                  </div>
                  <div class="settings-card-actions">
                    <button
                      class="secondary compact"
                      onClick={() => {
                        props.onClose();
                        navigate("/api_keys");
                      }}
                    >
                      <Icon name="key" size={14} /> {t("settings.manage")}
                    </button>
                  </div>
                </article>
              </Show>
            </div>
          </div>
        </div>

        <Show when={passwordOpen()}>
          <PasswordModal
            onClose={() => setPasswordOpen(false)}
            onChanged={() => void load()}
          />
        </Show>

      </div>
    </>
  );
}

function PasswordModal(props: {
  onClose: () => void;
  onChanged: () => void;
}) {
  const id = newModalId("account-password");
  const formId = `${id}-form`;
  const [current, setCurrent] = createSignal("");
  const [next, setNext] = createSignal("");
  const [confirm, setConfirm] = createSignal("");
  const [saving, setSaving] = createSignal(false);
  const [error, setError] = createSignal<string | null>(null);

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
      showToast(t("settings.passwordChanged"));
      props.onChanged();
      props.onClose();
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
        class="modal confirm-modal"
        role="dialog"
        aria-modal="true"
        aria-labelledby={`${id}-title`}
      >
        <header class="modal-bar">
          <span class="modal-bar-icon"><Icon name="lock" size={21} /></span>
          <div class="modal-bar-copy">
            <h2 id={`${id}-title`}>{t("settings.changePassword")}</h2>
            <p>{t("settings.passwordHint")}</p>
          </div>
          <div class="modal-bar-actions">
            <button class="icon-button" onClick={props.onClose} aria-label={t("common.close")}>
              <Icon name="x" size={18} />
            </button>
          </div>
        </header>

        <div class="modal-body">
          <form id={formId} class="stack-sm" onSubmit={submit}>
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
            <div class="settings-modal-actions">
              <button type="button" class="secondary compact" onClick={props.onClose}>
                {t("common.cancel")}
              </button>
              <button
                class="primary compact"
                type="submit"
                disabled={saving() || !current() || !next() || !confirm()}
              >
                <Show when={saving()} fallback={<Icon name="lock" size={15} />}>
                  <span class="spinner" />
                </Show>
                {saving() ? t("common.loading") : t("settings.changePassword")}
              </button>
            </div>
          </form>
        </div>
      </div>
    </div>
  );
}

