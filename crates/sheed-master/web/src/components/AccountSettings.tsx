import { createSignal, For, onCleanup, onMount, Show } from "solid-js";
import { errorMessage, runAction } from "../api";
import type {
  AccountSettingsData,
  ActionSpec,
  ApiTokenSummary,
  Manifest,
  Principal,
} from "../types";
import { Icon } from "./Icon";
import { ActionModal } from "./ActionModal";
import { ExtraActions } from "./ExtraActions";
import { InfoHint } from "./InfoHint";
import { apiTokensHintDetails } from "../hints";
import { relative } from "./ui";
import { showToast } from "../toast";
import { isTopModal, modalDepth, newModalId, registerModal } from "../modalStack";
import { num, t, tOr } from "../i18n";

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
  const [deleteOpen, setDeleteOpen] = createSignal(false);
  const [selectedAction, setSelectedAction] = createSignal<ActionSpec | null>(null);

  const tokenAction = () =>
    props.manifest.actions.find((action) => action.id === "access.token.create");
  const passwordAction = () =>
    props.manifest.actions.find((action) => action.id === "account.password.change");
  const activeTokens = () => (data()?.tokens ?? []).filter((token) => !token.revoked);
  const tokenCount = () => activeTokens().length;

  const passwordDescription = () => {
    if (loading()) return t("settings.loading");
    const changedAt = data()?.password_changed_at;
    return t("settings.lastPasswordChange", {
      when: changedAt ? relative(changedAt) : t("settings.neverChanged"),
    });
  };

  const tokenDescription = () => {
    if (loading()) return t("settings.loading");
    if (tokenCount() === 1) return t("settings.tokenCountOne");
    return t("settings.tokenCount", { count: num(tokenCount()) });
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

              <Show when={tokenAction()}>
                <article class="settings-card">
                  <span class="settings-card-icon"><Icon name="code" size={20} /></span>
                  <div class="settings-card-copy">
                    <div class="settings-card-title title-with-info">
                      {t("settings.apiTokens")}
                      <InfoHint
                        title={t("settings.apiTokens")}
                        info={t("apiTokens.info")}
                        details={apiTokensHintDetails()}
                        class="table-info-button"
                      />
                    </div>
                    <p class="settings-card-desc">{tokenDescription()}</p>
                  </div>
                  <div class="settings-card-actions">
                    <button
                      class="primary compact"
                      onClick={() => {
                        const action = tokenAction();
                        if (action) setSelectedAction(action);
                      }}
                      disabled={loading()}
                    >
                      <Icon name="plus" size={14} /> {t("settings.create")}
                    </button>
                    <button
                      class="secondary compact danger-hover"
                      onClick={() => setDeleteOpen(true)}
                      disabled={loading() || tokenCount() === 0}
                    >
                      <Icon name="key" size={14} /> {t("settings.delete")}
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

        <Show when={deleteOpen()}>
          <TokenDeleteModal
            tokens={activeTokens()}
            onClose={() => setDeleteOpen(false)}
            onChanged={() => void load()}
          />
        </Show>

        <Show when={selectedAction()}>
          {(action) => (
            <ActionModal
              action={action()}
              onClose={() => setSelectedAction(null)}
              onExecuted={() => void load()}
            />
          )}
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

function TokenDeleteModal(props: {
  tokens: ApiTokenSummary[];
  onClose: () => void;
  onChanged: () => void;
}) {
  const id = newModalId("account-tokens");
  const [selected, setSelected] = createSignal<Set<number>>(new Set());
  const [deleting, setDeleting] = createSignal(false);
  const [error, setError] = createSignal<string | null>(null);

  const isSelected = (tokenId: number) => selected().has(tokenId);
  const selectedCount = () => selected().size;

  function toggle(tokenId: number) {
    setSelected((current) => {
      const next = new Set(current);
      if (next.has(tokenId)) next.delete(tokenId);
      else next.add(tokenId);
      return next;
    });
  }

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

  async function removeSelected() {
    if (selectedCount() === 0) return;
    setDeleting(true);
    setError(null);
    try {
      await runAction("account.tokens.revoke", {
        token_ids: [...selected()],
      });
      showToast(t("settings.tokensRevoked"));
      props.onChanged();
      props.onClose();
    } catch (cause) {
      setError(errorMessage(cause));
    } finally {
      setDeleting(false);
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
        class="modal confirm-modal token-delete-modal"
        role="dialog"
        aria-modal="true"
        aria-labelledby={`${id}-title`}
      >
        <header class="modal-bar">
          <span class="modal-bar-icon danger"><Icon name="code" size={21} /></span>
          <div class="modal-bar-copy">
            <h2 id={`${id}-title`}>{t("settings.deleteTokensTitle")}</h2>
            <p>{t("settings.deleteTokensHint")}</p>
          </div>
          <div class="modal-bar-actions">
            <button class="icon-button" onClick={props.onClose} aria-label={t("common.close")}>
              <Icon name="x" size={18} />
            </button>
          </div>
        </header>

        <div class="modal-body">
          <Show
            when={props.tokens.length > 0}
            fallback={
              <div class="token-select-empty">
                <Icon name="code" size={22} />
                <p>{t("settings.deleteTokensEmpty")}</p>
              </div>
            }
          >
            <div class="token-select-list">
              <For each={props.tokens}>
                {(token) => (
                  <label
                    class={`token-select ${isSelected(token.token_id) ? "selected" : ""}`}
                  >
                    <input
                      type="checkbox"
                      checked={isSelected(token.token_id)}
                      onChange={() => toggle(token.token_id)}
                    />
                    <span class="token-select-copy">
                      <span class="token-select-name">{token.name}</span>
                      <span class="token-select-meta">
                        {t("settings.tokenCreated", { when: relative(token.created_at) })}
                        <span class="dot-sep">·</span>
                        {token.last_used_at
                          ? t("settings.tokenLastUsed", {
                              when: relative(token.last_used_at),
                            })
                          : t("settings.tokenNeverUsed")}
                        <Show when={token.expires_at}>
                          <span class="dot-sep">·</span>
                          {t("settings.tokenExpires", {
                            when: relative(token.expires_at!),
                          })}
                        </Show>
                      </span>
                    </span>
                  </label>
                )}
              </For>
            </div>
          </Show>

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
              type="button"
              class="danger compact"
              onClick={() => void removeSelected()}
              disabled={deleting() || selectedCount() === 0}
            >
              <Show when={deleting()} fallback={<Icon name="x" size={15} />}>
                <span class="spinner" />
              </Show>
              {deleting() ? t("common.loading") : t("settings.deleteSelected")}
              <Show when={selectedCount() > 0}>
                <span class="token-select-count">{num(selectedCount())}</span>
              </Show>
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
