import { createEffect, createSignal, For, on, onMount, Show } from "solid-js";
import { errorMessage, runAction } from "../api";
import type { ActionSpec, ApiKeyPage, ApiKeySummary, Manifest } from "../types";
import { ActionModal } from "../components/ActionModal";
import { Icon } from "../components/Icon";
import { PageHeader } from "../components/PageHeader";
import { ErrorPanel, Loading, relative } from "../components/ui";
import { apiTokensHintDetails } from "../hints";
import { dateTime, t } from "../i18n";

export function ApiKeys(props: { manifest: Manifest; refresh: number }) {
  const [keys, setKeys] = createSignal<ApiKeySummary[]>([]);
  const [adminId, setAdminId] = createSignal(props.manifest.principal.user_id);
  const [adminInput, setAdminInput] = createSignal(String(props.manifest.principal.user_id));
  const [includeRevoked, setIncludeRevoked] = createSignal(false);
  const [loading, setLoading] = createSignal(true);
  const [error, setError] = createSignal<string | null>(null);
  const [selectedAction, setSelectedAction] = createSignal<ActionSpec | null>(null);
  const [initial, setInitial] = createSignal<Record<string, unknown> | undefined>();
  const [hideFields, setHideFields] = createSignal<string[]>([]);
  let inFlight = false;

  const isOwner = () => props.manifest.principal.role === "owner";
  const listAction = () => action("api_keys.list");
  const createAction = () => action("api_keys.create");
  const updateAction = () => action("api_keys.update");
  const deleteAction = () => action("api_keys.delete");

  function action(id: string): ActionSpec | undefined {
    return props.manifest.actions.find((candidate) => candidate.id === id);
  }

  async function load() {
    if (inFlight) return;
    inFlight = true;
    const showSkeleton = keys().length === 0;
    if (showSkeleton) setLoading(true);
    setError(null);
    try {
      if (!listAction()) {
        setKeys([]);
        return;
      }
      const response = await runAction<ApiKeyPage>("api_keys.list", {
        admin_id: adminId(),
        include_revoked: includeRevoked(),
      });
      setKeys(response.keys);
    } catch (cause) {
      setError(errorMessage(cause));
      if (keys().length === 0) setKeys([]);
    } finally {
      inFlight = false;
      setLoading(false);
    }
  }

  onMount(() => void load());
  createEffect(
    on(
      () => props.refresh,
      () => void load(),
      { defer: true },
    ),
  );

  function loadAdmin() {
    const next = Number(adminInput());
    if (!Number.isInteger(next) || next < 1) {
      setError(t("apiKeys.invalidAdmin"));
      return;
    }
    setAdminId(next);
    void load();
  }

  function openAction(
    current: ActionSpec | undefined,
    values?: Record<string, unknown>,
    hidden: string[] = [],
  ) {
    if (!current) return;
    setInitial(values);
    setHideFields(hidden);
    setSelectedAction(current);
  }

  function createKey() {
    openAction(
      createAction(),
      { admin_id: adminId() },
      isOwner() ? [] : ["admin_id"],
    );
  }

  function editKey(key: ApiKeySummary) {
    openAction(updateAction(), {
      key_id: key.key_id,
      name: key.name,
      description: key.description,
      permissions_mode: key.permissions === null ? "keep" : "custom",
      permissions: key.permissions ?? [],
      own_permissions: key.own_permissions,
      revoked: key.revoked,
    });
  }

  function toggleRevoked(key: ApiKeySummary) {
    openAction(updateAction(), {
      key_id: key.key_id,
      name: key.name,
      description: key.description,
      permissions_mode: "keep",
      permissions: key.permissions ?? [],
      own_permissions: key.own_permissions,
      revoked: !key.revoked,
    });
  }

  function deleteKey(key: ApiKeySummary) {
    openAction(deleteAction(), { key_id: key.key_id });
  }

  const status = (key: ApiKeySummary) => {
    if (key.revoked) return t("apiKeys.revoked");
    if (key.expires_at !== null && key.expires_at <= Date.now() / 1000) {
      return t("apiKeys.expired");
    }
    return t("apiKeys.active");
  };

  return (
    <div class="stack">
      <PageHeader
        title={t("nav.api_keys")}
        info={t("apiKeys.subtitle")}
        details={apiTokensHintDetails()}
      >
        <Show when={createAction()}>
          <button class="primary" onClick={createKey}>
            <Icon name="key-plus" size={16} /> {t("apiKeys.create")}
          </button>
        </Show>
        <button class="secondary" onClick={() => void load()}>
          <Icon name="refresh" size={16} /> {t("common.refresh")}
        </button>
      </PageHeader>

      <Show when={error()}>
        <ErrorPanel message={error()!} retry={() => void load()} />
      </Show>

      <section class="toolbar card api-keys-toolbar">
        <Show
          when={isOwner()}
          fallback={
            <span class="muted small">
              {t("apiKeys.admin", { id: String(adminId()) })}
            </span>
          }
        >
          <label class="field inline-field">
            <span>{t("apiKeys.adminId")}</span>
            <input
              type="number"
              min="1"
              value={adminInput()}
              onInput={(event) => setAdminInput(event.currentTarget.value)}
              onKeyDown={(event) => {
                if (event.key === "Enter") loadAdmin();
              }}
            />
          </label>
          <button class="secondary" onClick={loadAdmin}>
            <Icon name="search" size={15} /> {t("apiKeys.load")}
          </button>
        </Show>
        <label class="checkbox-row">
          <input
            type="checkbox"
            checked={includeRevoked()}
            onChange={(event) => {
              setIncludeRevoked(event.currentTarget.checked);
              void load();
            }}
          />
          <span>{t("apiKeys.includeRevoked")}</span>
        </label>
      </section>

      <Show when={loading()}>
        <Loading label={t("apiKeys.loading")} rows={5} />
      </Show>

      <Show when={!loading() && !error()}>
        <Show
          when={keys().length > 0}
          fallback={
            <div class="empty-state">
              <div class="empty-icon"><Icon name="key" size={28} /></div>
              <h3>{t("apiKeys.emptyTitle")}</h3>
              <p>{t("apiKeys.emptyBody")}</p>
            </div>
          }
        >
          <section class="table-card">
            <div class="table-scroll">
              <table>
                <thead>
                  <tr>
                    <th>{t("apiKeys.colName")}</th>
                    <th>{t("apiKeys.colScopes")}</th>
                    <th>{t("apiKeys.colStatus")}</th>
                    <th>{t("apiKeys.colLastUsed")}</th>
                    <th>{t("apiKeys.colExpires")}</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  <For each={keys()}>
                    {(key) => (
                      <tr>
                        <td>
                          <span class="mono muted small">#{key.key_id}</span>
                          <div class="strong">{key.name}</div>
                          <Show when={key.description}>
                            <div class="muted small">{key.description}</div>
                          </Show>
                        </td>
                        <td>
                          <Show
                            when={key.permissions}
                            fallback={<span>{t("apiKeys.inherit")}</span>}
                          >
                            {(scopes) => (
                              <>
                                <span class="mono small">
                                  {scopes().join(" · ") || "—"}
                                </span>
                                <Show when={key.own_permissions.length > 0}>
                                  <div class="muted small">
                                    {t("apiKeys.ownScopes")}:{" "}
                                    {key.own_permissions.join(" · ")}
                                  </div>
                                </Show>
                              </>
                            )}
                          </Show>
                        </td>
                        <td>{status(key)}</td>
                        <td>
                          {key.last_used_at
                            ? relative(key.last_used_at)
                            : t("apiKeys.neverUsed")}
                        </td>
                        <td>
                          {key.expires_at
                            ? dateTime(key.expires_at)
                            : t("apiKeys.neverExpires")}
                        </td>
                        <td class="row-actions">
                          <Show when={updateAction()}>
                            <button class="secondary" onClick={() => editKey(key)}>
                              <Icon name="edit" size={15} /> {t("common.edit")}
                            </button>
                            <button
                              class="secondary"
                              onClick={() => toggleRevoked(key)}
                            >
                              <Icon name={key.revoked ? "refresh" : "shield-off"} size={15} />
                              {key.revoked ? t("apiKeys.restore") : t("apiKeys.revoke")}
                            </button>
                          </Show>
                          <Show when={deleteAction()}>
                            <button
                              class="icon-button danger"
                              aria-label={t("common.delete")}
                              onClick={() => deleteKey(key)}
                            >
                              <Icon name="trash" size={16} />
                            </button>
                          </Show>
                        </td>
                      </tr>
                    )}
                  </For>
                </tbody>
              </table>
            </div>
          </section>
        </Show>
      </Show>

      <p class="muted small">{t("apiKeys.hint")}</p>

      <Show when={selectedAction()}>
        {(current) => (
          <ActionModal
            action={current()}
            initial={initial()}
            hideFields={hideFields()}
            onClose={() => setSelectedAction(null)}
            onExecuted={() => void load()}
          />
        )}
      </Show>
    </div>
  );
}
