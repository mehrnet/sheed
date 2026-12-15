import { createEffect, createSignal, For, onCleanup, onMount, Show } from "solid-js";
import { errorMessage, runAction } from "../api";
import { navigate } from "../router";
import type {
  AccessGroupSummary,
  InboundSummary,
  Manifest,
  OutboundSummary,
} from "../types";
import { Icon } from "../components/Icon";
import { Menu } from "../components/Menu";
import { PageHeader } from "../components/PageHeader";
import { Loading } from "../components/ui";
import { ActionModalHost, ResourceTable, RowActionButton } from "../components/ActionPage";
import { createActionList, createActionState } from "../actionPage";
import { packagesHintDetails } from "../hints";
import { dateTime, num, t, tOr } from "../i18n";
import { showToast } from "../toast";
import { isTopModal, modalDepth, newModalId, registerModal } from "../modalStack";

export function AccessGroups(props: { manifest: Manifest; refresh: number; focus?: string }) {
  const [editing, setEditing] = createSignal<string | null>(null);
  const [accessTarget, setAccessTarget] = createSignal<AccessGroupSummary | null>(null);
  const actions = createActionState(() => props.manifest);
  const { selectedAction, initial, open, close } = actions;
  const { items: groups, loading, error, setError, load } = createActionList<AccessGroupSummary>({
    fetchItems: async () =>
      (await runAction<{ access_groups: AccessGroupSummary[] }>("access_groups.list", {}))
        .access_groups,
    key: (group) => group.access_group_id,
    refresh: () => props.refresh,
  });

  const importAction = () => actions.action("access_groups.import");
  const accessAction = () => actions.action("access_groups.set_access");
  const deleteAction = () => actions.action("access_groups.delete");

  createEffect(() => {
    const id = props.focus;
    if (!id || selectedAction()) return;
    const match = groups().find((item) => item.access_group_id === id);
    if (match) void editGroup(match);
  });

  function createGroup() {
    open(importAction());
  }

  async function editGroup(group: AccessGroupSummary) {
    const action = importAction();
    if (!action) return;
    setEditing(group.access_group_id);
    setError(null);
    try {
      const detail = await runAction<AccessGroupSummary>("access_groups.get", {
        access_group_id: group.access_group_id,
      });
      open(action, {
        access_group_id: detail.access_group_id,
        name: detail.name,
        description: detail.description,
        enabled: detail.enabled,
        inbound_ids: detail.inbound_ids,
        outbound_ids: detail.outbound_ids,
      });
    } catch (cause) {
      setError(errorMessage(cause));
    } finally {
      setEditing(null);
    }
  }

  function removeGroup(group: AccessGroupSummary) {
    open(deleteAction(), { access_group_id: group.access_group_id });
  }

  return (
    <div class="stack">
      <PageHeader
        title={t("nav.access_groups")}
        info={t("catalog.accessGroupsSubtitle")}
        details={packagesHintDetails()}
      >
        <Show when={importAction()}>
          {(action) => (
            <button class="primary" onClick={createGroup}>
              <Icon name="plus" size={16} />
              {tOr(`actions.${action().id}.title`, action().title)}
            </button>
          )}
        </Show>
        <Menu title={t("common.moreActions")}>
          <button class="menu-item" onClick={() => void load()}>
            <Icon name="refresh" size={15} /> {t("common.refresh")}
          </button>
        </Menu>
      </PageHeader>

      <ResourceTable
        loading={loading()}
        error={error()}
        retry={() => void load()}
        loadingLabel={t("catalog.loading")}
        empty={groups().length === 0}
        emptyIcon="globe"
        emptyTitle={t("catalog.emptyAccessTitle")}
        emptyBody={t("catalog.emptyAccessBody")}
      >
        <table>
                <thead>
                  <tr>
                    <th class="sticky-identity">{t("catalog.colAccessGroup")}</th>
                    <th>{t("catalog.colStatus")}</th>
                    <th>{t("catalog.colInbounds")}</th>
                    <th>{t("catalog.colOutbounds")}</th>
                    <th>{t("catalog.colUpdated")}</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  <For each={groups()}>
                    {(group) => (
                      <tr>
                        <td class="sticky-identity">
                          <div class="user-cell-copy">
                            <span class="strong">{group.name}</span>
                            <span class="user-cell-name mono">{group.access_group_id}</span>
                            <Show when={group.description}>
                              <span class="subtle small">{group.description}</span>
                            </Show>
                          </div>
                        </td>
                        <td>
                          <span class={`node-status ${group.enabled ? "ok" : "bad"}`}>
                            <span class="status-dot" />
                            {group.enabled ? t("catalog.enabled") : t("catalog.disabled")}
                          </span>
                        </td>
                        <td>
                          <Show when={group.inbound_ids.length > 0} fallback={<span class="subtle">—</span>}>
                            <span class="mono" title={group.inbound_ids.join(", ")}>
                              {num(group.inbound_ids.length)}
                            </span>
                          </Show>
                        </td>
                        <td>
                          <Show when={group.outbound_ids.length > 0} fallback={<span class="subtle">—</span>}>
                            <span class="mono" title={group.outbound_ids.join(", ")}>
                              {num(group.outbound_ids.length)}
                            </span>
                          </Show>
                        </td>
                        <td>{dateTime(group.updated_at)}</td>
                        <td class="row-action">
                          <div class="row-actions">
                            <Show when={importAction()}>
                              <RowActionButton
                                icon="code"
                                iconSize={16}
                                label={t("catalog.edit")}
                                loading={editing() === group.access_group_id}
                                onClick={() => void editGroup(group)}
                              />
                            </Show>
                            <Show when={accessAction()}>
                              <RowActionButton
                                icon="shield"
                                label={t("catalog.setAccess")}
                                onClick={() => setAccessTarget(group)}
                              />
                            </Show>
                            <Show when={deleteAction()}>
                              <RowActionButton
                                icon="x"
                                label={t("catalog.delete")}
                                danger
                                onClick={() => removeGroup(group)}
                              />
                            </Show>
                          </div>
                        </td>
                      </tr>
                    )}
                  </For>
                </tbody>
        </table>
      </ResourceTable>

      <ActionModalHost
        action={selectedAction()}
        initial={initial()}
        onClose={() => {
          close();
          if (props.focus) navigate("/access_groups", true);
        }}
        onExecuted={() => void load()}
      />

      <Show when={accessTarget()}>
        {(group) => (
          <AccessModal
            group={group()}
            onClose={() => setAccessTarget(null)}
            onSaved={() => void load()}
          />
        )}
      </Show>
    </div>
  );
}

function AccessModal(props: {
  group: AccessGroupSummary;
  onClose: () => void;
  onSaved: () => void;
}) {
  const id = newModalId("access");
  const [inbounds, setInbounds] = createSignal<InboundSummary[]>([]);
  const [outbounds, setOutbounds] = createSignal<OutboundSummary[]>([]);
  const [selectedInbounds, setSelectedInbounds] = createSignal<string[]>([
    ...props.group.inbound_ids,
  ]);
  const [selectedOutbounds, setSelectedOutbounds] = createSignal<string[]>([
    ...props.group.outbound_ids,
  ]);
  const [loading, setLoading] = createSignal(true);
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
    void (async () => {
      try {
        const [inboundList, outboundList] = await Promise.all([
          runAction<{ inbounds: InboundSummary[] }>("inbounds.list", {}),
          runAction<{ outbounds: OutboundSummary[] }>("outbounds.list", {}),
        ]);
        setInbounds(inboundList.inbounds);
        setOutbounds(outboundList.outbounds);
      } catch (cause) {
        setError(errorMessage(cause));
      } finally {
        setLoading(false);
      }
    })();
  });

  function toggle(list: string[], value: string): string[] {
    return list.includes(value) ? list.filter((item) => item !== value) : [...list, value];
  }

  async function save() {
    setSaving(true);
    setError(null);
    try {
      await runAction("access_groups.set_access", {
        access_group_id: props.group.access_group_id,
        inbound_ids: selectedInbounds(),
        outbound_ids: selectedOutbounds(),
      });
      showToast(t("catalog.accessSaved"), { duration: 3_000 });
      props.onSaved();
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
      <div class="modal action-modal" role="dialog" aria-modal="true">
        <header class="modal-bar">
          <span class="modal-bar-icon"><Icon name="globe" size={22} /></span>
          <div class="modal-bar-copy">
            <h2>{t("catalog.accessTitle", { name: props.group.name })}</h2>
            <p>{t("catalog.accessHint")}</p>
          </div>
          <div class="modal-bar-actions">
            <button
              class="primary"
              onClick={() => void save()}
              disabled={saving() || loading()}
            >
              <Show when={saving()} fallback={<>{t("common.save")}<Icon name="check" size={16} /></>}>
                <span class="spinner" />
              </Show>
            </button>
            <button class="icon-button" onClick={props.onClose} aria-label={t("common.close")}>
              <Icon name="x" size={18} />
            </button>
          </div>
        </header>

        <div class="modal-body">
          <Show when={error()}>
            <div class="error-panel" role="alert">
              <div class="error-icon"><Icon name="alert" size={22} /></div>
              <div class="error-copy"><strong>{t("action.failed")}</strong><p>{error()}</p></div>
            </div>
          </Show>
          <Show when={loading()} fallback={
            <div class="grant-columns">
              <section>
                <h3 class="grant-heading">{t("catalog.inboundsHeading")}</h3>
                <Show when={inbounds().length > 0} fallback={<p class="muted small">{t("catalog.noInbounds")}</p>}>
                  <For each={inbounds()}>
                    {(inbound) => (
                      <label class="checkbox-row">
                        <input
                          type="checkbox"
                          checked={selectedInbounds().includes(inbound.inbound_id)}
                          onChange={() =>
                            setSelectedInbounds((current) => toggle(current, inbound.inbound_id))
                          }
                        />
                        <span>
                          {inbound.name}
                          <span class="subtle small mono"> {inbound.protocol}</span>
                        </span>
                      </label>
                    )}
                  </For>
                </Show>
              </section>
              <section>
                <h3 class="grant-heading">{t("catalog.outboundsHeading")}</h3>
                <Show when={outbounds().length > 0} fallback={<p class="muted small">{t("catalog.noOutbounds")}</p>}>
                  <For each={outbounds()}>
                    {(outbound) => (
                      <label class="checkbox-row">
                        <input
                          type="checkbox"
                          checked={selectedOutbounds().includes(outbound.outbound_id)}
                          onChange={() =>
                            setSelectedOutbounds((current) => toggle(current, outbound.outbound_id))
                          }
                        />
                        <span>
                          {outbound.name}
                          <span class="subtle small mono"> {outbound.protocol}</span>
                        </span>
                      </label>
                    )}
                  </For>
                </Show>
              </section>
            </div>
          }>
            <Loading label={t("catalog.loadingAccess")} rows={3} />
          </Show>
        </div>
      </div>
    </div>
  );
}
