import { createEffect, createSignal, For, Show } from "solid-js";
import { createStore } from "solid-js/store";
import { errorMessage, previewAction, runAction } from "../api";
import type { ActionSpec, Field, PreviewResult } from "../types";
import { Icon } from "./Icon";
import { ConfirmDialog } from "./ui";
import { JsonView } from "./JsonView";
import { t, tOr } from "../i18n";
import { showToast } from "../toast";
import { copyText } from "../clipboard";

export function ActionForm(props: {
  action: ActionSpec;
  initial?: Record<string, unknown>;
  hideFields?: string[];
  undo?: { label?: string; run: () => Promise<void> | void };
  formId?: string;
  onStateChange?: (state: {
    loading: boolean;
    pending: boolean;
    previewing: boolean;
    hasResult: boolean;
  }) => void;
  onExecuted: () => void;
  onClose?: () => void;
}) {
  const hidden = () => new Set(props.hideFields ?? []);
  const [values, setValues] = createStore<Record<string, unknown>>(
    initialValues(props.action, props.initial),
  );
  const [loading, setLoading] = createSignal(false);
  const [error, setError] = createSignal<string | null>(null);
  const [result, setResult] = createSignal<unknown>(null);
  const [summary, setSummary] = createSignal("");
  const [detail, setDetail] = createSignal("");
  const [preview, setPreview] = createSignal<PreviewResult | null>(null);
  const [previewing, setPreviewing] = createSignal(false);
  const [pending, setPending] = createSignal<Record<string, unknown> | null>(null);
  const tokenValue = () => {
    if (props.action.id !== "api_keys.create") return null;
    const value = asRecord(result()).token;
    return typeof value === "string" ? value : null;
  };

  createEffect(() => {
    props.onStateChange?.({
      loading: loading(),
      pending: pending() !== null,
      previewing: previewing(),
      hasResult: result() !== null,
    });
  });

  function confirmCopy() {
    const confirm = props.action.confirm;
    if (!confirm) return null;
    return {
      ...confirm,
      title: tOr(`actions.${props.action.id}.confirmTitle`, confirm.title),
      body: tOr(`actions.${props.action.id}.confirmBody`, confirm.body),
      confirm_label: tOr(`actions.${props.action.id}.confirmLabel`, confirm.confirm_label),
    };
  }

  function collect(): Record<string, unknown> {
    const body: Record<string, unknown> = {};
    for (const field of props.action.fields) {
      const raw = values[field.name];
      if (field.type === "boolean") {
        body[field.name] = Boolean(raw);
        continue;
      }
      if (field.type === "multi_select") {
        const selected = Array.isArray(raw) ? raw.filter((item) => typeof item === "string") : [];
        if (selected.length === 0) {
          if (field.required) {
            throw new Error(
              `${tOr(`field.${field.name}.label`, field.label)} ${t("common.required")}`,
            );
          }
          continue;
        }
        if (!selected.every((item) => field.choices.some((choice) => choice.value === item))) {
          throw new Error(
            `${tOr(`field.${field.name}.label`, field.label)}: ${t("common.invalidChoice")}`,
          );
        }
        body[field.name] = selected;
        continue;
      }
      const text = typeof raw === "string" ? raw.trim() : raw;
      const empty = text === "" || text === null || text === undefined;
      if (empty) {
        if (field.required) {
          throw new Error(
            `${tOr(`field.${field.name}.label`, field.label)} ${t("common.required")}`,
          );
        }
        continue;
      }
      if (field.type === "integer") {
        const number = typeof text === "number" ? text : Number(text);
        if (!Number.isInteger(number)) {
          throw new Error(
            `${tOr(`field.${field.name}.label`, field.label)}: ${t("common.integer")}`,
          );
        }
        if (field.min !== null && number < field.min) {
          throw new Error(`${tOr(`field.${field.name}.label`, field.label)} ≥ ${field.min}`);
        }
        if (field.max !== null && number > field.max) {
          throw new Error(`${tOr(`field.${field.name}.label`, field.label)} ≤ ${field.max}`);
        }
        body[field.name] = number;
      } else if (field.type === "json") {
        try {
          body[field.name] = JSON.parse(String(text));
        } catch {
          throw new Error(
            `${tOr(`field.${field.name}.label`, field.label)}: ${t("common.invalidJson")}`,
          );
        }
      } else if (field.type === "select") {
        if (!field.choices.some((choice) => choice.value === text)) {
          throw new Error(
            `${tOr(`field.${field.name}.label`, field.label)}: ${t("common.invalidChoice")}`,
          );
        }
        body[field.name] = text;
      } else {
        body[field.name] = String(text);
      }
    }
    return body;
  }

  async function runPreview(body: Record<string, unknown>) {
    setPreviewing(true);
    setError(null);
    setPreview(null);
    try {
      setPreview(await previewAction(props.action.id, body));
    } catch (cause) {
      setError(errorMessage(cause));
    } finally {
      setPreviewing(false);
    }
  }

  async function execute(body: Record<string, unknown>) {
    setLoading(true);
    setError(null);
    setResult(null);
    setSummary("");
    setDetail("");
    setPreview(null);
    try {
      const response = await runAction(props.action.id, body);
      setResult(response);
      const message = summarize(props.action.id, body, response);
      setSummary(message);
      setDetail(describe(props.action.id, body, response));
      const undo =
        props.undo ??
        automaticUndo(props.action.id, body, response);
      showToast(
        message,
        undo
          ? {
              actionLabel: undo.label ?? t("common.undo"),
              duration: 5_000,
              onAction: async () => {
                await undo.run();
                props.onExecuted();
              },
            }
          : { duration: 2_500 },
      );
      props.onExecuted();
    } catch (cause) {
      setError(errorMessage(cause));
    } finally {
      setLoading(false);
      setPending(null);
    }
  }

  function submit(event: SubmitEvent) {
    event.preventDefault();
    try {
      const body = collect();
      setError(null);
      const submitter = (event as SubmitEvent & { submitter?: HTMLButtonElement | null })
        .submitter;
      if (submitter?.value === "preview") {
        void runPreview(body);
        return;
      }
      if (props.action.confirm) setPending(body);
      else void execute(body);
    } catch (cause) {
      setError(errorMessage(cause));
    }
  }

  const regularFields = () =>
    props.action.fields.filter((field) => !field.advanced && !hidden().has(field.name));
  const advancedFields = () =>
    props.action.fields.filter((field) => field.advanced && !hidden().has(field.name));

  return (
    <div class="action-form">
      <Show when={error()}>
        <div class="error-panel" role="alert">
          <div class="error-icon"><Icon name="alert" size={22} /></div>
          <div class="error-copy"><strong>{t("action.failed")}</strong><p>{error()}</p></div>
        </div>
      </Show>

      <form id={props.formId} onSubmit={submit}>
        <Show
          when={regularFields().length > 0}
          fallback={<p class="muted">{t("action.noFields")}</p>}
        >
          <div class="form-grid">
            <For each={regularFields()}>
              {(field) => (
                <FieldControl
                  field={field}
                  value={values[field.name]}
                  onChange={(value) => setValues(field.name, value)}
                />
              )}
            </For>
          </div>
        </Show>

        <Show when={advancedFields().length > 0}>
          <details class="advanced">
            <summary>{t("action.advanced")} ({advancedFields().length})</summary>
            <div class="form-grid">
              <For each={advancedFields()}>
                {(field) => (
                  <FieldControl
                    field={field}
                    value={values[field.name]}
                    onChange={(value) => setValues(field.name, value)}
                  />
                )}
              </For>
            </div>
          </details>
        </Show>

        <Show when={pending() && confirmCopy()}>
          {(confirm) => (
            <ConfirmDialog
              confirm={confirm()}
              onCancel={() => setPending(null)}
              onConfirm={() => void execute(pending()!)}
            />
          )}
        </Show>

        <Show when={preview()}>
          {(current) => (
            <div class="preview-panel">
              <div class="preview-head">
                <span class="preview-title"><Icon name="eye" size={13} /> {t("preview.title")}</span>
                <strong>{current().summary}</strong>
              </div>
              <p class="muted">{current().description}</p>
              <Show when={current().warnings.length > 0}>
                <div class="preview-warnings">
                  <For each={current().warnings}>
                    {(warning) => (
                      <div class="preview-warning">
                        <Icon name="alert" size={14} /> {warning}
                      </div>
                    )}
                  </For>
                </div>
              </Show>
              <Show when={current().changes.length > 0}>
                <div class="preview-changes">
                  <For each={current().changes}>
                    {(change) => (
                      <div class="preview-change">
                        <span class="mono">{change.field}</span>
                        <span class="preview-before">{formatValue(change.before)}</span>
                        <Icon name="arrow-right" class="directional" size={13} />
                        <span class="preview-after">{formatValue(change.after)}</span>
                      </div>
                    )}
                  </For>
                </div>
              </Show>
              <JsonView value={current().details} label={t("common.details")} />
            </div>
          )}
        </Show>

        <Show when={result() !== null}>
          <div class="action-result">
            <div class="action-success">
              <span class="success-icon"><Icon name="check" size={18} /></span>
              <div class="success-copy">
                <strong>{summary()}</strong>
                <Show when={detail()}>
                  <p class="success-detail">{detail()}</p>
                </Show>
                <Show when={tokenValue()}>
                  {(token) => (
                    <>
                      <div class="token-row">
                        <code class="token-value">{token()}</code>
                        <button type="button" class="secondary" onClick={() => void copyToken(token())}>
                          <Icon name="key" size={14} /> {t("common.copy")}
                        </button>
                      </div>
                      <div class="hint">{t("result.tokenOnce")}</div>
                    </>
                  )}
                </Show>
              </div>
              <Show when={props.onClose}>
                <button type="button" class="secondary" onClick={props.onClose}>
                  {t("common.close")}
                </button>
              </Show>
            </div>
            <JsonView value={result()} label={t("common.details")} />
          </div>
        </Show>

        <footer class="action-modal-foot">
          <span class="muted">{tOr(`actions.${props.action.id}.result`, props.action.result)}</span>
        </footer>
      </form>
    </div>
  );
}

async function copyToken(token: string) {
  await copyText(token);
}

function asRecord(value: unknown): Record<string, unknown> {
  return value && typeof value === "object" ? (value as Record<string, unknown>) : {};
}

function money(value: unknown): string {
  return (Number(value ?? 0) / 100).toFixed(2);
}

function shortId(value: unknown): string {
  const text = String(value ?? "");
  return text.length > 14 ? `${text.slice(0, 8)}…${text.slice(-3)}` : text;
}

function formatValue(value: unknown): string {
  if (Array.isArray(value)) return value.length > 0 ? value.join(", ") : "—";
  if (value === null || value === undefined) return "—";
  if (typeof value === "object") return JSON.stringify(value);
  return String(value);
}

function describe(actionId: string, body: Record<string, unknown>, result: unknown): string {
  const data = asRecord(result);
  const job = asRecord(data.job);
  switch (actionId) {
    case "subscriptions.credit":
      return t("result.creditDetail", {
        amount: money(body.centi),
        balance: money(data.balance_centi),
      });
    case "subscriptions.debit":
      return t("result.debitDetail", {
        amount: money(body.centi),
        balance: money(data.balance_centi),
      });
    case "subscriptions.activate_quota":
    case "subscriptions.activate_roaming":
      return t("result.quotaDetail", { id: String(data.quota_id ?? "") });
    case "subscriptions.assign":
      return t("result.assignDetail", { node: shortId(data.node_id ?? body.node_id) });
    case "subscriptions.unassign":
      return t("result.unassignDetail", { node: shortId(data.node_id ?? body.node_id) });
    case "subscriptions.set_devices":
      return t("result.devicesDetail", {
        count: String(data.devices ?? body.devices ?? ""),
      });
    case "subscriptions.burn_quota":
      return t("result.quotaBurnDetail", {
        id: String(data.quota_id ?? body.quota_id ?? ""),
      });
    case "nodes.provision":
      return t("result.nodeProvisionDetail", {
        node: shortId(data.node_id ?? body.node_id),
      });
    case "nodes.enroll":
      return t("result.nodeEnrolledDetail", {
        node: shortId(data.node_id ?? body.node_id),
        bundle: String(data.bundle ?? ""),
      });
    case "nodes.revoke":
      return t("result.nodeRevokeDetail", {
        node: shortId(data.node_id ?? body.node_id),
      });
    case "nodes.sync":
      return t("result.nodeSyncDetail", { job: String(job.job_id ?? "") });
    case "jobs.replay":
      return t("result.jobReplayDetail", {
        id: String(data.job_id ?? body.job_id ?? ""),
      });
    case "api_keys.create":
      return t("result.tokenDetail");
    default:
      return "";
  }
}

function summarize(actionId: string, body: Record<string, unknown>, result: unknown): string {
  const data = asRecord(result);
  switch (actionId) {
    case "subscriptions.create":
      return t("result.subscriptionCreated", { id: String(data.subscription_id ?? "") });
    case "subscriptions.credit":
      return t("result.balanceCredited", {
        amount: money(body.centi),
        balance: money(data.balance_centi),
      });
    case "subscriptions.debit":
      return t("result.balanceDebited", {
        amount: money(body.centi),
        balance: money(data.balance_centi),
      });
    case "subscriptions.activate_quota":
    case "subscriptions.activate_roaming":
      return t("result.quotaActivated", { id: String(data.quota_id ?? "") });
    case "subscriptions.set_devices":
      return t("result.devicesSet", { count: String(data.devices ?? body.devices ?? "") });
    case "subscriptions.assign":
      return t("result.assigned", { node: shortId(data.node_id ?? body.node_id) });
    case "subscriptions.unassign":
      return t("result.unassigned", { node: shortId(data.node_id ?? body.node_id) });
    case "subscriptions.burn_quota":
      return t("result.quotaBurned", { id: String(data.quota_id ?? body.quota_id ?? "") });
    case "subscriptions.batch_credit":
    case "subscriptions.batch_debit":
    case "subscriptions.batch_activate_quota":
    case "subscriptions.batch_activate_roaming":
    case "subscriptions.batch_set_devices":
      return t("result.batchApplied", { count: String(data.applied ?? "") });
    case "subscriptions.batch_assign":
      return t("result.batchApplied", { count: String(data.applied ?? "") });
    case "subscriptions.batch_unassign":
      return t("result.batchApplied", { count: String(data.removed ?? "") });
    case "subscriptions.batch_create":
      return t("result.batchCreated", { count: String(data.created ?? "") });
    case "subscriptions.batch_delete":
      return t("result.batchDeleted", { count: String(data.deleted ?? "") });
    case "subscriptions.batch_add_package":
      return t("result.batchApplied", { count: String(data.applied ?? "") });
    case "subscriptions.batch_revoke_package":
      return t("result.batchApplied", { count: String(data.revoked ?? "") });
    case "nodes.provision":
      return t("result.nodeProvisioned", { node: shortId(data.node_id ?? body.node_id) });
    case "nodes.enroll":
      return t("result.nodeEnrolled", { node: shortId(data.node_id ?? body.node_id) });
    case "nodes.revoke":
      return t("result.nodeRevocation", { node: shortId(data.node_id ?? body.node_id) });
    case "nodes.drain":
      return t("result.drainRequested", { reason: String(data.reason ?? "") });
    case "vouchers.redeem":
      return t("result.voucherRedeemed", {
        outcome: String(data.outcome ?? ""),
        id: String(data.subscription_id ?? ""),
      });
    case "api_keys.create":
      return t("result.tokenCreated");
    default:
      return t("result.completed");
  }
}

function automaticUndo(
  actionId: string,
  body: Record<string, unknown>,
  result: unknown,
): { label?: string; run: () => Promise<void> } | null {
  const data = asRecord(result);
  const subscriptionId = body.subscription_id;
  switch (actionId) {
    case "subscriptions.credit":
      return {
        run: async () => {
          await runAction("subscriptions.debit", { subscription_id: subscriptionId, centi: body.centi });
        },
      };
    case "subscriptions.debit":
      return {
        run: async () => {
          await runAction("subscriptions.credit", { subscription_id: subscriptionId, centi: body.centi });
        },
      };
    case "subscriptions.activate_quota":
    case "subscriptions.activate_roaming": {
      const quotaId = data.quota_id;
      if (typeof quotaId !== "number") return null;
      return {
        run: async () => {
          await runAction("subscriptions.void_quota", {
            subscription_id: subscriptionId,
            quota_id: quotaId,
          });
        },
      };
    }
    case "subscriptions.assign":
      return {
        run: async () => {
          await runAction("subscriptions.unassign", {
            subscription_id: subscriptionId,
            node_id: body.node_id,
          });
        },
      };
    case "subscriptions.unassign":
      return {
        run: async () => {
          await runAction("subscriptions.assign", {
            subscription_id: subscriptionId,
            node_id: body.node_id,
          });
        },
      };
    case "subscriptions.batch_credit":
      return {
        run: async () => {
          await runAction("subscriptions.batch_debit", {
            subscriptions: body.subscriptions,
            centi: body.centi,
          });
        },
      };
    case "subscriptions.batch_debit":
      return {
        run: async () => {
          await runAction("subscriptions.batch_credit", {
            subscriptions: body.subscriptions,
            centi: body.centi,
          });
        },
      };
    case "subscriptions.batch_assign":
      return {
        run: async () => {
          await runAction("subscriptions.batch_unassign", {
            subscriptions: body.subscriptions,
            node_id: body.node_id,
          });
        },
      };
    case "subscriptions.batch_unassign":
      return {
        run: async () => {
          await runAction("subscriptions.batch_assign", {
            subscriptions: body.subscriptions,
            node_id: body.node_id,
          });
        },
      };
    case "subscriptions.set_devices": {
      const previous = data.previous_devices;
      if (typeof previous !== "number") return null;
      return {
        run: async () => {
          await runAction("subscriptions.set_devices", {
            subscription_id: subscriptionId,
            devices: previous,
          });
        },
      };
    }
    case "subscriptions.set_assignments": {
      const previous = data.previous_node_ids;
      if (!Array.isArray(previous)) return null;
      return {
        run: async () => {
          await runAction("subscriptions.set_assignments", {
            subscription_id: subscriptionId,
            node_ids: previous,
          });
        },
      };
    }
    case "nodes.revoke": {
      const previous = data.previous_revoked;
      if (typeof previous !== "boolean") return null;
      return {
        run: async () => {
          await runAction("nodes.revoke", {
            node_id: body.node_id,
            revoked: previous,
          });
        },
      };
    }
    default:
      return null;
  }
}

function initialValues(
  action: ActionSpec,
  initial?: Record<string, unknown>,
): Record<string, unknown> {
  const values: Record<string, unknown> = {};
  for (const field of action.fields) {
    let value: unknown;
    if (initial && field.name in initial) value = initial[field.name];
    else if (field.default !== null && field.default !== undefined) value = field.default;
    else if (field.type === "boolean") value = false;
    else if (field.type === "multi_select") value = [];
    else value = "";
    values[field.name] =
      field.type === "json" && typeof value !== "string" ? JSON.stringify(value) : value;
  }
  return values;
}

function FieldControl(props: { field: Field; value: unknown; onChange: (value: unknown) => void }) {
  const inputId = `modal-field-${props.field.name}`;
  const label = () => tOr(`field.${props.field.name}.label`, props.field.label);
  if (props.field.type === "multi_select") {
    const selected = () =>
      Array.isArray(props.value) ? (props.value as string[]) : [];
    return (
      <div class="field">
        <label>
          {label()}
          <Show when={props.field.required}><span class="required">*</span></Show>
        </label>
        <div class="multi-select">
          <For each={props.field.choices}>
            {(choice) => {
              const checked = () => selected().includes(choice.value);
              return (
                <label class="checkbox-row" for={`${inputId}-${choice.value}`}>
                  <input
                    id={`${inputId}-${choice.value}`}
                    type="checkbox"
                    checked={checked()}
                    onChange={(event) => {
                      const next = event.currentTarget.checked
                        ? [...selected(), choice.value]
                        : selected().filter((value) => value !== choice.value);
                      props.onChange(next);
                    }}
                  />
                  <span>{tOr(`choice.${choice.value}`, choice.label)}</span>
                </label>
              );
            }}
          </For>
        </div>
        <Show when={props.field.description}>
          <div class="hint">
            {tOr(`field.${props.field.name}.description`, props.field.description)}
          </div>
        </Show>
      </div>
    );
  }
  return (
    <div class={`field ${props.field.type === "boolean" ? "field-boolean" : ""}`}>
      <Show when={props.field.type !== "boolean"}>
        <label for={inputId}>
          {label()}
          <Show when={props.field.required}><span class="required">*</span></Show>
        </label>
      </Show>

      <Show
        when={props.field.type === "boolean"}
        fallback={
          <Show
            when={props.field.type === "select"}
            fallback={
              <Show
                when={props.field.type === "text" || props.field.type === "json"}
                fallback={
                  <input
                    id={inputId}
                    type={props.field.type === "secret" ? "password" : props.field.type === "integer" ? "number" : "text"}
                    min={props.field.min ?? undefined}
                    max={props.field.max ?? undefined}
                    placeholder={props.field.placeholder ?? undefined}
                    value={String(props.value ?? "")}
                    onInput={(event) => props.onChange(event.currentTarget.value)}
                  />
                }
              >
                <textarea
                  id={inputId}
                  rows={props.field.type === "json" ? 5 : 3}
                  placeholder={props.field.placeholder ?? undefined}
                  value={String(props.value ?? "")}
                  onInput={(event) => props.onChange(event.currentTarget.value)}
                />
              </Show>
            }
          >
            <select
              id={inputId}
              value={String(props.value ?? "")}
              onChange={(event) => props.onChange(event.currentTarget.value)}
            >
              <Show when={!props.field.required}><option value="">—</option></Show>
              <For each={props.field.choices}>
                {(choice) => (
                  <option value={choice.value}>{tOr(`choice.${choice.value}`, choice.label)}</option>
                )}
              </For>
            </select>
          </Show>
        }
      >
        <label class="checkbox-row" for={inputId}>
          <input
            id={inputId}
            type="checkbox"
            checked={Boolean(props.value)}
            onChange={(event) => props.onChange(event.currentTarget.checked)}
          />
          <span>{label()}</span>
        </label>
      </Show>

      <Show when={props.field.description}>
        <div class="hint">{tOr(`field.${props.field.name}.description`, props.field.description)}</div>
      </Show>
    </div>
  );
}
