import { createSignal, For, Show } from "solid-js";
import { createStore } from "solid-js/store";
import { errorMessage, runAction } from "../api";
import type { ActionSpec, Field } from "../types";
import { Icon } from "./Icon";
import { t, tOr } from "../i18n";
import { showToast } from "../toast";

export function ActionForm(props: {
  action: ActionSpec;
  initial?: Record<string, unknown>;
  hideFields?: string[];
  undo?: { label?: string; run: () => Promise<void> | void };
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
  const [pending, setPending] = createSignal<Record<string, unknown> | null>(null);
  const tokenValue = () => {
    if (props.action.id !== "access.token.create") return null;
    const value = asRecord(result()).token;
    return typeof value === "string" ? value : null;
  };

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

  async function execute(body: Record<string, unknown>) {
    setLoading(true);
    setError(null);
    setResult(null);
    setSummary("");
    try {
      const response = await runAction(props.action.id, body);
      setResult(response);
      const message = summarize(props.action.id, body, response);
      setSummary(message);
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

      <form onSubmit={submit}>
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

        <Show when={pending()}>
          <div class="confirm-inline">
            <div class="confirm-inline-icon"><Icon name="alert" size={20} /></div>
            <div class="confirm-inline-copy">
              <strong>{confirmCopy()?.title}</strong>
              <p>{confirmCopy()?.body}</p>
            </div>
            <div class="confirm-inline-actions">
              <button type="button" class="secondary" onClick={() => setPending(null)}>
                {t("common.cancel")}
              </button>
              <button
                type="button"
                class={props.action.danger === "danger" ? "danger" : "primary"}
                onClick={() => void execute(pending()!)}
              >
                {confirmCopy()?.confirm_label ?? t("action.run")}
              </button>
            </div>
          </div>
        </Show>

        <Show when={result() !== null}>
          <div class="action-result">
            <div class="action-success">
              <span class="success-icon"><Icon name="check" size={18} /></span>
              <div class="success-copy">
                <strong>{summary()}</strong>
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
            <details class="result-details">
              <summary>{t("common.details")}</summary>
              <pre class="json-block">{JSON.stringify(result(), null, 2)}</pre>
            </details>
          </div>
        </Show>

        <footer class="action-modal-foot">
          <span class="muted">{tOr(`actions.${props.action.id}.result`, props.action.result)}</span>
          <Show when={result() === null}>
            <button
              class={props.action.danger === "danger" ? "danger" : "primary"}
              type="submit"
              disabled={loading() || pending() !== null}
            >
              <Show
                when={loading()}
                fallback={
                  <>
                    {confirmCopy()?.confirm_label ?? t("action.run")}
                    <Icon name="arrow-right" size={16} />
                  </>
                }
              >
                <span class="spinner" /> {t("action.running")}
              </Show>
            </button>
          </Show>
        </footer>
      </form>
    </div>
  );
}

async function copyToken(token: string) {
  try {
    await navigator.clipboard.writeText(token);
    showToast(t("common.copied"), { duration: 1_500 });
  } catch {
    showToast(t("common.copyFailed"), { duration: 2_500 });
  }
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
      return t("result.packageActivated", { id: String(data.package_id ?? "") });
    case "subscriptions.set_devices":
      return t("result.devicesSet", { count: String(data.devices ?? body.devices ?? "") });
    case "subscriptions.assign":
      return t("result.assigned", { node: shortId(data.node_id ?? body.node_id) });
    case "subscriptions.unassign":
      return t("result.unassigned", { node: shortId(data.node_id ?? body.node_id) });
    case "subscriptions.burn":
      return t("result.packageBurned", { id: String(data.package_id ?? body.package_id ?? "") });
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
    case "nodes.provision":
      return t("result.nodeProvisioned", { node: shortId(data.node_id ?? body.node_id) });
    case "nodes.revoke":
      return t("result.nodeRevocation", { node: shortId(data.node_id ?? body.node_id) });
    case "nodes.drain":
      return t("result.drainRequested", { reason: String(data.reason ?? "") });
    case "vouchers.redeem":
      return t("result.voucherRedeemed", {
        outcome: String(data.outcome ?? ""),
        id: String(data.subscription_id ?? ""),
      });
    case "access.token.create":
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
      const packageId = data.package_id;
      if (typeof packageId !== "number") return null;
      return {
        run: async () => {
          await runAction("subscriptions.void_package", {
            subscription_id: subscriptionId,
            package_id: packageId,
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
    else value = "";
    values[field.name] =
      field.type === "json" && typeof value !== "string" ? JSON.stringify(value) : value;
  }
  return values;
}

function FieldControl(props: { field: Field; value: unknown; onChange: (value: unknown) => void }) {
  const inputId = `modal-field-${props.field.name}`;
  const label = () => tOr(`field.${props.field.name}.label`, props.field.label);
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
