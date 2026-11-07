import { createSignal, For, Show } from "solid-js";
import { createStore } from "solid-js/store";
import { errorMessage, runAction } from "../api";
import type { ActionSpec, Field } from "../types";
import { Icon } from "./Icon";
import { t, tOr } from "../i18n";

export function ActionForm(props: {
  action: ActionSpec;
  initial?: Record<string, unknown>;
  hideFields?: string[];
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
  const [pending, setPending] = createSignal<Record<string, unknown> | null>(null);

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
    try {
      setResult(await runAction(props.action.id, body));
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
            <div class="result-head">
              <span class="pill ok"><Icon name="check" size={14} /> {t("common.ok")}</span>
              <Show when={props.onClose}>
                <button type="button" class="secondary" onClick={props.onClose}>
                  {t("common.close")}
                </button>
              </Show>
            </div>
            <pre class="json-block">{JSON.stringify(result(), null, 2)}</pre>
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
