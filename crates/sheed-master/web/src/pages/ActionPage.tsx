import { createSignal, For, Show } from "solid-js";
import { createStore } from "solid-js/store";
import { errorMessage, runAction } from "../api";
import { navigate } from "../router";
import type { ActionSpec, Field, Manifest } from "../types";
import { Icon } from "../components/Icon";
import { ConfirmDialog, DangerPill } from "../components/ui";
import { NotFound } from "./Category";

export function ActionPage(props: { actionId: string; manifest: Manifest; onExecuted: () => void }) {
  const action = () => props.manifest.actions.find((candidate) => candidate.id === props.actionId);
  const [values, setValues] = createStore<Record<string, unknown>>({});
  const [loading, setLoading] = createSignal(false);
  const [error, setError] = createSignal<string | null>(null);
  const [result, setResult] = createSignal<unknown>(null);
  const [pending, setPending] = createSignal<Record<string, unknown> | null>(null);
  let initialized = false;

  function initialize(current: ActionSpec) {
    if (initialized) return;
    initialized = true;
    const initial: Record<string, unknown> = {};
    for (const field of current.fields) {
      if (field.default !== null && field.default !== undefined) {
        initial[field.name] = field.default;
      } else if (field.type === "boolean") {
        initial[field.name] = false;
      } else if (field.type === "json") {
        initial[field.name] = "";
      } else {
        initial[field.name] = "";
      }
    }
    setValues(initial);
  }

  function collect(current: ActionSpec): Record<string, unknown> {
    const body: Record<string, unknown> = {};
    for (const field of current.fields) {
      const raw = values[field.name];
      if (field.type === "boolean") {
        body[field.name] = Boolean(raw);
        continue;
      }
      const text = typeof raw === "string" ? raw.trim() : raw;
      const empty = text === "" || text === null || text === undefined;
      if (empty) {
        if (field.required) throw new Error(`${field.label} is required`);
        continue;
      }
      if (field.type === "integer") {
        const number = typeof text === "number" ? text : Number(text);
        if (!Number.isInteger(number)) throw new Error(`${field.label} must be an integer`);
        if (field.min !== null && number < field.min) throw new Error(`${field.label} must be at least ${field.min}`);
        if (field.max !== null && number > field.max) throw new Error(`${field.label} must be at most ${field.max}`);
        body[field.name] = number;
      } else if (field.type === "json") {
        try {
          body[field.name] = JSON.parse(String(text));
        } catch {
          throw new Error(`${field.label} must be valid JSON`);
        }
      } else if (field.type === "select") {
        if (!field.choices.some((choice) => choice.value === text)) {
          throw new Error(`${field.label} has an invalid choice`);
        }
        body[field.name] = text;
      } else {
        body[field.name] = String(text);
      }
    }
    return body;
  }

  async function execute(body: Record<string, unknown>) {
    const current = action();
    if (!current) return;
    setLoading(true);
    setError(null);
    setResult(null);
    try {
      const response = await runAction(current.id, body);
      setResult(response);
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
    const current = action();
    if (!current) return;
    try {
      const body = collect(current);
      setError(null);
      if (current.confirm) setPending(body);
      else void execute(body);
    } catch (cause) {
      setError(errorMessage(cause));
    }
  }

  return (
    <Show
      when={action()}
      fallback={<NotFound title="Action not found" body="This action is not available to your role." />}
    >
      {(current) => {
        initialize(current());
        return (
          <div class="stack">
            <button class="back-link" onClick={() => navigate(`/${current().category}`)}>
              <Icon name="chevron-left" size={16} /> {current().category}
            </button>

            <section class="page-head">
              <div>
                <div class="eyebrow"><Icon name="activity" size={14} /> Action</div>
                <h1>{current().title}</h1>
                <p class="muted">{current().description}</p>
              </div>
              <DangerPill level={current().danger} />
            </section>

            <div class="chips">
              <span class="chip mono">{current().id}</span>
              <span class="chip">{current().safe ? "read-only" : "mutation"}</span>
              <For each={current().permissions}>
                {(permission) => <span class="chip">{permission}</span>}
              </For>
            </div>

            <Show when={error()}>
              <div class="error-panel" role="alert">
                <div class="error-icon"><Icon name="alert" size={22} /></div>
                <div class="error-copy"><strong>Action failed</strong><p>{error()}</p></div>
              </div>
            </Show>

            <form class="card form-card" onSubmit={submit}>
              <Show when={current().fields.filter((field) => !field.advanced).length > 0} fallback={<p class="muted">This action has no input fields.</p>}>
                <div class="form-grid">
                  <For each={current().fields.filter((field) => !field.advanced)}>
                    {(field) => <FieldControl field={field} value={values[field.name]} onChange={(value) => setValues(field.name, value)} />}
                  </For>
                </div>
              </Show>

              <Show when={current().fields.some((field) => field.advanced)}>
                <details class="advanced">
                  <summary>Advanced fields ({current().fields.filter((field) => field.advanced).length})</summary>
                  <div class="form-grid">
                    <For each={current().fields.filter((field) => field.advanced)}>
                      {(field) => <FieldControl field={field} value={values[field.name]} onChange={(value) => setValues(field.name, value)} />}
                    </For>
                  </div>
                </details>
              </Show>

              <div class="form-actions">
                <span class="muted">{current().result}</span>
                <button class={current().danger === "danger" ? "danger" : "primary"} type="submit" disabled={loading()}>
                  <Show when={loading()} fallback={<>{current().confirm?.confirm_label ?? "Run action"} <Icon name="arrow-right" size={16} /></>}>
                    <span class="spinner" /> Running…
                  </Show>
                </button>
              </div>
            </form>

            <Show when={result() !== null}>
              <section class="card result-card">
                <div class="card-head">
                  <div>
                    <h2>Result</h2>
                    <p class="muted">The API response for this execution.</p>
                  </div>
                  <span class="pill ok"><Icon name="check" size={14} /> OK</span>
                </div>
                <pre class="json-block">{JSON.stringify(result(), null, 2)}</pre>
              </section>
            </Show>

            <Show when={pending()}>
              {(body) => (
                <ConfirmDialog
                  confirm={current().confirm!}
                  onCancel={() => setPending(null)}
                  onConfirm={() => void execute(body())}
                />
              )}
            </Show>
          </div>
        );
      }}
    </Show>
  );
}

function FieldControl(props: { field: Field; value: unknown; onChange: (value: unknown) => void }) {
  const inputId = `field-${props.field.name}`;
  return (
    <div class={`field ${props.field.type === "boolean" ? "field-boolean" : ""}`}>
      <Show when={props.field.type !== "boolean"}>
        <label for={inputId}>
          {props.field.label}
          <Show when={props.field.required}><span class="required">*</span></Show>
        </label>
      </Show>

      <Show when={props.field.type === "boolean"} fallback={
        <Show when={props.field.type === "select"} fallback={
          <Show when={props.field.type === "text" || props.field.type === "json"} fallback={
            <input
              id={inputId}
              type={props.field.type === "secret" ? "password" : props.field.type === "integer" ? "number" : "text"}
              min={props.field.min ?? undefined}
              max={props.field.max ?? undefined}
              placeholder={props.field.placeholder ?? undefined}
              value={String(props.value ?? "")}
              onInput={(event) => props.onChange(event.currentTarget.value)}
            />
          }>
            <textarea
              id={inputId}
              rows={props.field.type === "json" ? 6 : 3}
              placeholder={props.field.placeholder ?? undefined}
              value={String(props.value ?? "")}
              onInput={(event) => props.onChange(event.currentTarget.value)}
            />
          </Show>
        }>
          <select id={inputId} value={String(props.value ?? "")} onChange={(event) => props.onChange(event.currentTarget.value)}>
            <Show when={!props.field.required}><option value="">—</option></Show>
            <For each={props.field.choices}>
              {(choice) => <option value={choice.value}>{choice.label}</option>}
            </For>
          </select>
        </Show>
      }>
        <label class="checkbox-row" for={inputId}>
          <input id={inputId} type="checkbox" checked={Boolean(props.value)} onChange={(event) => props.onChange(event.currentTarget.checked)} />
          <span>{props.field.label}</span>
        </label>
      </Show>

      <Show when={props.field.description}>
        <div class="hint">{props.field.description}</div>
      </Show>
      <Show when={props.field.choices.length > 0}>
        <div class="hint">Choices: {props.field.choices.map((choice) => `${choice.value} (${choice.label})`).join(", ")}</div>
      </Show>
    </div>
  );
}
