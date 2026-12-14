import { For, Show, createSignal } from "solid-js";
import { Icon } from "./Icon";
import { bytes } from "./ui";
import { dateTime, num, t, tOr } from "../i18n";

const ACRONYMS = new Set([
  "id",
  "url",
  "uri",
  "api",
  "json",
  "ulid",
  "ip",
  "tls",
  "cpu",
  "ram",
  "gb",
  "mb",
  "kb",
  "mib",
  "gib",
  "io",
  "os",
  "ttl",
]);

const OK_VALUES = new Set(["ok", "applied", "active", "ready", "serving", "completed", "info"]);
const BAD_VALUES = new Set([
  "failed",
  "error",
  "revoked",
  "unreachable",
  "offline",
  "danger",
]);
const WARN_VALUES = new Set(["pending", "warn", "warning", "draining", "connecting"]);

export function JsonView(props: { value: unknown; label?: string }) {
  const [raw, setRaw] = createSignal(false);

  return (
    <div class="json-viewer">
      <div class="json-viewer-bar">
        <span class="muted">{props.label ?? t("json.human")}</span>
        <button type="button" class="json-view-toggle" onClick={() => setRaw(!raw())}>
          <Icon name={raw() ? "eye" : "database"} size={13} />
          {raw() ? t("json.humanView") : t("json.rawView")}
        </button>
      </div>
      <Show
        when={!raw()}
        fallback={<pre class="json-block">{JSON.stringify(props.value, null, 2)}</pre>}
      >
        <div class="json-view-body">
          <JsonNode value={props.value} depth={0} root />
        </div>
      </Show>
    </div>
  );
}

function JsonNode(props: { value: unknown; depth: number; name?: string; root?: boolean }) {
  const isObject = () =>
    props.value !== null && typeof props.value === "object" && !Array.isArray(props.value);
  const isArray = () => Array.isArray(props.value);

  return (
    <Show
      when={isObject()}
      fallback={
        <Show
          when={isArray()}
          fallback={<JsonPrimitive name={props.name} value={props.value} />}
        >
          <JsonArray value={props.value as unknown[]} depth={props.depth} name={props.name} />
        </Show>
      }
    >
      <JsonObject
        value={props.value as Record<string, unknown>}
        depth={props.depth}
        name={props.name}
        root={props.root}
      />
    </Show>
  );
}

function JsonObject(props: {
  value: Record<string, unknown>;
  depth: number;
  name?: string;
  root?: boolean;
}) {
  const entries = () => Object.entries(props.value);
  const body = () => (
    <div class="json-fields">
      <For each={entries()}>
        {([key, value]) => (
          <JsonEntry name={key} value={value} depth={props.depth + 1} />
        )}
      </For>
    </div>
  );

  return (
    <Show when={props.root} fallback={
      <details class="json-branch" open={props.depth < 2}>
        <summary>
          <span class="json-key">{humanLabel(props.name ?? "")}</span>
          <span class="json-summary">{t("json.fields", { count: num(entries().length) })}</span>
        </summary>
        {body()}
      </details>
    }>
      {body()}
    </Show>
  );
}

function JsonEntry(props: { name: string; value: unknown; depth: number }) {
  const nested = () =>
    props.value !== null && typeof props.value === "object";

  return (
    <Show
      when={nested()}
      fallback={
        <div class="json-field">
          <span class="json-key">{humanLabel(props.name)}</span>
          <span class="json-value">{formatValue(props.name, props.value)}</span>
        </div>
      }
    >
      <JsonNode value={props.value} depth={props.depth} name={props.name} />
    </Show>
  );
}

function JsonArray(props: { value: unknown[]; depth: number; name?: string }) {
  const primitives = () =>
    props.value.every((item) => item === null || typeof item !== "object");

  return (
    <Show
      when={primitives()}
      fallback={
        <details class="json-branch" open={props.depth < 2}>
          <summary>
            <span class="json-key">{humanLabel(props.name ?? t("json.items"))}</span>
            <span class="json-summary">
              {t("json.items", { count: num(props.value.length) })}
            </span>
          </summary>
          <div class="json-children">
            <For each={props.value}>
              {(item, index) => (
                <div class="json-array-item">
                  <span class="json-array-index">#{index() + 1}</span>
                  <JsonNode value={item} depth={props.depth + 1} root />
                </div>
              )}
            </For>
          </div>
        </details>
      }
    >
      <div class="json-field">
        <span class="json-key">{humanLabel(props.name ?? t("json.items"))}</span>
        <span class="json-chips">
          <Show when={props.value.length > 0} fallback={<span class="json-value">—</span>}>
            <For each={props.value}>
              {(item) => <span class="json-chip">{formatValue("", item)}</span>}
            </For>
          </Show>
        </span>
      </div>
    </Show>
  );
}

function JsonPrimitive(props: { name?: string; value: unknown }) {
  return (
    <div class="json-field">
      <span class="json-key">{humanLabel(props.name ?? t("json.value"))}</span>
      <span class="json-value">{formatValue(props.name ?? "", props.value)}</span>
    </div>
  );
}

function formatValue(key: string, value: unknown) {
  if (value === null || value === undefined) return "—";
  if (typeof value === "boolean") {
    return (
      <span class={`json-bool ${value ? "yes" : "no"}`}>
        {value ? t("json.yes") : t("json.no")}
      </span>
    );
  }
  if (typeof value === "number") {
    if (isTimestampKey(key)) {
      return <span title={String(value)}>{dateTime(value)}</span>;
    }
    if (key.endsWith("_centi") || key === "centi") {
      return (
        <>
          {num(value)} <span class="json-hint">({(value / 100).toFixed(2)})</span>
        </>
      );
    }
    if (key.endsWith("_bytes") || key === "bytes") {
      return (
        <>
          {num(value)} <span class="json-hint">({bytes(value)})</span>
        </>
      );
    }
    if (key.endsWith("_h") || key === "duration_h") {
      return `${num(value)} h`;
    }
    if (key.endsWith("per_gb")) {
      return `${num(value)} centi/GiB`;
    }
    if (key.endsWith("_gb") || key === "gb") {
      return `${num(value)} GiB`;
    }
    if (key.endsWith("_ms")) {
      return `${num(value)} ms`;
    }
    if (key.endsWith("_seconds") || key.endsWith("_secs")) {
      return `${num(value)} s`;
    }
    if (key.endsWith("_percent") || key.endsWith("_pct")) {
      return `${num(value)}%`;
    }
    return num(value);
  }
  if (typeof value === "string") {
    if (key === "level") {
      return (
        <span class={`job-log-level ${value}`}>
          {tOr(`logs.level.${value}`, value)}
        </span>
      );
    }
    if (key === "status") {
      return <span class={`json-status ${statusClass(value)}`}>{tOr(`jobs.${value}`, value)}</span>;
    }
    if (key === "source") {
      return <span class="log-source">{tOr(`logs.source.${value}`, value)}</span>;
    }
    if (isMachineId(value)) {
      return <span class="mono">{value}</span>;
    }
    if (value.length > 100) {
      return <code class="json-long">{value}</code>;
    }
    return value;
  }
  return JSON.stringify(value);
}

function statusClass(value: string): string {
  const normalized = value.toLowerCase();
  if (OK_VALUES.has(normalized)) return "ok";
  if (BAD_VALUES.has(normalized)) return "danger-danger";
  if (WARN_VALUES.has(normalized)) return "danger-warning";
  return "";
}

function isTimestampKey(key: string): boolean {
  return /(^|_)(at|time|timestamp)$/.test(key) || key === "now";
}

function isMachineId(value: string): boolean {
  return /^[0-9A-HJKMNP-TV-Z]{26}$/.test(value);
}

export function humanLabel(key: string): string {
  if (!key) return "";
  const words = key
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .split(/[_\s-]+/)
    .filter(Boolean);
  return words
    .map((word) => {
      const lower = word.toLowerCase();
      if (lower === "ids") return "IDs";
      if (lower === "urls") return "URLs";
      if (ACRONYMS.has(lower)) return word.toUpperCase();
      return word.charAt(0).toUpperCase() + word.slice(1);
    })
    .join(" ");
}
