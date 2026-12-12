import { createEffect, createSignal, For, on, onMount, Show } from "solid-js";
import { errorMessage, runAction } from "../api";
import type { Confirm, Manifest } from "../types";
import { Icon } from "../components/Icon";
import { PageHeader } from "../components/PageHeader";
import { ConfirmDialog, ErrorPanel, Loading } from "../components/ui";
import { dateTime, t } from "../i18n";
import { showToast } from "../toast";

interface TemplateRecord {
  template_id: string;
  name: string;
  description: string;
  content: string;
  enabled: boolean;
  created_at: number;
  updated_at: number;
}

interface UserAgentRule {
  match: string;
  format: string;
  enabled: boolean;
}

interface HeaderSettings {
  subscriptionUserinfo: boolean;
  profileTitle: string;
  profileWebPageUrl: string;
  supportUrl: string;
  profileUpdateInterval: string;
  announce: string;
  announceUrl: string;
  resetDay: string;
  injectBodyComments: boolean;
}

interface SettingsData {
  default_template_id: string | null;
  settings: Record<string, unknown>;
  updated_at: number;
  templates: TemplateRecord[];
}

interface OverrideData {
  user_id: number;
  override: {
    user_id: number;
    template_id: string | null;
    settings: Record<string, unknown>;
    updated_at: number;
  } | null;
  effective: {
    template_id: string | null;
    template_name: string | null;
    settings: Record<string, unknown>;
  };
}

function jsonText(value: unknown): string {
  return JSON.stringify(value ?? {}, null, 2);
}

function parseObject(text: string): Record<string, unknown> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text.trim() || "{}");
  } catch {
    throw new Error(t("subscriptionPage.invalidJson"));
  }
  if (!parsed || Array.isArray(parsed) || typeof parsed !== "object") {
    throw new Error(t("subscriptionPage.invalidJson"));
  }
  return parsed as Record<string, unknown>;
}

function parseRules(settings: Record<string, unknown>): UserAgentRule[] {
  const value = settings.user_agent_rules;
  if (!Array.isArray(value)) return [];
  return value
    .filter((rule): rule is Record<string, unknown> => !!rule && typeof rule === "object" && !Array.isArray(rule))
    .map((rule) => {
      let format = typeof rule.format === "string" ? rule.format : "base64";
      // Older rules used the legacy names; show the format that replaced them.
      if (format === "links") format = "base64";
      if (format === "bundle") format = "hybrid";
      if (format === "v2rayng") format = "xray";
      return {
        match: typeof rule.match === "string" ? rule.match : "",
        format,
        enabled: rule.enabled !== false,
      };
    });
}

function normalizeRules(rules: UserAgentRule[]): Record<string, unknown>[] {
  return rules
    .map((rule) => ({
      match: rule.match.trim(),
      format: rule.format,
      enabled: rule.enabled,
    }))
    .filter((rule) => rule.match.length > 0);
}

function parseHeaders(settings: Record<string, unknown>): HeaderSettings {
  const raw = settings.response_headers;
  const value =
    raw && typeof raw === "object" && !Array.isArray(raw)
      ? (raw as Record<string, unknown>)
      : {};
  const interval = value.profile_update_interval;
  return {
    subscriptionUserinfo: value.subscription_userinfo === true,
    profileTitle: typeof value.profile_title === "string" ? value.profile_title : "",
    profileWebPageUrl:
      typeof value.profile_web_page_url === "string" ? value.profile_web_page_url : "",
    supportUrl: typeof value.support_url === "string" ? value.support_url : "",
    profileUpdateInterval:
      typeof interval === "number" && Number.isFinite(interval) ? String(interval) : "",
    announce: typeof value.announce === "string" ? value.announce : "",
    announceUrl: typeof value.announce_url === "string" ? value.announce_url : "",
    resetDay:
      typeof value.reset_day === "number" && Number.isFinite(value.reset_day)
        ? String(value.reset_day)
        : "",
    injectBodyComments: value.inject_body_comments === true,
  };
}

function normalizeHeaders(headers: HeaderSettings): Record<string, unknown> | null {
  const value: Record<string, unknown> = {};
  if (headers.subscriptionUserinfo) value.subscription_userinfo = true;
  const title = headers.profileTitle.trim();
  if (title) value.profile_title = title;
  const webPage = headers.profileWebPageUrl.trim();
  if (webPage) value.profile_web_page_url = webPage;
  const support = headers.supportUrl.trim();
  if (support) value.support_url = support;
  const interval = Number(headers.profileUpdateInterval);
  if (headers.profileUpdateInterval.trim() && Number.isInteger(interval) && interval > 0) {
    value.profile_update_interval = interval;
  }
  const announce = headers.announce.trim();
  if (announce) value.announce = announce;
  const announceUrl = headers.announceUrl.trim();
  if (announceUrl) value.announce_url = announceUrl;
  const resetDay = Number(headers.resetDay);
  if (headers.resetDay.trim() && Number.isInteger(resetDay) && resetDay >= 1 && resetDay <= 31) {
    value.reset_day = resetDay;
  }
  if (headers.injectBodyComments) value.inject_body_comments = true;
  return Object.keys(value).length > 0 ? value : null;
}

export function SubscriptionSettings(props: { manifest: Manifest; refresh: number }) {
  const [data, setData] = createSignal<SettingsData | null>(null);
  const [loading, setLoading] = createSignal(true);
  const [error, setError] = createSignal<string | null>(null);
  const [saving, setSaving] = createSignal(false);
  const [defaultTemplate, setDefaultTemplate] = createSignal("");
  const [settingsText, setSettingsText] = createSignal("{}");
  const [settingsError, setSettingsError] = createSignal<string | null>(null);
  const [rules, setRules] = createSignal<UserAgentRule[]>([]);
  const [rulesDirty, setRulesDirty] = createSignal(false);
  const [headers, setHeaders] = createSignal<HeaderSettings>({
    subscriptionUserinfo: false,
    profileTitle: "",
    profileWebPageUrl: "",
    supportUrl: "",
    profileUpdateInterval: "",
    announce: "",
    announceUrl: "",
    resetDay: "",
    injectBodyComments: false,
  });
  const [headersDirty, setHeadersDirty] = createSignal(false);
  const [enforceDeviceLimit, setEnforceDeviceLimit] = createSignal(false);
  const [deviceLimitDirty, setDeviceLimitDirty] = createSignal(false);

  const [editorOpen, setEditorOpen] = createSignal(false);
  const [editingId, setEditingId] = createSignal<string | null>(null);
  const [name, setName] = createSignal("");
  const [description, setDescription] = createSignal("");
  const [content, setContent] = createSignal("");
  const [enabled, setEnabled] = createSignal(true);
  const [editorError, setEditorError] = createSignal<string | null>(null);
  const [previewing, setPreviewing] = createSignal(false);
  const [previewHtml, setPreviewHtml] = createSignal<string | null>(null);
  const [deleteTarget, setDeleteTarget] = createSignal<TemplateRecord | null>(null);

  const [overrideUserId, setOverrideUserId] = createSignal("");
  const [override, setOverride] = createSignal<OverrideData | null>(null);
  const [overrideLoading, setOverrideLoading] = createSignal(false);
  const [overrideError, setOverrideError] = createSignal<string | null>(null);
  const [overrideTemplate, setOverrideTemplate] = createSignal("");
  const [overrideSettings, setOverrideSettings] = createSignal("{}");
  const [removeOverrideOpen, setRemoveOverrideOpen] = createSignal(false);

  const canWrite = () =>
    props.manifest.actions.some((action) => action.id === "subscription.templates.create");

  async function load(resetEditors = true) {
    setLoading(true);
    setError(null);
    try {
      const response = await runAction<SettingsData>("subscription.settings.get", {});
      setData(response);
      if (resetEditors) {
        setDefaultTemplate(response.default_template_id ?? "");
        setSettingsText(jsonText(response.settings));
        setRules(parseRules(response.settings));
        setRulesDirty(false);
        setHeaders(parseHeaders(response.settings));
        setHeadersDirty(false);
        setEnforceDeviceLimit(response.settings.enforce_device_limit === true);
        setDeviceLimitDirty(false);
        setSettingsError(null);
      }
    } catch (cause) {
      setError(errorMessage(cause));
    } finally {
      setLoading(false);
    }
  }

  onMount(() => void load());
  createEffect(
    on(
      () => props.refresh,
      () => {
        if (!editorOpen()) void load(false);
      },
      { defer: true },
    ),
  );

  function addRule() {
    setRules((current) => [...current, { match: "", format: "base64", enabled: true }]);
    setRulesDirty(true);
  }

  function updateRule(index: number, patch: Partial<UserAgentRule>) {
    setRules((current) =>
      current.map((rule, position) => (position === index ? { ...rule, ...patch } : rule)),
    );
    setRulesDirty(true);
  }

  function removeRule(index: number) {
    setRules((current) => current.filter((_, position) => position !== index));
    setRulesDirty(true);
  }

  function updateHeaders(patch: Partial<HeaderSettings>) {
    setHeaders((current) => ({ ...current, ...patch }));
    setHeadersDirty(true);
  }

  async function saveSettings() {
    setSettingsError(null);
    let settings: Record<string, unknown>;
    try {
      settings = parseObject(settingsText());
    } catch (cause) {
      setSettingsError(errorMessage(cause));
      return;
    }
    if (headersDirty()) {
      const normalized = normalizeHeaders(headers());
      if (normalized) {
        settings.response_headers = normalized;
      } else {
        delete settings.response_headers;
      }
    }
    if (deviceLimitDirty()) {
      if (enforceDeviceLimit()) {
        settings.enforce_device_limit = true;
      } else {
        delete settings.enforce_device_limit;
      }
    }
    if (rulesDirty()) {
      const normalized = normalizeRules(rules());
      if (normalized.length > 0) {
        settings.user_agent_rules = normalized;
      } else {
        delete settings.user_agent_rules;
      }
    }
    setSaving(true);
    try {
      await runAction("subscription.settings.update", {
        default_template_id: defaultTemplate(),
        settings,
      });
      showToast(t("subscriptionPage.saved"), { duration: 3_000 });
      await load();
    } catch (cause) {
      setSettingsError(errorMessage(cause));
    } finally {
      setSaving(false);
    }
  }

  function openNew() {
    setEditingId(null);
    setName("");
    setDescription("");
    setContent("");
    setEnabled(true);
    setEditorError(null);
    setEditorOpen(true);
  }

  function openEdit(template: TemplateRecord) {
    setEditingId(template.template_id);
    setName(template.name);
    setDescription(template.description);
    setContent(template.content);
    setEnabled(template.enabled);
    setEditorError(null);
    setEditorOpen(true);
  }

  function closeEditor() {
    setEditorOpen(false);
    setEditorError(null);
  }

  async function saveTemplate() {
    setEditorError(null);
    if (!name().trim()) {
      setEditorError(t("subscriptionPage.nameRequired"));
      return;
    }
    if (!content().trim()) {
      setEditorError(t("subscriptionPage.contentRequired"));
      return;
    }
    setSaving(true);
    try {
      const fields = {
        name: name().trim(),
        description: description(),
        content: content(),
        enabled: enabled(),
      };
      if (editingId()) {
        await runAction("subscription.templates.update", {
          template_id: editingId(),
          ...fields,
        });
      } else {
        await runAction("subscription.templates.create", fields);
      }
      showToast(t("subscriptionPage.saved"), { duration: 3_000 });
      closeEditor();
      await load();
    } catch (cause) {
      setEditorError(errorMessage(cause));
    } finally {
      setSaving(false);
    }
  }

  async function previewTemplate() {
    setEditorError(null);
    if (!content().trim()) {
      setEditorError(t("subscriptionPage.contentRequired"));
      return;
    }
    setPreviewing(true);
    try {
      const settings = parseObject(settingsText());
      const result = await runAction<{ html: string }>("subscription.templates.preview", {
        content: content(),
        settings,
      });
      setPreviewHtml(result.html);
    } catch (cause) {
      setEditorError(errorMessage(cause));
    } finally {
      setPreviewing(false);
    }
  }

  async function deleteTemplate() {
    const template = deleteTarget();
    if (!template) return;
    setSaving(true);
    try {
      await runAction("subscription.templates.delete", { template_id: template.template_id });
      setDeleteTarget(null);
      if (editingId() === template.template_id) closeEditor();
      showToast(t("subscriptionPage.saved"), { duration: 3_000 });
      await load();
    } catch (cause) {
      setError(errorMessage(cause));
    } finally {
      setSaving(false);
    }
  }

  async function loadOverride() {
    const userId = Number(overrideUserId());
    if (!Number.isInteger(userId) || userId < 1) {
      setOverrideError(t("subscriptionPage.invalidUserId"));
      return;
    }
    setOverrideLoading(true);
    setOverrideError(null);
    try {
      const response = await runAction<OverrideData>("subscription.overrides.get", {
        user_id: userId,
      });
      setOverride(response);
      setOverrideTemplate(response.override?.template_id ?? "");
      setOverrideSettings(jsonText(response.override?.settings ?? {}));
    } catch (cause) {
      setOverride(null);
      setOverrideError(errorMessage(cause));
    } finally {
      setOverrideLoading(false);
    }
  }

  async function saveOverride() {
    const current = override();
    if (!current) return;
    setOverrideError(null);
    let settings: Record<string, unknown>;
    try {
      settings = parseObject(overrideSettings());
    } catch (cause) {
      setOverrideError(errorMessage(cause));
      return;
    }
    setSaving(true);
    try {
      await runAction("subscription.overrides.update", {
        user_id: current.user_id,
        template_id: overrideTemplate(),
        settings,
      });
      showToast(t("subscriptionPage.saved"), { duration: 3_000 });
      await loadOverride();
    } catch (cause) {
      setOverrideError(errorMessage(cause));
    } finally {
      setSaving(false);
    }
  }

  async function removeOverride() {
    const current = override();
    if (!current) return;
    setSaving(true);
    try {
      await runAction("subscription.overrides.delete", { user_id: current.user_id });
      setRemoveOverrideOpen(false);
      setOverride(null);
      setOverrideTemplate("");
      setOverrideSettings("{}");
      showToast(t("subscriptionPage.overrideRemoved"), { duration: 3_000 });
      await load(false);
    } catch (cause) {
      setOverrideError(errorMessage(cause));
    } finally {
      setSaving(false);
    }
  }

  const deleteConfirm = (): Confirm => ({
    title: t("subscriptionPage.deleteTitle"),
    body: t("subscriptionPage.deleteBody"),
    confirm_label: t("common.delete"),
    danger: "danger",
  });

  const removeConfirm = (): Confirm => ({
    title: t("subscriptionPage.removeOverrideTitle"),
    body: t("subscriptionPage.removeOverrideBody"),
    confirm_label: t("subscriptionPage.removeOverride"),
    danger: "warning",
  });

  return (
    <div class="stack">
      <PageHeader
        title={t("subscriptionPage.title")}
        info={t("subscriptionPage.subtitle")}
      >
        <Show when={canWrite()}>
          <button class="primary" onClick={openNew}>
            <Icon name="plus" size={16} /> {t("subscriptionPage.newTemplate")}
          </button>
        </Show>
        <button class="secondary" onClick={() => void load()}>
          <Icon name="refresh" size={16} /> {t("common.refresh")}
        </button>
      </PageHeader>

      <Show when={error()}>
        <ErrorPanel message={error()!} retry={() => void load()} />
      </Show>

      <Show when={loading()} fallback={
        <Show when={data()}>
          {(current) => (
            <>
              <section class="card form-card">
                <div class="card-head">
                  <div>
                    <h2>{t("subscriptionPage.defaultTitle")}</h2>
                    <p class="muted small">{t("subscriptionPage.defaultHint")}</p>
                  </div>
                </div>
                <div class="form-grid">
                  <label class="field">
                    <span>{t("subscriptionPage.defaultTemplate")}</span>
                    <select
                      value={defaultTemplate()}
                      disabled={!canWrite()}
                      onChange={(event) => setDefaultTemplate(event.currentTarget.value)}
                    >
                      <option value="" selected={defaultTemplate() === ""}>
                        {t("subscriptionPage.builtin")}
                      </option>
                      <For each={current().templates}>
                        {(template) => (
                          <option
                            value={template.template_id}
                            selected={defaultTemplate() === template.template_id}
                          >
                            {template.name}
                            {template.enabled ? "" : ` (${t("subscriptionPage.disabled")})`}
                          </option>
                        )}
                      </For>
                    </select>
                  </label>
                  <label class="field">
                    <span>{t("subscriptionPage.settings")}</span>
                    <textarea
                      rows={8}
                      value={settingsText()}
                      disabled={!canWrite()}
                      placeholder={'{"title":"My VPN","subtitle":"Choose a package"}'}
                      onInput={(event) => setSettingsText(event.currentTarget.value)}
                    />
                  </label>
                </div>
                <p class="muted small">{t("subscriptionPage.settingsHint")}</p>
                <Show when={settingsError()}>
                  <p class="inline-error">{settingsError()}</p>
                </Show>
                <Show when={canWrite()}>
                  <div class="form-actions">
                    <span />
                    <button class="primary" disabled={saving()} onClick={() => void saveSettings()}>
                      <Icon name="check" size={16} /> {t("subscriptionPage.saveSettings")}
                    </button>
                  </div>
                </Show>
              </section>

              <section class="card form-card">
                <div class="card-head">
                  <div>
                    <h2>{t("subscriptionPage.headersTitle")}</h2>
                    <p class="muted small">{t("subscriptionPage.headersHint")}</p>
                  </div>
                </div>
                <div class="form-grid">
                  <label class="checkbox-row">
                    <input
                      type="checkbox"
                      checked={headers().subscriptionUserinfo}
                      disabled={!canWrite()}
                      onChange={(event) =>
                        updateHeaders({ subscriptionUserinfo: event.currentTarget.checked })
                      }
                    />
                    <span>{t("subscriptionPage.headerUserinfo")}</span>
                  </label>
                  <label class="field">
                    <span>{t("subscriptionPage.headerProfileTitle")}</span>
                    <input
                      value={headers().profileTitle}
                      disabled={!canWrite()}
                      placeholder="My VPN"
                      onInput={(event) => updateHeaders({ profileTitle: event.currentTarget.value })}
                    />
                  </label>
                  <label class="field">
                    <span>{t("subscriptionPage.headerWebPage")}</span>
                    <input
                      type="url"
                      value={headers().profileWebPageUrl}
                      disabled={!canWrite()}
                      placeholder="https://panel.example"
                      onInput={(event) =>
                        updateHeaders({ profileWebPageUrl: event.currentTarget.value })
                      }
                    />
                  </label>
                  <label class="field">
                    <span>{t("subscriptionPage.headerSupport")}</span>
                    <input
                      type="url"
                      value={headers().supportUrl}
                      disabled={!canWrite()}
                      placeholder="https://t.me/support"
                      onInput={(event) => updateHeaders({ supportUrl: event.currentTarget.value })}
                    />
                  </label>
                  <label class="field">
                    <span>{t("subscriptionPage.headerUpdateInterval")}</span>
                    <input
                      type="number"
                      min="1"
                      max="168"
                      value={headers().profileUpdateInterval}
                      disabled={!canWrite()}
                      placeholder="12"
                      onInput={(event) =>
                        updateHeaders({ profileUpdateInterval: event.currentTarget.value })
                      }
                    />
                  </label>
                  <label class="field">
                    <span>{t("subscriptionPage.headerAnnounce")}</span>
                    <textarea
                      rows={2}
                      value={headers().announce}
                      disabled={!canWrite()}
                      placeholder={t("subscriptionPage.headerAnnouncePlaceholder")}
                      onInput={(event) => updateHeaders({ announce: event.currentTarget.value })}
                    />
                  </label>
                  <label class="field">
                    <span>{t("subscriptionPage.headerAnnounceUrl")}</span>
                    <input
                      type="url"
                      value={headers().announceUrl}
                      disabled={!canWrite()}
                      placeholder="https://t.me/announcements"
                      onInput={(event) => updateHeaders({ announceUrl: event.currentTarget.value })}
                    />
                  </label>
                  <label class="field">
                    <span>{t("subscriptionPage.headerResetDay")}</span>
                    <input
                      type="number"
                      min="1"
                      max="31"
                      value={headers().resetDay}
                      disabled={!canWrite()}
                      placeholder="1"
                      onInput={(event) => updateHeaders({ resetDay: event.currentTarget.value })}
                    />
                  </label>
                  <label class="checkbox-row">
                    <input
                      type="checkbox"
                      checked={headers().injectBodyComments}
                      disabled={!canWrite()}
                      onChange={(event) =>
                        updateHeaders({ injectBodyComments: event.currentTarget.checked })
                      }
                    />
                    <span>{t("subscriptionPage.headerBodyComments")}</span>
                  </label>
                </div>
                <Show when={canWrite()}>
                  <div class="form-actions">
                    <span />
                    <button class="primary" disabled={saving()} onClick={() => void saveSettings()}>
                      <Icon name="check" size={16} /> {t("subscriptionPage.saveSettings")}
                    </button>
                  </div>
                </Show>
              </section>

              <section class="card form-card">
                <div class="card-head">
                  <div>
                    <h2>{t("subscriptionPage.deviceTrackingTitle")}</h2>
                    <p class="muted small">{t("subscriptionPage.deviceTrackingHint")}</p>
                  </div>
                </div>
                <label class="checkbox-row">
                  <input
                    type="checkbox"
                    checked={enforceDeviceLimit()}
                    disabled={!canWrite()}
                    onChange={(event) => {
                      setEnforceDeviceLimit(event.currentTarget.checked);
                      setDeviceLimitDirty(true);
                    }}
                  />
                  <span>{t("subscriptionPage.enforceDeviceLimit")}</span>
                </label>
                <Show when={canWrite()}>
                  <div class="form-actions">
                    <span />
                    <button class="primary" disabled={saving()} onClick={() => void saveSettings()}>
                      <Icon name="check" size={16} /> {t("subscriptionPage.saveSettings")}
                    </button>
                  </div>
                </Show>
              </section>

              <section class="card form-card">
                <div class="card-head">
                  <div>
                    <h2>{t("subscriptionPage.rulesTitle")}</h2>
                    <p class="muted small">{t("subscriptionPage.rulesHint")}</p>
                  </div>
                  <Show when={canWrite()}>
                    <button class="secondary" onClick={addRule}>
                      <Icon name="plus" size={16} /> {t("subscriptionPage.addRule")}
                    </button>
                  </Show>
                </div>
                <Show
                  when={rules().length > 0}
                  fallback={<p class="muted small">{t("subscriptionPage.emptyRules")}</p>}
                >
                  <div class="table-scroll">
                    <table>
                      <thead>
                        <tr>
                          <th>{t("subscriptionPage.ruleMatch")}</th>
                          <th>{t("subscriptionPage.ruleFormat")}</th>
                          <th />
                        </tr>
                      </thead>
                      <tbody>
                        <For each={rules()}>
                          {(rule, index) => (
                            <tr>
                              <td>
                                <input
                                  value={rule.match}
                                  disabled={!canWrite()}
                                  placeholder="v2rayNG"
                                  onInput={(event) =>
                                    updateRule(index(), { match: event.currentTarget.value })
                                  }
                                />
                              </td>
                              <td>
                                <select
                                  value={rule.format}
                                  disabled={!canWrite()}
                                  onChange={(event) =>
                                    updateRule(index(), { format: event.currentTarget.value })
                                  }
                                >
                                  <option value="base64">{t("subscriptionPage.formatBase64")}</option>
                                  <option value="xray">{t("subscriptionPage.formatXray")}</option>
                                  <option value="hybrid">{t("subscriptionPage.formatHybrid")}</option>
                                  <option value="json">{t("subscriptionPage.formatJson")}</option>
                                  <option value="html">{t("subscriptionPage.formatHtml")}</option>
                                  <option value="wireguard">{t("subscriptionPage.formatWireguard")}</option>
                                  <option value="openvpn">{t("subscriptionPage.formatOpenvpn")}</option>
                                </select>
                              </td>
                              <td>
                                <button
                                  class="danger"
                                  disabled={!canWrite()}
                                  title={t("subscriptionPage.removeRule")}
                                  onClick={() => removeRule(index())}
                                >
                                  <Icon name="trash" size={16} />
                                </button>
                              </td>
                            </tr>
                          )}
                        </For>
                      </tbody>
                    </table>
                  </div>
                </Show>
              </section>

              <section class="table-card">
                <div class="card-head">
                  <div>
                    <h2>{t("subscriptionPage.templatesTitle")}</h2>
                    <p class="muted small">{t("subscriptionPage.templatesHint")}</p>
                  </div>
                </div>
                <Show
                  when={current().templates.length > 0}
                  fallback={<p class="muted small">{t("subscriptionPage.emptyTemplates")}</p>}
                >
                  <div class="table-scroll">
                    <table>
                      <thead>
                        <tr>
                          <th>{t("subscriptionPage.name")}</th>
                          <th>{t("subscriptionPage.status")}</th>
                          <th>{t("subscriptionPage.updatedAt")}</th>
                          <th />
                        </tr>
                      </thead>
                      <tbody>
                        <For each={current().templates}>
                          {(template) => (
                            <tr>
                              <td>
                                <strong>{template.name}</strong>
                                <Show when={template.description}>
                                  <div class="muted small">{template.description}</div>
                                </Show>
                              </td>
                              <td>
                                {template.enabled
                                  ? t("subscriptionPage.enabled")
                                  : t("subscriptionPage.disabled")}
                                <Show when={current().default_template_id === template.template_id}>
                                  <span class="muted small">
                                    {" "}· {t("subscriptionPage.defaultBadge")}
                                  </span>
                                </Show>
                              </td>
                              <td>{dateTime(template.updated_at)}</td>
                              <td class="row-actions">
                                <Show when={canWrite()}>
                                  <button class="secondary" onClick={() => openEdit(template)}>
                                    <Icon name="edit" size={15} /> {t("common.edit")}
                                  </button>
                                </Show>
                                <Show when={canWrite()}>
                                  <button
                                    class="icon-button danger"
                                    aria-label={t("common.delete")}
                                    onClick={() => setDeleteTarget(template)}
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
                </Show>
              </section>

              <Show when={editorOpen() && canWrite()}>
                <section class="card form-card">
                  <div class="card-head">
                    <div>
                      <h2>
                        {editingId()
                          ? t("subscriptionPage.editTemplate")
                          : t("subscriptionPage.newTemplate")}
                      </h2>
                      <p class="muted small">{t("subscriptionPage.templateContentHint")}</p>
                    </div>
                    <button class="icon-button" aria-label={t("common.close")} onClick={closeEditor}>
                      <Icon name="x" size={18} />
                    </button>
                  </div>
                  <div class="form-grid">
                    <label class="field">
                      <span>{t("subscriptionPage.name")}</span>
                      <input
                        type="text"
                        value={name()}
                        onInput={(event) => setName(event.currentTarget.value)}
                      />
                    </label>
                    <label class="field">
                      <span>{t("subscriptionPage.description")}</span>
                      <input
                        type="text"
                        value={description()}
                        onInput={(event) => setDescription(event.currentTarget.value)}
                      />
                    </label>
                  </div>
                  <label class="field">
                    <span>{t("subscriptionPage.content")}</span>
                    <textarea
                      rows={18}
                      class="template-editor"
                      value={content()}
                      onInput={(event) => setContent(event.currentTarget.value)}
                    />
                  </label>
                  <label class="checkbox-row">
                    <input
                      type="checkbox"
                      checked={enabled()}
                      onChange={(event) => setEnabled(event.currentTarget.checked)}
                    />
                    <span>{t("subscriptionPage.enabled")}</span>
                  </label>
                  <Show when={editorError()}>
                    <p class="inline-error">{editorError()}</p>
                  </Show>
                  <div class="form-actions">
                    <button
                      class="secondary"
                      disabled={previewing()}
                      onClick={() => void previewTemplate()}
                    >
                      <Icon name="eye" size={16} /> {t("subscriptionPage.preview")}
                    </button>
                    <div class="row-actions">
                      <button class="secondary" onClick={closeEditor}>
                        {t("common.cancel")}
                      </button>
                      <button class="primary" disabled={saving()} onClick={() => void saveTemplate()}>
                        <Icon name="check" size={16} /> {t("common.save")}
                      </button>
                    </div>
                  </div>
                </section>
              </Show>

              <section class="card form-card">
                <div class="card-head">
                  <div>
                    <h2>{t("subscriptionPage.overrideTitle")}</h2>
                    <p class="muted small">{t("subscriptionPage.overrideHint")}</p>
                  </div>
                </div>
                <div class="form-grid">
                  <label class="field">
                    <span>{t("subscriptionPage.userId")}</span>
                    <input
                      type="number"
                      min="1"
                      value={overrideUserId()}
                      onInput={(event) => setOverrideUserId(event.currentTarget.value)}
                    />
                  </label>
                  <div class="field field-boolean">
                    <button
                      class="secondary"
                      disabled={overrideLoading()}
                      onClick={() => void loadOverride()}
                    >
                      <Icon name="search" size={16} /> {t("subscriptionPage.load")}
                    </button>
                  </div>
                </div>
                <Show when={overrideError()}>
                  <p class="inline-error">{overrideError()}</p>
                </Show>
                <Show when={override()}>
                  {(current) => (
                    <>
                      <p class="muted small">
                        {t("subscriptionPage.effective")}:{" "}
                        {current().effective.template_name ?? t("subscriptionPage.builtin")}
                      </p>
                      <div class="form-grid">
                        <label class="field">
                          <span>{t("subscriptionPage.template")}</span>
                          <select
                            value={overrideTemplate()}
                            disabled={!canWrite()}
                            onChange={(event) =>
                              setOverrideTemplate(event.currentTarget.value)
                            }
                          >
                            <option value="" selected={overrideTemplate() === ""}>
                              {t("subscriptionPage.inherit")}
                            </option>
                            <For each={data()?.templates ?? []}>
                              {(template) => (
                                <option
                                  value={template.template_id}
                                  selected={overrideTemplate() === template.template_id}
                                >
                                  {template.name}
                                </option>
                              )}
                            </For>
                          </select>
                        </label>
                        <label class="field">
                          <span>{t("subscriptionPage.settings")}</span>
                          <textarea
                            rows={8}
                            value={overrideSettings()}
                            disabled={!canWrite()}
                            onInput={(event) =>
                              setOverrideSettings(event.currentTarget.value)
                            }
                          />
                        </label>
                      </div>
                      <Show when={!current().override}>
                        <p class="muted small">{t("subscriptionPage.noOverride")}</p>
                      </Show>
                      <Show when={canWrite()}>
                        <div class="form-actions">
                          <button
                            class="danger"
                            disabled={saving() || !current().override}
                            onClick={() => setRemoveOverrideOpen(true)}
                          >
                            <Icon name="trash" size={16} />{" "}
                            {t("subscriptionPage.removeOverride")}
                          </button>
                          <button
                            class="primary"
                            disabled={saving()}
                            onClick={() => void saveOverride()}
                          >
                            <Icon name="check" size={16} />{" "}
                            {t("subscriptionPage.saveOverride")}
                          </button>
                        </div>
                      </Show>
                    </>
                  )}
                </Show>
              </section>
            </>
          )}
        </Show>
      }>
        <Loading label={t("subscriptionPage.loading")} rows={5} />
      </Show>

      <Show when={deleteTarget()}>
        {(template) => (
          <ConfirmDialog
            confirm={deleteConfirm()}
            onConfirm={() => void deleteTemplate()}
            onCancel={() => setDeleteTarget(null)}
          />
        )}
      </Show>

      <Show when={removeOverrideOpen()}>
        <ConfirmDialog
          confirm={removeConfirm()}
          onConfirm={() => void removeOverride()}
          onCancel={() => setRemoveOverrideOpen(false)}
        />
      </Show>

      <Show when={previewHtml()}>
        <div
          class="modal-backdrop action-backdrop modal-depth-8"
          onClick={(event) => {
            if (event.target === event.currentTarget) setPreviewHtml(null);
          }}
        >
          <div class="modal detail-modal template-preview-modal" role="dialog" aria-modal="true">
            <header class="modal-bar">
              <span class="modal-bar-icon"><Icon name="eye" size={22} /></span>
              <div class="modal-bar-copy">
                <h2>{t("subscriptionPage.preview")}</h2>
                <p>{t("subscriptionPage.previewHint")}</p>
              </div>
              <div class="modal-bar-actions">
                <button
                  class="icon-button"
                  aria-label={t("common.close")}
                  onClick={() => setPreviewHtml(null)}
                >
                  <Icon name="x" size={18} />
                </button>
              </div>
            </header>
            <div class="modal-body template-preview-body">
              <iframe
                title={t("subscriptionPage.preview")}
                sandbox="allow-scripts allow-forms allow-popups allow-modals"
                srcdoc={previewHtml() ?? ""}
              />
            </div>
          </div>
        </div>
      </Show>
    </div>
  );
}
