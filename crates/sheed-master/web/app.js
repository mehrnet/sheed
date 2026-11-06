// A manifest-driven shell. All capabilities, labels, fields, choices, and
// confirmation dialogs come from /api/v1/manifest.
"use strict";

const TOKEN_KEY = "sheed_token";
const state = { token: null, manifest: null, selected: null };

function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs)) {
    if (value == null || value === false) continue;
    if (key === "class") node.className = value;
    else if (key === "text") node.textContent = value;
    else if (key.startsWith("on") && typeof value === "function") {
      node.addEventListener(key.slice(2), value);
    } else if (value === true) node.setAttribute(key, "");
    else node.setAttribute(key, value);
  }
  for (const child of children.flat()) {
    if (child == null || child === false) continue;
    node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return node;
}

async function api(path, options = {}) {
  const headers = { "Content-Type": "application/json", ...(options.headers || {}) };
  if (state.token) headers.Authorization = `Bearer ${state.token}`;
  const response = await fetch(path, { ...options, headers });
  let data = null;
  try { data = await response.json(); } catch { /* text or empty */ }
  if (!response.ok) {
    if (response.status === 401 && state.token) {
      state.token = null;
      state.manifest = null;
      localStorage.removeItem(TOKEN_KEY);
      showLogin();
    }
    const error = new Error(data?.error?.message || `HTTP ${response.status}`);
    error.status = response.status;
    error.code = data?.error?.code;
    throw error;
  }
  return data;
}

async function publicJSON(path, options = {}) {
  const response = await fetch(path, {
    ...options,
    headers: { "Content-Type": "application/json", ...(options.headers || {}) },
  });
  const data = await response.json().catch(() => null);
  if (!response.ok) {
    const error = new Error(data?.error?.message || `HTTP ${response.status}`);
    error.status = response.status;
    throw error;
  }
  return data;
}

function setStatus(text, kind = "") {
  const node = document.getElementById("status");
  if (!node) return;
  node.textContent = text;
  node.className = `status ${kind}`;
}

function clearModal() {
  document.getElementById("modal-root").replaceChildren();
}

function confirmModal(confirm) {
  return new Promise((resolve) => {
    const close = (value) => { clearModal(); resolve(value); };
    const danger = confirm.danger === "danger" ? "danger" : confirm.danger === "warning" ? "warn" : "primary";
    const backdrop = el("div", { class: "modal-backdrop" },
      el("div", { class: "modal" },
        el("h2", { text: confirm.title }),
        el("p", { text: confirm.body }),
        el("div", { class: "actions" },
          el("button", { onclick: () => close(false) }, "Cancel"),
          el("button", { class: danger, onclick: () => close(true) }, confirm.confirm_label || "Confirm")
        )
      )
    );
    backdrop.addEventListener("click", (event) => { if (event.target === backdrop) close(false); });
    document.getElementById("modal-root").replaceChildren(backdrop);
  });
}

function showLogin() {
  const app = document.getElementById("app");
  const username = el("input", { type: "text", autocomplete: "username", placeholder: "root" });
  const password = el("input", { type: "password", autocomplete: "current-password" });
  const error = el("div", { class: "error" });
  const submit = el("button", { class: "primary", type: "submit" }, "Sign in");
  const form = el("form", {},
    el("div", { class: "field" }, el("label", { text: "Username" }), username),
    el("div", { class: "field" }, el("label", { text: "Password" }), password),
    error,
    el("div", { class: "actions-row" }, submit)
  );
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    error.textContent = "";
    submit.disabled = true;
    try {
      const data = await publicJSON("/api/v1/auth/login", {
        method: "POST",
        body: JSON.stringify({ username: username.value, password: password.value }),
      });
      state.token = data.token;
      localStorage.setItem(TOKEN_KEY, data.token);
      await loadManifest();
    } catch (e) {
      error.textContent = e.message;
    } finally {
      submit.disabled = false;
    }
  });
  app.replaceChildren(
    el("div", { class: "auth-wrap" },
      el("div", { class: "auth-card" },
        el("div", { class: "brand", text: "sheed" }),
        el("p", { text: "Sign in to the sheed control panel." }),
        form
      )
    )
  );
  setTimeout(() => username.focus(), 0);
}

function showNoOwner() {
  const app = document.getElementById("app");
  app.replaceChildren(
    el("div", { class: "auth-wrap" },
      el("div", { class: "auth-card" },
        el("div", { class: "brand", text: "sheed" }),
        el("p", { text: "No owner account exists yet." }),
        el("p", { text: "For security, owner creation is CLI-only. Run this on the panel host:" }),
        el("pre", { class: "result" }, "sheed -C <instance> setup --username root"),
        el("div", { class: "actions-row" },
          el("button", { class: "primary", onclick: () => location.reload() }, "Refresh")
        )
      )
    )
  );
}

async function loadManifest() {
  const manifest = await api("/api/v1/manifest");
  state.manifest = manifest;
  renderShell();
}

function findAction(id) {
  return state.manifest.actions.find((action) => action.id === id);
}

function renderShell() {
  const app = document.getElementById("app");
  const nav = el("nav", { class: "nav" });
  for (const group of state.manifest.navigation) {
    const actions = group.actions.map(findAction).filter(Boolean);
    if (!actions.length) continue;
    nav.append(
      el("div", { class: "nav-group" },
        el("div", { class: "label", text: group.label }),
        ...actions.map((action) =>
          el("button", {
            class: "nav-action",
            "data-action": action.id,
            onclick: () => selectAction(action.id),
          }, action.title)
        )
      )
    );
  }
  const principal = state.manifest.principal;
  const sidebar = el("aside", { class: "sidebar" },
    el("div", { class: "brand", text: "sheed" }),
    el("div", { class: "principal" },
      el("div", { class: "name", text: principal.username }),
      el("div", { class: "role", text: `${principal.role} · ${principal.permissions.join(", ") || "no permissions"}` })
    ),
    nav,
    el("div", { class: "sidebar-footer" },
      el("button", { onclick: refresh }, "Refresh"),
      el("button", { onclick: logout }, "Sign out")
    )
  );
  const content = el("section", { class: "content", id: "content" });
  app.replaceChildren(
    el("div", { class: "shell" },
      sidebar,
      el("main", { class: "main" },
        el("header", { class: "topbar" },
          el("div", { class: "crumb", id: "crumb" }, "Overview"),
          el("div", { class: "status", id: "status" }, "connected")
        ),
        content
      )
    )
  );
  const preferred = state.selected
    || state.manifest.navigation[0]?.actions[0]
    || state.manifest.actions[0]?.id;
  if (preferred) selectAction(preferred);
}

function selectAction(id) {
  const action = findAction(id);
  if (!action) return;
  state.selected = id;
  document.querySelectorAll(".nav-action").forEach((node) => {
    node.classList.toggle("active", node.dataset.action === id);
  });
  const crumb = document.getElementById("crumb");
  if (crumb) crumb.textContent = action.title;
  renderAction(action);
}

function fieldInput(field) {
  const id = `field-${field.name}`;
  let input;
  switch (field.type) {
    case "boolean":
      input = el("input", { type: "checkbox", id });
      input.checked = field.default === true;
      break;
    case "integer": {
      input = el("input", { type: "number", id, step: "1" });
      if (field.min != null) input.min = String(field.min);
      if (field.max != null) input.max = String(field.max);
      if (field.default != null) input.value = String(field.default);
      break;
    }
    case "select": {
      input = el("select", { id });
      if (!field.required) input.append(el("option", { value: "" }, "—"));
      for (const choice of field.choices || []) {
        const option = el("option", { value: choice.value }, choice.label);
        input.append(option);
      }
      if (field.default != null) input.value = String(field.default);
      break;
    }
    case "text":
    case "json":
      input = el("textarea", { id, placeholder: field.placeholder || "" });
      if (field.default != null) input.value = typeof field.default === "string" ? field.default : JSON.stringify(field.default, null, 2);
      break;
    case "secret":
      input = el("input", { type: "password", id, placeholder: field.placeholder || "" });
      break;
    default:
      input = el("input", { type: "text", id, placeholder: field.placeholder || "" });
  }
  input.dataset.field = field.name;
  return input;
}

function renderField(field) {
  const input = fieldInput(field);
  const label = el("label", { for: `field-${field.name}` },
    field.label,
    field.required ? el("span", { class: "req", text: "*" }) : null
  );
  const children = [label];
  if (field.type === "boolean") {
    children.length = 0;
    children.push(el("label", { class: "row", for: `field-${field.name}` }, input, field.label));
  } else {
    children.push(input);
  }
  if (field.description) children.push(el("div", { class: "hint", text: field.description }));
  if (field.choices?.length) {
    children.push(el("div", { class: "hint",
      text: `Choices: ${field.choices.map((c) => `${c.value} (${c.label})`).join(", ")}` }));
  }
  return el("div", { class: "field" }, ...children);
}

function collect(action, form) {
  const body = {};
  for (const field of action.fields) {
    const input = form.querySelector(`[data-field="${field.name}"]`);
    if (!input) continue;
    if (field.type === "boolean") {
      body[field.name] = input.checked;
      continue;
    }
    const raw = input.value.trim();
    if (raw === "") {
      if (field.required) throw new Error(`${field.label} is required`);
      continue;
    }
    if (field.type === "integer") {
      const number = Number(raw);
      if (!Number.isInteger(number)) throw new Error(`${field.label} must be an integer`);
      body[field.name] = number;
    } else if (field.type === "json") {
      try { body[field.name] = JSON.parse(raw); }
      catch { throw new Error(`${field.label} must be valid JSON`); }
    } else {
      body[field.name] = raw;
    }
  }
  return body;
}

function renderAction(action) {
  const content = document.getElementById("content");
  if (!content) return;
  const regular = action.fields.filter((field) => !field.advanced);
  const advanced = action.fields.filter((field) => field.advanced);
  const result = el("pre", { class: "result hidden" });
  const submit = el("button", {
    class: action.danger === "danger" ? "danger" : action.danger === "warning" ? "warn" : "primary",
    type: "submit",
  }, action.confirm?.confirm_label || "Run");

  const form = el("form", { class: "card" },
    ...regular.map(renderField),
    advanced.length ? el("details", { class: "advanced" },
      el("summary", { text: `Advanced (${advanced.length})` }),
      ...advanced.map(renderField)
    ) : null,
    el("div", { class: "actions-row" }, submit)
  );

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    result.classList.add("hidden");
    result.classList.remove("error");
    let body;
    try {
      body = collect(action, form);
    } catch (e) {
      showResult(result, e.message, true);
      return;
    }
    if (action.confirm && !(await confirmModal(action.confirm))) return;
    submit.disabled = true;
    setStatus("Running…");
    try {
      const data = await api(action.path, {
        method: action.method || "POST",
        body: JSON.stringify(body),
      });
      showResult(result, JSON.stringify(data, null, 2), false);
      setStatus("Done", "ok");
    } catch (e) {
      showResult(result, `${e.message}${e.code ? ` (${e.code})` : ""}`, true);
      setStatus("Failed", "err");
    } finally {
      submit.disabled = false;
    }
  });

  const chips = [
    el("span", { class: "chip", text: action.category }),
    el("span", { class: "chip", text: action.safe ? "safe to retry" : "mutation" }),
    ...(action.permissions || []).map((permission) => el("span", { class: "chip", text: permission })),
  ];
  content.replaceChildren(
    el("div", { class: "action-head" },
      el("h1", { text: action.title }),
      el("p", { class: "desc", text: action.description }),
      el("div", { class: "chips" }, ...chips)
    ),
    form,
    el("div", { class: "card" },
      el("div", { class: "hint", text: action.result || "JSON object" }),
      result
    )
  );
}

function showResult(node, text, isError) {
  node.textContent = text;
  node.classList.remove("hidden");
  node.classList.toggle("error", Boolean(isError));
}

async function refresh() {
  try {
    await loadManifest();
    setStatus("Refreshed", "ok");
  } catch (e) {
    setStatus(e.message, "err");
  }
}

function logout() {
  state.token = null;
  state.manifest = null;
  state.selected = null;
  localStorage.removeItem(TOKEN_KEY);
  showLogin();
}

(async function boot() {
  const app = document.getElementById("app");
  try {
    const setup = await publicJSON("/api/v1/setup");
    if (setup.needs_setup) {
      showNoOwner();
      return;
    }
    const token = localStorage.getItem(TOKEN_KEY);
    if (!token) {
      showLogin();
      return;
    }
    state.token = token;
    try {
      await loadManifest();
    } catch (error) {
      if (error.status === 401) {
        localStorage.removeItem(TOKEN_KEY);
        state.token = null;
        showLogin();
        return;
      }
      throw error;
    }
  } catch (error) {
    app.replaceChildren(el("div", { class: "auth-wrap" },
      el("div", { class: "auth-card" },
        el("div", { class: "brand", text: "sheed" }),
        el("p", { class: "error", text: error.message })
      )
    ));
  }
})();
