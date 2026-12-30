//! Public API documentation generated from the live action manifest.

use std::fmt::Write;

use crate::api::{ActionSpec, Field, FieldKind};
use serde_json::{Map, Value, json};

use crate::panel::actions;

const CATEGORY_ORDER: &[&str] = &[
    "overview",
    "panel",
    "subscriptions",
    "subscription",
    "vouchers",
    "access_groups",
    "provisioning_templates",
    "fleet",
    "nodes",
    "inbounds",
    "outbounds",
    "routing",
    "account",
    "logs",
];

const ENDPOINTS: &[(&str, &str, &str, &str)] = &[
    (
        "GET",
        "/api/v1/setup",
        "public",
        "Whether the panel still needs its first owner.",
    ),
    (
        "POST",
        "/api/v1/auth/login",
        "public",
        "Exchange a username and password for a bearer token.",
    ),
    (
        "GET",
        "/api/v1/me",
        "bearer",
        "Read the current principal, role, and permissions.",
    ),
    (
        "GET",
        "/api/v1/manifest",
        "bearer",
        "Read the permission-filtered navigation and action manifest.",
    ),
    (
        "POST",
        "/api/v1/actions/{id}",
        "bearer",
        "Execute one management action.",
    ),
    (
        "POST",
        "/api/v1/actions/{id}/preview",
        "bearer",
        "Preview a previewable action without mutating state.",
    ),
    (
        "POST",
        "/api/v1/events/ticket",
        "bearer",
        "Issue a short-lived realtime event ticket.",
    ),
    (
        "GET",
        "/api/v1/events",
        "ticket",
        "Subscribe to the realtime event stream over WebSocket.",
    ),
    (
        "GET",
        "/api/v1/events/poll",
        "bearer",
        "Poll server-sent events with a ticket.",
    ),
    (
        "GET",
        "/api/v1/live/metrics",
        "bearer",
        "Read live node and usage metrics.",
    ),
    (
        "GET",
        "/api/v1/live/metrics/ws",
        "ticket",
        "Stream live node and usage metrics over WebSocket.",
    ),
    ("GET", "/healthz", "public", "Process liveness probe."),
    (
        "GET",
        "/readyz",
        "public",
        "Readiness probe for the database and control server.",
    ),
    (
        "GET",
        "/metrics",
        "public",
        "Prometheus metrics for the panel process.",
    ),
    (
        "GET",
        "/docs",
        "public",
        "Human-readable documentation and action catalog.",
    ),
    (
        "GET",
        "/api/v1/docs",
        "public",
        "Machine-readable documentation and action catalog.",
    ),
    (
        "GET",
        "/sub/{{token}}",
        "public token",
        "Public subscription payload and client links.",
    ),
    (
        "POST",
        "/api/v1/vouchers/redeem",
        "public voucher / optional subscription bearer",
        "Redeem a voucher to bootstrap a subscription or top up an authenticated subscription.",
    ),
];

pub fn documented_endpoints() -> Vec<(&'static str, &'static str, &'static str, &'static str)> {
    ENDPOINTS
        .iter()
        .copied()
        .chain(crate::panel::marzban_contract::ENDPOINTS.iter().copied())
        .chain(crate::panel::pasarguard_contract::ENDPOINTS.iter().copied())
        .collect()
}

pub fn render_html() -> String {
    let mut out = String::with_capacity(96 * 1024);
    let specs = actions::specs();
    let _ = write!(
        out,
        r##"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>sheed panel API</title>
<style>
:root {{ color-scheme: light dark; --bg:#f6f8f7; --panel:#fff; --text:#17201d; --muted:#5e6b66; --line:#d9e2dd; --accent:#6b4bd6; --code:#f0f3f1; }}
@media (prefers-color-scheme: dark) {{ :root {{ --bg:#0b1110; --panel:#111917; --text:#e8f0ec; --muted:#9eaaa4; --line:#26332f; --accent:#b9a6ff; --code:#0a0f0e; }} }}
* {{ box-sizing: border-box; }}
body {{ margin:0; background:var(--bg); color:var(--text); font:16px/1.6 system-ui, -apple-system, Segoe UI, sans-serif; }}
a {{ color:var(--accent); }}
header {{ position:sticky; top:0; z-index:2; background:color-mix(in srgb, var(--bg) 88%, transparent); backdrop-filter:blur(12px); border-bottom:1px solid var(--line); }}
.wrap {{ width:min(76rem, 100% - 2rem); margin:0 auto; }}
.bar {{ display:flex; align-items:center; gap:1rem; min-height:3.5rem; }}
.brand {{ font-weight:800; letter-spacing:-.03em; font-size:1.05rem; text-decoration:none; color:var(--text); }}
.brand span {{ color:var(--accent); }}
.bar nav {{ margin-left:auto; display:flex; gap:.9rem; flex-wrap:wrap; font-size:.85rem; }}
main {{ padding:2.5rem 0 5rem; }}
h1 {{ font-size:clamp(2rem, 5vw, 3.4rem); line-height:1.05; letter-spacing:-.05em; margin:0 0 .75rem; }}
h2 {{ font-size:1.5rem; letter-spacing:-.03em; margin:2.5rem 0 .8rem; }}
h3 {{ font-size:1.02rem; margin:0; letter-spacing:-.01em; }}
p {{ margin:.5rem 0; }}
.lede {{ font-size:1.08rem; color:var(--muted); max-width:58rem; }}
.grid {{ display:grid; grid-template-columns:repeat(auto-fit, minmax(16rem, 1fr)); gap:1rem; }}
.card {{ background:var(--panel); border:1px solid var(--line); border-radius:1rem; padding:1.1rem; }}
.card h3 {{ margin-bottom:.35rem; }}
.muted {{ color:var(--muted); }}
.small {{ font-size:.82rem; }}
code, pre {{ font-family:ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }}
code {{ background:var(--code); border:1px solid var(--line); border-radius:.35rem; padding:.1rem .32rem; font-size:.86em; }}
pre {{ background:var(--code); border:1px solid var(--line); border-radius:.7rem; padding:.9rem; overflow:auto; font-size:.8rem; line-height:1.5; }}
table {{ width:100%; border-collapse:collapse; font-size:.85rem; }}
th, td {{ text-align:left; vertical-align:top; padding:.55rem .6rem; border-bottom:1px solid var(--line); }}
th {{ color:var(--muted); font-weight:650; font-size:.72rem; text-transform:uppercase; letter-spacing:.07em; }}
.action {{ background:var(--panel); border:1px solid var(--line); border-radius:1rem; padding:1rem; margin:.8rem 0; }}
.action-head {{ display:flex; gap:.75rem; align-items:flex-start; justify-content:space-between; flex-wrap:wrap; }}
.pill {{ display:inline-block; border:1px solid var(--line); border-radius:999px; padding:.1rem .45rem; font-size:.68rem; color:var(--muted); }}
.pill.danger {{ color:#b23b3b; border-color:#d99; }}
.pill.safe {{ color:#187a55; border-color:#8cc; }}
.path {{ font-size:.78rem; word-break:break-all; }}
.cat-nav {{ display:flex; gap:.4rem; flex-wrap:wrap; margin:1rem 0 2rem; }}
.cat-nav a {{ text-decoration:none; border:1px solid var(--line); border-radius:999px; padding:.25rem .6rem; font-size:.78rem; background:var(--panel); }}
.note {{ border-left:3px solid var(--accent); background:color-mix(in srgb, var(--accent) 8%, var(--panel)); padding:.65rem .8rem; border-radius:0 .6rem .6rem 0; }}
.anchor {{ scroll-margin-top:4.5rem; }}
@media (max-width:700px) {{ .bar {{ align-items:flex-start; padding:.7rem 0; }} .bar nav {{ margin-left:0; }} table {{ font-size:.78rem; }} th,td {{ padding:.45rem .35rem; }} }}
</style>
</head>
<body>
<header><div class="wrap bar"><a class="brand" href="/">sheed<span> API</span></a><nav><a href="#base-paths">Base paths</a><a href="#auth">Auth</a><a href="#scopes">Scopes</a><a href="#compatibility">Compatibility</a><a href="#page-templates">Templates</a><a href="#endpoints">Endpoints</a><a href="#actions">Actions</a><a href="/api/v1/docs">JSON</a><a href="/">Panel</a></nav></div></header>
<main class="wrap">
<h1>Panel management API</h1>
<p class="lede">One permission-aware action contract for subscriptions, quotas, nodes, inbounds, outbounds, accounts, logs, backups, and the panel itself. The manifest is the source of truth: the CLI and web UI render exactly what this page documents.</p>
<div class="note">Base URL: <code>https://&lt;panel-host&gt;</code>. All action endpoints use bearer authentication and JSON bodies. Unknown fields are rejected; missing required fields return <code>400</code>.</div>

<h2 id="base-paths" class="anchor">Panel and subscription base paths</h2>
<p>The panel base path and the subscription base path are independent settings:</p>
<table><thead><tr><th>Concept</th><th>Setting</th><th>Example</th><th>Result</th></tr></thead><tbody>
<tr><td>Panel base</td><td><code>api.public_url</code> (scheme, host, optional path)</td><td><code>https://panel.example/panel</code></td><td>Panel UI and APIs are externally addressed under <code>/panel</code>; the native API is <code>https://panel.example/panel/api/v1/...</code>, Marzban is <code>https://panel.example/panel/mb</code>, and PasarGuard is <code>https://panel.example/panel/pg</code>.</td></tr>
<tr><td>Subscription base path</td><td><code>api.sub_base_path</code> (default <code>sub/</code>)</td><td><code>sub/</code></td><td>Subscription URLs are built from the panel origin only: <code>https://panel.example/sub/&lt;token&gt;</code>. They are never nested under the panel base path.</td></tr>
</tbody></table>
<pre>[api]
public_url = "https://panel.example/panel"  # panel base path: /panel
sub_base_path = "sub/"                     # -> https://panel.example/sub/&lt;token&gt;</pre>
<p class="small muted">Change <code>sub_base_path</code> (for example to <code>links/</code>) without moving the panel. The subscription base path is resolved against the origin of <code>public_url</code>, and all facades return absolute subscription URLs using it. The legacy <code>/sub/&lt;token&gt;</code> route remains accepted as an alias when a custom subscription base path is configured.</p>

<h2 id="auth" class="anchor">Authentication</h2>
<div class="grid">
<div class="card"><h3>1. Sign in</h3><p class="small muted">Exchange a panel username and password. The raw token is returned once.</p><pre>curl -sS https://panel.example/api/v1/auth/login \\
  -H 'Content-Type: application/json' \\
  -d '{{"username":"root","password":"..."}}'</pre></div>
<div class="card"><h3>2. Authorize</h3><p class="small muted">Send the token on every management request.</p><pre>Authorization: Bearer &lt;token&gt;</pre></div>
<div class="card"><h3>3. Discover</h3><p class="small muted">Read the filtered manifest before calling an action.</p><pre>curl -sS https://panel.example/api/v1/manifest \\
  -H 'Authorization: Bearer &lt;token&gt;'</pre></div>
</div>
<p class="small muted">The first owner is created locally with <code>sheed-panel -C /srv/sheed/panel setup --username root</code>. There is no remote owner-creation endpoint.</p>

<h2 id="scopes" class="anchor">Owner and admin accounts</h2>
<table><thead><tr><th>Account</th><th>Access</th></tr></thead><tbody>
<tr><td><code>owner</code></td><td>Superuser with <code>*</code>. Exactly one owner exists.</td></tr>
<tr><td><code>admin</code></td><td>A panel login with any combination of the permission scopes below. No fixed role bundle is implied.</td></tr>
</tbody></table>
<p class="note"><strong>Users are subscriptions.</strong> A user is a customer account managed through the <code>subscriptions.*</code> scopes. Only the owner and admins can sign in to the panel.</p>
<h3>Permission scopes</h3>
<table><thead><tr><th>Scope</th><th>Group</th><th>Allows</th></tr></thead><tbody>
<tr><td><code>subscriptions.read</code></td><td>Users</td><td>Read users, access groups, quotas, assignments, and subscription access.</td></tr>
<tr><td><code>subscriptions.write</code></td><td>Users</td><td>Create users, add quotas, assign access groups, and edit provisioning templates.</td></tr>
<tr><td><code>vouchers.write</code></td><td>Users</td><td>Redeem voucher tokens and bootstrap or top up subscriptions.</td></tr>
<tr><td><code>nodes.read</code></td><td>Infrastructure</td><td>Read nodes, inbounds, outbounds, assignments, and routing topology.</td></tr>
<tr><td><code>nodes.write</code></td><td>Infrastructure</td><td>Manage nodes, inbounds, outbounds, assignments, and routing.</td></tr>
<tr><td><code>system.read</code></td><td>System</td><td>Read server status and routing graph data.</td></tr>
<tr><td><code>system.write</code></td><td>System</td><td>Journal checkpoints and pruning, notification hooks and delivery, alerts, and node drain.</td></tr>
<tr><td><code>backups.write</code></td><td>System</td><td>Run database backups without granting other system mutations.</td></tr>
<tr><td><code>audit.read</code></td><td>Audit</td><td>Read the journal, archives, checkpoints, alerts, and notification history.</td></tr>
<tr><td><code>auth.write</code></td><td>Account</td><td>Manage the signed-in admin's MFA.</td></tr>
<tr><td><code>api_keys.read</code></td><td>Account</td><td>Read API-key metadata for your own account; the owner may read any admin's keys.</td></tr>
<tr><td><code>api_keys.create</code></td><td>Account</td><td>Create API keys for your own account; the owner may create keys for any admin.</td></tr>
<tr><td><code>api_keys.update</code></td><td>Account</td><td>Rename, re-scope, expire, or revoke API keys you are allowed to manage.</td></tr>
<tr><td><code>api_keys.delete</code></td><td>Account</td><td>Permanently delete API keys you are allowed to manage.</td></tr>
<tr><td><code>panel.admins.read</code></td><td>Panel</td><td>Read panel admin accounts and their API-token metadata.</td></tr>
<tr><td><code>panel.admins.write</code></td><td>Panel</td><td>Create, scope, disable, reset, and delete panel admin accounts and their tokens.</td></tr>
<tr><td><code>subscriptions.templates.read</code></td><td>Subscriptions</td><td>Read subscription page templates, settings, and per-user overrides.</td></tr>
<tr><td><code>subscriptions.templates.write</code></td><td>Subscriptions</td><td>Manage page templates, admin-wide defaults, and per-user overrides.</td></tr>
</tbody></table>
<p class="small muted">Actions require every listed permission. The manifest hides actions the principal cannot execute. Subscription scopes can be <strong>all-data</strong> or <strong>own-data</strong>; own-data limits an admin or API key to subscriptions whose <code>managed_by</code> is that admin. A scoped admin can only grant scopes it already holds, and cannot modify the owner or a more-privileged admin.</p>

<h2 id="page-templates" class="anchor">Subscription page templates</h2>
<p>The public subscription URL serves the built-in SolidJS page unless an admin selects a custom template. The effective page is resolved as <strong>per-user override → admin-wide default → built-in page</strong>. Settings are merged in the same order, with per-user keys overriding default keys.</p>
<ul>
<li>Templates are HTML with Jinja-compatible syntax and are rendered server-side.</li>
<li>Top-level context includes <code>name</code>, <code>subscription_id</code>, <code>user_id</code>, <code>access_group_id</code>, <code>access_group_name</code>, <code>access_group_description</code>, <code>subscription_url</code>, <code>settings</code>, <code>page_template</code>, quota totals, <code>quotas</code>, <code>profiles</code>, <code>replica</code>, and <code>live_data</code>.</li>
<li>Panel-rendered pages set <code>live_data: true</code> with live amount/usage data, <code>quotas</code>, and <code>profiles</code>. Replica-node pages set <code>replica: true</code> and <code>live_data: false</code>; usage totals are <code>null</code> and <code>quotas</code>/<code>profiles</code> are empty arrays, so templates should guard those fields with <code>{{% if live_data %}}</code>.</li>
<li>Precompiled JSX output can be stored as HTML. Template scripts run sandboxed with an opaque origin and cannot read panel storage.</li>
<li>Common settings: <code>title</code>, <code>subtitle</code>, <code>brand_name</code>, <code>eyebrow</code>, <code>support_url</code>, and <code>custom_css</code>.</li>
<li><code>observations</code> presents direct quota usage windows and source-IP access windows reported by node cores, bounded by the configured retention window. It does not pair subscription fetches to inbound sessions or infer device identity.</li>
</ul>
<pre>&lt;h1&gt;&#123;&#123; settings.title &#125;&#125;&lt;/h1&gt;
&lt;p&gt;&#123;&#123; name &#125;&#125;&lt;/p&gt;</pre>

<h2 id="compatibility" class="anchor">Marzban and PasarGuard compatibility facades</h2>
<p>sheed exposes one native API and two frozen compatibility projections over the same subscriptions and billing ledger. Compatibility facades are translation layers, not second panels: they do not keep separate users, quotas, or access data.</p>
<table><thead><tr><th>Surface</th><th>Base prefix</th><th>Authentication and purpose</th></tr></thead><tbody>
<tr><td>sheed native API</td><td><code>/api/v1</code></td><td>Always enabled. Bearer tokens or panel API keys; full action manifest and management surface.</td></tr>
<tr><td>Marzban v0.8.4 facade</td><td><code>/mb</code> (bots append <code>/api/...</code>)</td><td>Bearer login via <code>POST /mb/api/admin/token</code>. Frozen Marzban user/admin/system/inbounds shapes.</td></tr>
<tr><td>PasarGuard v5.6.0 facade</td><td><code>/pg</code> (bots append <code>/api/...</code>)</td><td>Bearer or <code>X-Api-Key</code>; <code>POST /pg/api/admin/token</code> and <code>/pg/openapi.json</code>. Frozen PasarGuard user/group/admin/system shapes.</td></tr>
</tbody></table>
<p>Both facades share the compatibility user mapping table, so a user created through one prefix is visible through the other. Quota updates mutate fixed-billing quota #0 in place and preserve used bytes. Subscription fetches update the shared history table exposed by PasarGuard <code>/pg/api/user/.../sub_update</code>.</p>
<h3>Concept translation</h3>
<table><thead><tr><th>sheed element</th><th>Marzban v0.8.4</th><th>PasarGuard v5.6.0</th></tr></thead><tbody>
<tr><td>Subscription / customer</td><td>User keyed by <code>username</code> (no numeric user ID); <code>/mb/api/user/&lt;username&gt;</code>.</td><td>User with numeric <code>id</code> equal to the subscription ID; <code>/pg/api/user/&lt;username&gt;</code>, <code>/pg/api/user/by-id/&lt;id&gt;</code>, and <code>/pg/api/user/by-username/&lt;username&gt;</code>.</td></tr>
<tr><td>Fixed quota #0</td><td><code>data_limit</code> (bytes) and <code>expire</code> (absolute Unix time), with <code>data_limit_reset_strategy</code> metadata.</td><td><code>data_limit</code> and ISO 8601 <code>expire</code>; quota #0 updated in place. Unlimited/never is <code>null</code> on output and <code>0</code>/null on input.</td></tr>
<tr><td>Access Group</td><td>Synthetic inbound under <code>vmess</code>, <code>vless</code>, <code>trojan</code>, and <code>shadowsocks</code>; tag is the Access Group ID. User <code>inbounds</code> tags select one enabled group.</td><td>Stable numeric PasarGuard group ID mapped to one sheed Access Group; <code>GET /pg/api/groups</code> lists them. User <code>group_ids</code> selects at most one enabled group.</td></tr>
<tr><td>Subscription token and URL</td><td><code>subscription_url</code> is absolute, rooted at the subscription base path; <code>links</code> is empty in the frozen response.</td><td><code>subscription_url</code> is absolute, rooted at the subscription base path; per-user subscription rendering supports native links/Xray formats.</td></tr>
<tr><td>Traffic and status</td><td><code>used_traffic</code> / <code>lifetime_used_traffic</code>; <code>active</code>, <code>disabled</code>, <code>on_hold</code>, plus derived <code>limited</code> and <code>expired</code>.</td><td><code>used_traffic</code> / <code>lifetime_used_traffic</code>; same status projection, plus bulk and expired cleanup endpoints.</td></tr>
<tr><td>Proxy metadata</td><td><code>proxies</code> and per-protocol <code>inbounds</code> JSON metadata; actual node access and credentials come from the Access Group.</td><td><code>proxy_settings</code> opaque JSON metadata; actual node access and credentials come from the Access Group. HWID fields are stored but not enforced.</td></tr>
<tr><td>Panel admin</td><td>Admin with <code>is_sudo</code> derived from owner/<code>*</code>; own-data admins see only their managed subscriptions.</td><td>Read-only built-in roles <code>owner</code>, <code>administrator</code>, and <code>operator</code> derived from sheed scopes; <code>/pg/api/admins</code> exposes ownership and traffic totals.</td></tr>
<tr><td>Audit and fetch history</td><td><code>sub_updated_at</code> and <code>sub_last_user_agent</code> response fields are reserved.</td><td><code>/pg/api/user/.../sub_update</code> lists bounded per-user-agent fetch history (time, IP, HWID).</td></tr>
<tr><td>Out of scope</td><td>Admin CRUD, nodes, hosts, core logs, and user templates are not projected; use <code>/api/v1</code>.</td><td>Admin writes, per-admin limits, custom roles, templates, group mutations, nodes/hosts/cores/settings, and API-key management are not projected; use <code>/api/v1</code>.</td></tr>
</tbody></table>
<ul>
<li>Every compatibility username maps one-to-one to a fixed-billing subscription. Switching a subscription to stacked billing through the native API makes facade quota writes reject with <code>409</code>.</li>
<li>Stored <code>disabled</code> and <code>on_hold</code> status is returned by both facades but is not yet projected into node traffic enforcement; calendar reset strategies are stored but not scheduled.</li>
<li>Mutations that delete a subscription with voucher redemption history still follow the native <code>409</code> retention rule.</li>
</ul>

<h2 id="endpoints" class="anchor">HTTP endpoints</h2>
<table><thead><tr><th>Method</th><th>Path</th><th>Auth</th><th>Purpose</th></tr></thead><tbody>
"##
    );
    for (method, path, auth, purpose) in documented_endpoints() {
        let _ = writeln!(
            out,
            "<tr><td><code>{}</code></td><td><code>{}</code></td><td>{}</td><td>{}</td></tr>",
            escape(method),
            escape(path),
            escape(auth),
            escape(purpose)
        );
    }
    let _ = write!(
        out,
        r##"</tbody></table>
<p class="small muted">Action path: <code>POST /api/v1/actions/{{id}}</code>. A preview, when available, is <code>POST /api/v1/actions/{{id}}/preview</code>. Mutations accept an optional <code>Idempotency-Key</code> header.</p>

<h2 id="actions" class="anchor">Action catalog</h2>
<div class="cat-nav">
"##
    );
    for category in categories(&specs) {
        let _ = writeln!(
            out,
            "<a href=\"#category-{}\">{}</a>",
            escape(&anchor(&category)),
            escape(&category_title(&category))
        );
    }
    let _ = writeln!(out, "</div>");
    for category in categories(&specs) {
        let category_actions: Vec<&ActionSpec> = specs
            .iter()
            .filter(|action| action.category == category)
            .collect();
        if category_actions.is_empty() {
            continue;
        }
        let _ = writeln!(
            out,
            "<h2 id=\"category-{}\" class=\"anchor\">{}</h2>",
            escape(&anchor(&category)),
            escape(&category_title(&category))
        );
        for action in category_actions {
            render_action(&mut out, action);
        }
    }
    let _ = write!(
        out,
        r##"<h2 id="errors" class="anchor">Errors and replay</h2>
<p><code>400</code> validation, <code>401</code> missing or invalid bearer token, <code>403</code> missing permission, <code>404</code> missing resource, <code>409</code> conflict, <code>429</code> too many concurrent actions, <code>503</code> detached control server.</p>
<p>Mutating actions accept an <code>Idempotency-Key</code> header; a retry with the same key returns the cached result. Reusing a key for a different action returns <code>409</code>.</p>
<p class="small muted">Generated from the live action manifest. Machine-readable version: <a href="/api/v1/docs">/api/v1/docs</a>.</p>
</main></body></html>"##
    );
    out
}

fn render_action(out: &mut String, action: &ActionSpec) {
    let _ = writeln!(
        out,
        "<article class=\"action\" id=\"action-{}\"><div class=\"action-head\"><div><h3>{}</h3><p class=\"muted small\">{}</p></div><div><span class=\"pill\">{}</span>{}{}</div></div><p class=\"path\"><code>{}</code> <code>{}</code></p>",
        escape(&anchor(&action.id)),
        escape(&action.title),
        escape(&action.description),
        escape(&action.category),
        if action.safe {
            " <span class=\"pill safe\">safe</span>"
        } else {
            ""
        },
        if action.previewable {
            " <span class=\"pill\">preview</span>"
        } else {
            ""
        },
        escape(&action.method),
        escape(&action.path)
    );
    if !action.permissions.is_empty() {
        let permissions = action
            .permissions
            .iter()
            .map(|permission| format!("<code>{}</code>", escape(permission)))
            .collect::<Vec<_>>()
            .join(" ");
        let _ = writeln!(
            out,
            "<p class=\"small muted\">Permissions: {permissions}</p>"
        );
    }
    if let Some(confirm) = &action.confirm {
        let _ = writeln!(
            out,
            "<p class=\"small\"><span class=\"pill danger\">{}</span> {}</p>",
            escape(&confirm.confirm_label),
            escape(&confirm.body)
        );
    }
    if !action.fields.is_empty() {
        let _ = writeln!(
            out,
            "<table><thead><tr><th>Field</th><th>Type</th><th>Required</th><th>Default</th><th>Notes</th></tr></thead><tbody>"
        );
        for field in &action.fields {
            let _ = writeln!(
                out,
                "<tr><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td><td>{}{}</td></tr>",
                escape(&field.name),
                escape(field_kind(field.kind)),
                if field.required { "yes" } else { "no" },
                field
                    .default
                    .as_ref()
                    .map(|value| format!("<code>{}</code>", escape(&value.to_string())))
                    .unwrap_or_else(|| "—".into()),
                escape(&field.description),
                if field.choices.is_empty() {
                    String::new()
                } else {
                    format!(
                        " Choices: {}.",
                        field
                            .choices
                            .iter()
                            .map(|choice| format!("<code>{}</code>", escape(&choice.value)))
                            .collect::<Vec<_>>()
                            .join(", ")
                    )
                }
            );
        }
        let _ = writeln!(out, "</tbody></table>");
    }
    let example = example_body(action);
    let _ = writeln!(
        out,
        "<pre>curl -sS -X POST https://panel.example{} \\\n  -H 'Authorization: Bearer &lt;token&gt;' \\\n  -H 'Content-Type: application/json' \\\n  -d '{}'</pre>",
        escape(&action.path),
        escape(&example)
    );
    let _ = writeln!(out, "</article>");
}

fn example_body(action: &ActionSpec) -> String {
    let mut object = Map::new();
    for field in &action.fields {
        object.insert(field.name.clone(), example_value(field));
    }
    serde_json::to_string(&Value::Object(object)).unwrap_or_else(|_| "{}".into())
}

fn example_value(field: &Field) -> Value {
    if let Some(default) = &field.default {
        return default.clone();
    }
    match field.kind {
        FieldKind::String | FieldKind::Text | FieldKind::Secret => {
            Value::String(format!("<{}>", field.label))
        }
        FieldKind::Integer => Value::from(field.min.unwrap_or(0)),
        FieldKind::Boolean => Value::Bool(false),
        FieldKind::Select => field
            .choices
            .first()
            .map(|choice| Value::String(choice.value.clone()))
            .unwrap_or_else(|| Value::String("<choice>".into())),
        FieldKind::MultiSelect => json!([]),
        FieldKind::Json => json!({}),
    }
}

fn categories(specs: &[ActionSpec]) -> Vec<String> {
    let mut categories = Vec::new();
    for action in specs {
        if !categories.contains(&action.category) {
            categories.push(action.category.clone());
        }
    }
    categories.sort_by_key(|category| {
        CATEGORY_ORDER
            .iter()
            .position(|candidate| *candidate == category)
            .unwrap_or(CATEGORY_ORDER.len())
    });
    categories
}

fn category_title(category: &str) -> String {
    match category {
        "overview" => "Overview and system",
        "panel" => "Panel admins and tokens",
        "subscriptions" => "Users, access groups, and quotas",
        "subscription" => "Subscription page templates",
        "api_keys" => "API keys",
        "vouchers" => "Vouchers",
        "access_groups" => "Access groups",
        "provisioning_templates" => "Provisioning templates",
        "fleet" => "Fleet",
        "nodes" => "Nodes",
        "inbounds" => "Inbounds",
        "outbounds" => "Outbounds",
        "routing" => "Routing",
        "logs" => "Logs, journal, and backups",
        "account" => "Signed-in account",
        other => other,
    }
    .to_owned()
}

fn field_kind(kind: FieldKind) -> &'static str {
    match kind {
        FieldKind::String => "string",
        FieldKind::Text => "text",
        FieldKind::Secret => "secret",
        FieldKind::Integer => "integer",
        FieldKind::Boolean => "boolean",
        FieldKind::Select => "select",
        FieldKind::MultiSelect => "multi_select",
        FieldKind::Json => "json",
    }
}

fn anchor(value: &str) -> String {
    value
        .chars()
        .map(|ch| if ch.is_ascii_alphanumeric() { ch } else { '-' })
        .collect()
}

fn escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

pub fn render_json() -> Value {
    json!({
        "version": 1,
        "title": "sheed panel management API",
        "contract_hash": crate::panel::api_contract::hash(),
        "generated_at": std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .unwrap_or(0),
        "owner": { "role": "owner", "permissions": ["*"] },
        "base_paths": {
            "panel_base": "api.public_url path component (optional)",
            "panel_base_setting": "api.public_url",
            "subscription_base_setting": "api.sub_base_path",
            "subscription_default": crate::subscription_token::DEFAULT_BASE_PATH,
            "native_api": "/api/v1",
            "marzban_compat": "/mb (clients call /mb/api/...)",
            "pasarguard_compat": "/pg (clients call /pg/api/...)"
        },
        "compatibility": {
            "shared_mapping": true,
            "marzban": {
                "version": crate::panel::marzban_contract::MARZBAN_CONTRACT_VERSION,
                "base_path": "/mb",
                "token_endpoint": "/mb/api/admin/token",
                "subscription_url_base": "subscription base path on the panel origin"
            },
            "pasarguard": {
                "version": crate::panel::pasarguard_contract::PASARGUARD_CONTRACT_VERSION,
                "base_path": "/pg",
                "token_endpoint": "/pg/api/admin/token",
                "openapi_endpoint": "/pg/openapi.json",
                "subscription_url_base": "subscription base path on the panel origin"
            },
            "mappings": {
                "customer": {
                    "sheed": "fixed-billing subscription",
                    "marzban": "user keyed by username",
                    "pasarguard": "user whose numeric id equals the subscription id"
                },
                "access_group": {
                    "sheed": "one Access Group per subscription",
                    "marzban": "synthetic inbound tags per protocol resolved to one Access Group",
                    "pasarguard": "numeric group id mapped to one Access Group"
                },
                "quota": {
                    "sheed": "quota #0 byte limit and absolute expiry",
                    "marzban": "data_limit and absolute expire",
                    "pasarguard": "data_limit and ISO 8601 expire"
                },
                "subscription_token": {
                    "sheed": "opaque subscription token",
                    "marzban": "absolute subscription_url at the subscription base path",
                    "pasarguard": "absolute subscription_url at the subscription base path"
                },
                "access_and_credentials": {
                    "sheed": "Access Group routes and provisioned credentials",
                    "marzban": "proxies/inbounds metadata projected from the Access Group",
                    "pasarguard": "proxy_settings metadata and group_ids projected from the Access Group"
                },
                "admin": {
                    "sheed": "panel admin with explicit scopes",
                    "marzban": "admin with is_sudo",
                    "pasarguard": "read-only built-in role derived from scopes"
                }
            },
            "limits": [
                "Disabled and on-hold status is not projected into node enforcement.",
                "Calendar quota reset strategies are not scheduled.",
                "Fixed billing only; stacked quotas are not exposed by compatibility facades.",
                "Admin writes, user templates, infrastructure management, and API-key management use the native API."
            ]
        },
        "account_model": {
            "panel_accounts": ["owner", "admin"],
            "admin_permissions": "Each admin has an explicit array of permission scopes.",
            "subscription_users": "Customers managed through subscriptions.*; they are not panel logins."
        },
        "page_templates": {
            "precedence": ["per-user override", "admin default", "built-in page"],
            "engine": "HTML with Jinja-compatible syntax",
            "context": ["name", "subscription_id", "user_id", "access_group_id", "access_group_name", "access_group_description", "subscription_url", "settings", "page_template", "total_bytes", "remaining_bytes", "overage_bytes", "net_remaining_bytes", "used_bytes", "expires_at", "active", "quotas", "profiles", "replica", "live_data"]
        },
        "scopes": actions::permission_scopes().into_iter().map(|scope| json!({
            "id": scope.id,
            "group": scope.group,
            "label": scope.label,
            "description": scope.description,
        })).collect::<Vec<_>>(),
        "endpoints": ENDPOINTS.iter().map(|(method, path, auth, purpose)| json!({
            "method": method,
            "path": path,
            "auth": auth,
            "description": purpose,
        })).collect::<Vec<_>>(),
        "actions": actions::specs(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn docs_include_panel_management_and_all_actions() {
        let html = render_html();
        assert!(html.contains("panel.admins.create"));
        assert!(html.contains("subscription.templates.create"));
        assert!(html.contains("api_keys.create"));
        assert!(html.contains("Panel admins and tokens"));
        assert!(html.contains("POST /api/v1/actions/"));
        assert!(html.contains("Panel and subscription base paths"));
        assert!(html.contains("Marzban and PasarGuard compatibility facades"));
        assert!(html.contains("sub_base_path"));
        assert!(html.contains("Access Group"));
        let json = render_json();
        assert_eq!(json["version"], 1);
        assert_eq!(
            json["base_paths"]["subscription_default"],
            crate::subscription_token::DEFAULT_BASE_PATH
        );
        assert_eq!(json["compatibility"]["marzban"]["base_path"], "/mb");
        assert_eq!(json["compatibility"]["pasarguard"]["base_path"], "/pg");
        assert_eq!(json["compatibility"]["shared_mapping"], true);
        assert!(
            json["compatibility"]["mappings"]["customer"]["sheed"]
                .as_str()
                .unwrap()
                .contains("fixed-billing")
        );
        assert!(
            json["actions"]
                .as_array()
                .unwrap()
                .iter()
                .any(|action| { action["id"] == "panel.admins.create" })
        );
        assert!(
            json["actions"]
                .as_array()
                .unwrap()
                .iter()
                .any(|action| { action["id"] == "subscription.templates.create" })
        );
    }
}
