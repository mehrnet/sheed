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

const GUIDE_LINKS: &[(&str, &str)] = &[
    ("overview", "Overview"),
    ("base-paths", "Base paths"),
    ("auth", "Authentication"),
    ("scopes", "Accounts and scopes"),
    ("compatibility", "Compatibility facades"),
    ("page-templates", "Subscription templates"),
    ("endpoints", "HTTP endpoints"),
    ("errors", "Errors and replay"),
];

const GEAR_LOGO_SVG: &str = r##"<svg class="brand-svg" viewBox="0 0 64 64" aria-hidden="true"><defs><linearGradient id="docs-tile" x1="0" y1="0" x2="64" y2="64" gradientUnits="userSpaceOnUse"><stop offset="0" stop-color="#0f172a"/><stop offset="1" stop-color="#12142e"/></linearGradient><linearGradient id="docs-gear" x1="10" y1="54" x2="54" y2="10" gradientUnits="userSpaceOnUse"><stop offset="0" stop-color="#4f46e5"/><stop offset="0.55" stop-color="#8b5cf6"/><stop offset="1" stop-color="#e879f9"/></linearGradient></defs><rect x="2" y="2" width="60" height="60" rx="16" fill="url(#docs-tile)"/><g transform="translate(11 11) scale(1.75)"><path fill="url(#docs-gear)" fill-rule="evenodd" d="M19.14 12.94c.04-.3.06-.61.06-.94 0-.32-.02-.64-.07-.94l2.03-1.58c.18-.14.23-.41.12-.61l-1.92-3.32c-.12-.22-.37-.29-.59-.22l-2.39.96c-.5-.38-1.03-.7-1.62-.94l-.36-2.54c-.04-.24-.24-.41-.48-.41h-3.84c-.24 0-.43.17-.47.41l-.36 2.54c-.59.24-1.13.57-1.62.94l-2.39-.96c-.22-.08-.47 0-.59.22L2.74 8.87c-.12.21-.08.47.12.61l2.03 1.58c-.05.3-.09.63-.09.94s.02.64.07.94l-2.03 1.58c-.18.14-.23.41-.12.61l1.92 3.32c.12.22.37.29.59.22l2.39-.96c.5.38 1.03.7 1.62.94l.36 2.54c.05.24.24.41.48.41h3.84c.24 0 .44-.17.47-.41l.36-2.54c.59-.24 1.13-.56 1.62-.94l2.39.96c.22.08.47 0 .59-.22l1.92-3.32c.12-.22.07-.47-.12-.61l-2.01-1.58zM12 15.6c-1.98 0-3.6-1.62-3.6-3.6s1.62-3.6 3.6-3.6 3.6 1.62 3.6 3.6-1.62 3.6-3.6 3.6z"/></g></svg>"##;

const DOCS_FAVICON: &str = "data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCA2NCA2NCI+PGRlZnM+PGxpbmVhckdyYWRpZW50IGlkPSJkb2NzLXRpbGUiIHgxPSIwIiB5MT0iMCIgeDI9IjY0IiB5Mj0iNjQiIGdyYWRpZW50VW5pdHM9InVzZXJTcGFjZU9uVXNlIj48c3RvcCBvZmZzZXQ9IjAiIHN0b3AtY29sb3I9IiMwZjE3MmEiLz48c3RvcCBvZmZzZXQ9IjEiIHN0b3AtY29sb3I9IiMxMjE0MmUiLz48L2xpbmVhckdyYWRpZW50PjxsaW5lYXJHcmFkaWVudCBpZD0iZG9jcy1nZWFyIiB4MT0iMTAiIHkxPSI1NCIgeDI9IjU0IiB5Mj0iMTAiIGdyYWRpZW50VW5pdHM9InVzZXJTcGFjZU9uVXNlIj48c3RvcCBvZmZzZXQ9IjAiIHN0b3AtY29sb3I9IiM0ZjQ2ZTUiLz48c3RvcCBvZmZzZXQ9IjAuNTUiIHN0b3AtY29sb3I9IiM4YjVjZjYiLz48c3RvcCBvZmZzZXQ9IjEiIHN0b3AtY29sb3I9IiNlODc5ZjkiLz48L2xpbmVhckdyYWRpZW50PjwvZGVmcz48cmVjdCB4PSIyIiB5PSIyIiB3aWR0aD0iNjAiIGhlaWdodD0iNjAiIHJ4PSIxNiIgZmlsbD0idXJsKCNkb2NzLXRpbGUpIi8+PGcgdHJhbnNmb3JtPSJ0cmFuc2xhdGUoMTEgMTEpIHNjYWxlKDEuNzUpIj48cGF0aCBmaWxsPSJ1cmwoI2RvY3MtZ2VhcikiIGZpbGwtcnVsZT0iZXZlbm9kZCIgZD0iTTE5LjE0IDEyLjk0Yy4wNC0uMy4wNi0uNjEuMDYtLjk0IDAtLjMyLS4wMi0uNjQtLjA3LS45NGwyLjAzLTEuNThjLjE4LS4xNC4yMy0uNDEuMTItLjYxbC0xLjkyLTMuMzJjLS4xMi0uMjItLjM3LS4yOS0uNTktLjIybC0yLjM5Ljk2Yy0uNS0uMzgtMS4wMy0uNy0xLjYyLS45NGwtLjM2LTIuNTRjLS4wNC0uMjQtLjI0LS40MS0uNDgtLjQxaC0zLjg0Yy0uMjQgMC0uNDMuMTctLjQ3LjQxbC0uMzYgMi41NGMtLjU5LjI0LTEuMTMuNTctMS42Mi45NGwtMi4zOS0uOTZjLS4yMi0uMDgtLjQ3IDAtLjU5LjIyTDIuNzQgOC44N2MtLjEyLjIxLS4wOC40Ny4xMi42MWwyLjAzIDEuNThjLS4wNS4zLS4wOS42My0uMDkuOTRzLjAyLjY0LjA3Ljk0bC0yLjAzIDEuNThjLS4xOC4xNC0uMjMuNDEtLjEyLjYxbDEuOTIgMy4zMmMuMTIuMjIuMzcuMjkuNTkuMjJsMi4zOS0uOTZjLjUuMzggMS4wMy43IDEuNjIuOTRsLjM2IDIuNTRjLjA1LjI0LjI0LjQxLjQ4LjQxaDMuODRjLjI0IDAgLjQ0LS4xNy40Ny0uNDFsLjM2LTIuNTRjLjU5LS4yNCAxLjEzLS41NiAxLjYyLS45NGwyLjM5Ljk2Yy4yMi4wOC40NyAwIC41OS0uMjJsMS45Mi0zLjMyYy4xMi0uMjIuMDctLjQ3LS4xMi0uNjFsLTIuMDEtMS41OHpNMTIgMTUuNmMtMS45OCAwLTMuNi0xLjYyLTMuNi0zLjZzMS42Mi0zLjYgMy42LTMuNiAzLjYgMS42MiAzLjYgMy42LTEuNjIgMy42LTMuNiAzLjZ6Ii8+PC9nPjwvc3ZnPg==";

const DOCS_CSS: &str = r##"
:root {
  color-scheme: light dark;
  --bg: #f5f4fb;
  --bg-glow: rgba(79, 70, 229, 0.13);
  --bg-glow-2: rgba(232, 121, 249, 0.09);
  --panel: #ffffff;
  --panel-2: #f0eff8;
  --text: #161624;
  --muted: #61637a;
  --faint: #8688a0;
  --line: #e0dfee;
  --line-strong: #cfcde2;
  --accent: #4f46e5;
  --accent-2: #8b5cf6;
  --accent-3: #e879f9;
  --accent-soft: rgba(79, 70, 229, 0.09);
  --accent-ink: #ffffff;
  --code-bg: #11131f;
  --code-text: #ecebf7;
  --code-line: rgba(255, 255, 255, 0.09);
  --ok: #0f8a5f;
  --ok-soft: rgba(15, 138, 95, 0.1);
  --danger: #c0354a;
  --danger-soft: rgba(192, 53, 74, 0.1);
  --shadow: 0 1.25rem 3.5rem rgba(23, 22, 42, 0.1);
  --font: ui-sans-serif, system-ui, -apple-system, "Segoe UI", sans-serif;
  --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #080b12;
    --bg-glow: rgba(79, 70, 229, 0.2);
    --bg-glow-2: rgba(232, 121, 249, 0.1);
    --panel: #10141e;
    --panel-2: #171c29;
    --text: #f2f0fa;
    --muted: #9ea2b8;
    --faint: #7e839a;
    --line: #232a3b;
    --line-strong: #30394f;
    --accent: #8b9cf9;
    --accent-2: #b794f8;
    --accent-3: #f0abfc;
    --accent-soft: rgba(139, 156, 249, 0.13);
    --accent-ink: #0b0d15;
    --code-bg: #0a0d16;
    --code-text: #e8e7f5;
    --code-line: rgba(255, 255, 255, 0.07);
    --ok: #4ade80;
    --ok-soft: rgba(74, 222, 128, 0.12);
    --danger: #fb7185;
    --danger-soft: rgba(251, 113, 133, 0.12);
    --shadow: 0 1.5rem 4rem rgba(0, 0, 0, 0.45);
  }
}
* { box-sizing: border-box; }
html { scroll-behavior: smooth; }
body {
  margin: 0;
  color: var(--text);
  font: 0.9375rem/1.6 var(--font);
  background:
    radial-gradient(72rem 40rem at 8% -12%, var(--bg-glow), transparent 60%),
    radial-gradient(58rem 34rem at 98% 0%, var(--bg-glow-2), transparent 55%),
    var(--bg);
  -webkit-font-smoothing: antialiased;
}
[hidden] { display: none !important; }
a { color: var(--accent); text-decoration-thickness: 0.08em; text-underline-offset: 0.18em; }
a:hover { color: var(--accent-3); }
button { font: inherit; }
code, pre { font-family: var(--mono); }
code {
  background: var(--panel-2);
  border: 1px solid var(--line);
  border-radius: 0.35rem;
  padding: 0.08rem 0.32rem;
  font-size: 0.84em;
  overflow-wrap: anywhere;
}
pre {
  margin: 0;
  background: var(--code-bg);
  color: var(--code-text);
  border: 1px solid var(--code-line);
  border-radius: 0.85rem;
  padding: 0.9rem 1rem;
  white-space: pre-wrap;
  overflow-wrap: anywhere;
  word-break: break-word;
  overflow-x: hidden;
  font-size: 0.79rem;
  line-height: 1.6;
}
pre code { background: transparent; border: 0; padding: 0; color: inherit; font-size: inherit; white-space: inherit; }
.tok-key { color: #c4b5fd; }
.tok-str { color: #86efac; }
.tok-num, .tok-bool { color: #fcd34d; }
.tok-cmd { color: #f0abfc; font-weight: 700; }
.tok-flag { color: #93c5fd; }
.tok-url { color: #a5b4fc; }
.tok-comment { color: #7f8aa3; font-style: italic; }
.tok-header { color: #f0abfc; font-weight: 700; }
@media (prefers-color-scheme: light) {
  .tok-key { color: #6d28d9; }
  .tok-str { color: #15803d; }
  .tok-num, .tok-bool { color: #b45309; }
  .tok-cmd { color: #a21caf; }
  .tok-flag { color: #1d4ed8; }
  .tok-url { color: #4338ca; }
  .tok-comment { color: #6b7280; }
  .tok-header { color: #a21caf; }
}
h1, h2, h3, h4 { line-height: 1.16; letter-spacing: -0.025em; }
h1 { margin: 0.45rem 0 0.75rem; font-size: clamp(2.25rem, 5vw, 3.7rem); letter-spacing: -0.055em; }
h2 { margin: 2rem 0 0.9rem; font-size: clamp(1.35rem, 2.4vw, 1.8rem); }
h3 { margin: 1.4rem 0 0.55rem; font-size: 1.05rem; }
p { margin: 0.65rem 0; }
ul { margin: 0.65rem 0; padding-left: 1.25rem; }
li { margin: 0.35rem 0; }
.skip-link {
  position: fixed; left: 0.75rem; top: -4rem; z-index: 100;
  background: var(--panel); border: 1px solid var(--line-strong); border-radius: 0.6rem;
  padding: 0.55rem 0.75rem; box-shadow: var(--shadow);
}
.skip-link:focus { top: 0.75rem; }
.app-shell { display: grid; grid-template-columns: 17.5rem minmax(0, 1fr); min-height: 100vh; }
.doc-templates { display: none; }
.sidebar { background: var(--panel); z-index: 30; }
.left-sidebar {
  position: sticky; top: 0; height: 100vh; min-height: 0;
  display: flex; flex-direction: column; overflow: hidden;
  border-right: 1px solid var(--line);
}
.sidebar-head {
  flex: none; display: flex; align-items: center; justify-content: space-between; gap: 0.5rem;
  padding: 1rem 0.9rem 0.85rem; border-bottom: 1px solid var(--line); background: var(--panel);
}
.sidebar-scroll {
  flex: 1 1 auto; min-height: 0; overflow-y: auto; overscroll-behavior: contain;
  padding: 0.45rem 0.9rem 1rem; scrollbar-gutter: stable;
}
.sidebar-foot {
  flex: none; display: flex; flex-direction: column; gap: 0.25rem;
  padding: 0.85rem 0.9rem 1rem; border-top: 1px solid var(--line); background: var(--panel);
}
.brand { display: inline-flex; align-items: center; gap: 0.7rem; color: var(--text); padding: 0.25rem; }
.brand-svg { width: 2.35rem; height: 2.35rem; display: block; flex: none; }
.brand-copy { display: flex; flex-direction: column; line-height: 1.15; }
.brand-copy strong { font-size: 1rem; letter-spacing: 0.04em; }
.brand-copy small { color: var(--muted); font-size: 0.7rem; letter-spacing: 0.08em; text-transform: uppercase; }
.sidebar-close, .menu-button {
  display: none; align-items: center; justify-content: center;
  width: 2.25rem; height: 2.25rem; border-radius: 0.65rem;
  border: 1px solid var(--line); background: var(--panel); color: var(--text);
}
.side-label {
  margin: 0.85rem 0.55rem 0.35rem;
  color: var(--faint); font-size: 0.66rem; font-weight: 700;
  letter-spacing: 0.13em; text-transform: uppercase;
}
.side-link {
  display: flex; align-items: center; justify-content: space-between; gap: 0.6rem;
  padding: 0.42rem 0.6rem; margin: 0.12rem 0;
  border-radius: 0.55rem; color: var(--muted); text-decoration: none;
  font-size: 0.82rem; line-height: 1.35;
}
.side-link:hover { color: var(--text); background: var(--accent-soft); }
.side-link.is-active { color: var(--accent); background: var(--accent-soft); font-weight: 650; }
.side-link .count { color: var(--faint); font-size: 0.68rem; font-variant-numeric: tabular-nums; }
.sidebar-foot a { color: var(--muted); font-size: 0.78rem; text-decoration: none; }
.sidebar-foot a:hover { color: var(--accent); }
.main-column { min-width: 0; }
.topbar {
  position: sticky; top: 0; z-index: 20;
  display: flex; align-items: center; gap: 0.75rem;
  min-height: 3.7rem; padding: 0.55rem clamp(1rem, 3vw, 2.5rem);
  border-bottom: 1px solid var(--line);
  background: var(--panel);
}
.topbar-title { font-weight: 700; letter-spacing: -0.01em; }
.topbar-meta { color: var(--muted); font-size: 0.78rem; }
.content { width: min(100%, 74rem); margin: 0 auto; padding: 2.2rem clamp(1rem, 3vw, 3rem) 5rem; }
.hero { padding: 0.4rem 0 1.2rem; }
.eyebrow { color: var(--accent); font-size: 0.72rem; font-weight: 750; letter-spacing: 0.16em; text-transform: uppercase; }
.lede { margin: 0.75rem 0 1rem; max-width: 60rem; color: var(--muted); font-size: 1.06rem; }
.hero-links { display: flex; flex-wrap: wrap; gap: 0.6rem; align-items: center; margin-top: 0.9rem; }
.hero-link {
  display: inline-flex; align-items: center; gap: 0.35rem;
  border: 1px solid color-mix(in srgb, var(--accent) 35%, var(--line));
  border-radius: 999px; padding: 0.32rem 0.75rem; background: var(--panel);
  color: var(--accent); text-decoration: none; font-size: 0.78rem; font-weight: 650;
}
.hero-link:hover { background: var(--accent-soft); }
.hero-stats { display: flex; flex-wrap: wrap; gap: 0.5rem; margin-top: 0.85rem; }
.stat {
  display: inline-flex; align-items: center; gap: 0.35rem;
  border: 1px solid var(--line); border-radius: 999px; padding: 0.25rem 0.65rem;
  background: var(--panel); color: var(--muted); font-size: 0.74rem;
}
.stat strong { color: var(--text); }
.note {
  border: 1px solid color-mix(in srgb, var(--accent) 28%, var(--line));
  border-left: 3px solid var(--accent);
  background: color-mix(in srgb, var(--accent) 7%, var(--panel));
  border-radius: 0.8rem; padding: 0.75rem 0.9rem;
}
.note strong { color: var(--text); }
.muted { color: var(--muted); }
.small { font-size: 0.8rem; }
.grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(15rem, 1fr)); gap: 0.9rem; margin: 1rem 0; }
.card {
  background: var(--panel); border: 1px solid var(--line);
  border-radius: 1rem; padding: 1rem 1.05rem; box-shadow: 0 0.4rem 1.4rem rgba(23, 22, 42, 0.04);
}
.card h3 { margin: 0 0 0.35rem; font-size: 0.98rem; }
.table-wrap { overflow-x: auto; margin: 0.9rem 0; border: 1px solid var(--line); border-radius: 0.9rem; background: var(--panel); }
table { width: 100%; border-collapse: collapse; font-size: 0.82rem; }
th, td { text-align: left; vertical-align: top; padding: 0.65rem 0.75rem; border-bottom: 1px solid var(--line); }
tr:last-child td { border-bottom: 0; }
th { color: var(--faint); font-size: 0.66rem; font-weight: 750; letter-spacing: 0.09em; text-transform: uppercase; background: var(--panel-2); }
.section-lead { color: var(--muted); max-width: 58rem; }
.catalog-section { margin-top: 1.25rem; }
.section-heading { display: flex; align-items: center; gap: 0.65rem; margin: 1.75rem 0 0.85rem; }
.section-heading h2 { margin: 0; }
.section-heading .count {
  color: var(--muted); font-size: 0.72rem; border: 1px solid var(--line);
  border-radius: 999px; padding: 0.15rem 0.55rem; background: var(--panel);
}
.action-card {
  display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1.05fr);
  margin: 1rem 0; border: 1px solid var(--line); border-radius: 1.1rem;
  overflow: hidden; background: var(--panel);
}
.action-main { min-width: 0; padding: 1.15rem 1.2rem; border-right: 1px solid var(--line); }
.action-code { min-width: 0; padding: 1.05rem; background: color-mix(in srgb, var(--panel-2) 55%, var(--panel)); }
.action-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 0.7rem; flex-wrap: wrap; }
.action-title { display: flex; align-items: center; gap: 0.5rem; flex-wrap: wrap; }
.action-title h3 { margin: 0; font-size: 1.02rem; }
.action-id { color: var(--faint); font-size: 0.72rem; background: transparent; border: 0; padding: 0; }
.action-desc { margin: 0.55rem 0 0.7rem; color: var(--muted); font-size: 0.86rem; }
.badges { display: flex; flex-wrap: wrap; gap: 0.35rem; margin: 0.5rem 0; }
.pill {
  display: inline-flex; align-items: center; border: 1px solid var(--line);
  border-radius: 999px; padding: 0.12rem 0.5rem; font-size: 0.66rem;
  color: var(--muted); background: var(--panel-2); font-weight: 650;
}
.pill.safe { color: var(--ok); background: var(--ok-soft); border-color: color-mix(in srgb, var(--ok) 35%, var(--line)); }
.pill.preview { color: var(--accent); background: var(--accent-soft); border-color: color-mix(in srgb, var(--accent) 35%, var(--line)); }
.pill.danger { color: var(--danger); background: var(--danger-soft); border-color: color-mix(in srgb, var(--danger) 35%, var(--line)); }
.method {
  display: inline-flex; align-items: center; justify-content: center;
  border-radius: 0.4rem; padding: 0.1rem 0.4rem; font-size: 0.65rem;
  font-weight: 800; letter-spacing: 0.05em; color: var(--accent-ink);
  background: linear-gradient(135deg, var(--accent), var(--accent-3));
}
.path-line { display: flex; align-items: center; gap: 0.45rem; flex-wrap: wrap; margin: 0.4rem 0 0.65rem; font-size: 0.76rem; }
.pill-row { display: flex; flex-wrap: wrap; gap: 0.4rem; align-items: center; }
.perm-label { color: var(--faint); font-size: 0.72rem; }
.confirm-box {
  margin: 0.7rem 0; padding: 0.55rem 0.7rem; border: 1px solid color-mix(in srgb, var(--danger) 30%, var(--line));
  border-radius: 0.7rem; background: var(--danger-soft); font-size: 0.78rem;
}
.result-note {
  margin: 0.7rem 0 0.35rem; padding: 0.55rem 0.7rem;
  border: 1px solid var(--line); border-radius: 0.7rem; background: var(--panel-2);
  color: var(--muted); font-size: 0.79rem;
}
.result-note strong { color: var(--text); }
.field-table { margin: 0.75rem 0 0; border: 1px solid var(--line); border-radius: 0.75rem; overflow: hidden; }
.field-table table { font-size: 0.75rem; }
.field-table th, .field-table td { padding: 0.45rem 0.55rem; }
.tabs { display: flex; flex-direction: column; min-height: 100%; }
.tab-list { display: inline-flex; gap: 0.25rem; padding: 0.22rem; border: 1px solid var(--line); border-radius: 0.7rem; background: var(--panel); align-self: flex-start; }
.tab-button {
  border: 0; border-radius: 0.5rem; padding: 0.33rem 0.7rem; cursor: pointer;
  color: var(--muted); background: transparent; font-size: 0.76rem; font-weight: 650;
}
.tab-button:hover { color: var(--text); }
.tab-button[aria-selected="true"] { color: var(--accent-ink); background: linear-gradient(135deg, var(--accent), var(--accent-3)); }
.tab-panel { margin-top: 0.75rem; }
.request-bar { display: flex; align-items: center; gap: 0.45rem; flex-wrap: wrap; margin-bottom: 0.55rem; font-size: 0.76rem; }
.request-bar code { background: transparent; border: 0; padding: 0; color: var(--text); }
.response-head { display: flex; align-items: center; gap: 0.45rem; margin-bottom: 0.55rem; color: var(--muted); font-size: 0.78rem; }
.status-pill { color: var(--ok); background: var(--ok-soft); border: 1px solid color-mix(in srgb, var(--ok) 35%, var(--line)); border-radius: 999px; padding: 0.08rem 0.42rem; font-size: 0.65rem; font-weight: 750; }
.anchor { scroll-margin-top: 5rem; }
@media (max-width: 1180px) {
  .app-shell { grid-template-columns: 16rem minmax(0, 1fr); }
}
@media (max-width: 860px) {
  .app-shell { grid-template-columns: minmax(0, 1fr); }
  .left-sidebar {
    position: fixed; inset: 0 auto 0 0; width: min(19rem, 86vw); height: 100vh;
    transform: translateX(-104%); transition: transform 0.18s ease; box-shadow: var(--shadow);
  }
  body.sidebar-open .left-sidebar { transform: translateX(0); }
  body.sidebar-open::after { content: ""; position: fixed; inset: 0; z-index: 25; background: rgba(0, 0, 0, 0.42); }
  .sidebar-close, .menu-button { display: inline-flex; }
  .topbar-meta { display: none; }
  .action-card { grid-template-columns: minmax(0, 1fr); }
  .action-main { border-right: 0; border-bottom: 1px solid var(--line); }
  .content { padding-top: 1.5rem; }
}
@media (max-width: 560px) {
  .topbar { padding: 0.5rem 0.85rem; }
  .content { padding: 1.15rem 0.85rem 3rem; }
  th, td { padding: 0.5rem 0.45rem; }
}
"##;

const DOCS_JS: &str = r##"
(() => {
  const body = document.body;
  const toggle = document.querySelector('[data-menu-toggle]');
  const close = document.querySelector('[data-menu-close]');
  const title = document.querySelector('[data-section-title]');
  const view = document.getElementById('doc-view');
  const templates = new Map(
    [...document.querySelectorAll('template[data-doc-template]')].map((template) => [
      template.dataset.docTemplate,
      template,
    ]),
  );
  const links = [...document.querySelectorAll('.left-sidebar .side-link[href^="#"]')];
  const setOpen = (open) => body.classList.toggle('sidebar-open', open);

  const esc = (value) => value.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  const highlight = (text, regex, classify) => {
    let out = '';
    let last = 0;
    for (const match of text.matchAll(regex)) {
      if (match.index < last) continue;
      out += esc(text.slice(last, match.index));
      out += `<span class="${classify(match)}">${esc(match[0])}</span>`;
      last = match.index + match[0].length;
    }
    return out + esc(text.slice(last));
  };
  const jsonRe = /("(?:\\.|[^"\\])*")(?=\s*:)|("(?:\\.|[^"\\])*")|\b(true|false|null)\b|(-?\b\d+(?:\.\d+)?(?:[eE][+-]?\d+)?\b)/g;
  const highlightJson = (text) => highlight(text, jsonRe, (m) => m[1] ? 'tok-key' : m[2] ? 'tok-str' : m[3] ? 'tok-bool' : 'tok-num');
  const shellRe = /("(?:\\.|[^"\\])*"|'[^']*')|(https?:\/\/[^\s'"]+)|\b(curl|sheed-panel|sheed-node)\b|(--?[A-Za-z][\w-]*)/g;
  const highlightShell = (text) => highlight(text, shellRe, (m) => m[1] ? 'tok-str' : m[2] ? 'tok-url' : m[3] ? 'tok-cmd' : 'tok-flag');
  const iniRe = /(^[ \t]*#.*$)|(^[ \t]*\[[^\]\n]+\])|(^[ \t]*[A-Za-z0-9_.-]+(?=\s*=))|("[^"\n]*")/gm;
  const highlightIni = (text) => highlight(text, iniRe, (m) => m[1] ? 'tok-comment' : m[2] ? 'tok-header' : m[3] ? 'tok-key' : 'tok-str');
  const detectLanguage = (pre) => {
    const explicit = pre.getAttribute('data-lang');
    if (explicit) return explicit;
    const text = pre.textContent.trim();
    if (/^[\[{]\s*["\]}\d-]/.test(text)) return 'json';
    if (/^\s*curl\b/.test(text)) return 'shell';
    if (/^\[[A-Za-z0-9_.-]+\]/m.test(text) || /(^|\n)\s*[A-Za-z0-9_.-]+\s*=/.test(text)) return 'ini';
    return 'text';
  };
  const highlightView = (root) => {
    root.querySelectorAll('pre').forEach((pre) => {
      const text = pre.textContent;
      const language = detectLanguage(pre);
      if (language === 'json') pre.innerHTML = highlightJson(text);
      else if (language === 'shell') pre.innerHTML = highlightShell(text);
      else if (language === 'ini') pre.innerHTML = highlightIni(text);
      pre.dataset.lang = language;
      pre.classList.add('highlighted');
    });
  };

  const bindTabs = (root) => {
    root.querySelectorAll('[data-tabs]').forEach((tabRoot) => {
      const buttons = [...tabRoot.querySelectorAll('[data-tab]')];
      const panels = [...tabRoot.querySelectorAll('[data-panel]')];
      const select = (name) => {
        buttons.forEach((button) => {
          const active = button.dataset.tab === name;
          button.setAttribute('aria-selected', active ? 'true' : 'false');
          button.tabIndex = active ? 0 : -1;
        });
        panels.forEach((panel) => {
          const active = panel.dataset.panel === name;
          panel.hidden = !active;
          panel.classList.toggle('is-active', active);
        });
      };
      buttons.forEach((button) => {
        button.addEventListener('click', () => select(button.dataset.tab));
        button.addEventListener('keydown', (event) => {
          if (event.key !== 'ArrowLeft' && event.key !== 'ArrowRight') return;
          event.preventDefault();
          const index = buttons.indexOf(button);
          const next = buttons[(index + (event.key === 'ArrowRight' ? 1 : buttons.length - 1)) % buttons.length];
          next.focus();
          select(next.dataset.tab);
        });
      });
      select(buttons[0]?.dataset.tab ?? 'request');
    });
  };

  let renderedId = '';
  const renderSection = (id) => {
    const template = templates.get(id);
    if (!view || !template) return false;
    if (id === renderedId && view.firstChild) return true;
    const fragment = template.content.cloneNode(true);
    bindTabs(fragment);
    highlightView(fragment);
    view.replaceChildren(fragment);
    renderedId = id;
    return true;
  };

  const showSection = (requested) => {
    const requestedId = (requested || location.hash || '#overview').replace(/^#/, '');
    const targetId = templates.has(requestedId) ? requestedId : 'overview';
    if (!renderSection(targetId)) return;
    let activeLabel = 'API documentation';
    links.forEach((link) => {
      const active = link.getAttribute('href') === `#${targetId}`;
      link.classList.toggle('is-active', active);
      if (active) {
        link.setAttribute('aria-current', 'page');
        activeLabel = link.dataset.title || link.textContent.trim();
      } else {
        link.removeAttribute('aria-current');
      }
    });
    if (title) title.textContent = activeLabel;
    setOpen(false);
    window.scrollTo({ top: 0, behavior: 'auto' });
  };

  const navigate = (href) => {
    if (location.hash !== href) history.pushState(null, '', href);
    showSection(href);
  };
  links.forEach((link) => {
    link.addEventListener('click', (event) => {
      event.preventDefault();
      navigate(link.getAttribute('href'));
    });
  });
  const syncLocation = () => {
    const id = location.hash.replace(/^#/, '');
    if (!id || templates.has(id)) showSection(location.hash);
  };
  window.addEventListener('popstate', syncLocation);
  window.addEventListener('hashchange', syncLocation);
  toggle?.addEventListener('click', () => setOpen(!body.classList.contains('sidebar-open')));
  close?.addEventListener('click', () => setOpen(false));
  document.addEventListener('click', (event) => {
    if (body.classList.contains('sidebar-open') && !event.target.closest('.left-sidebar') && !event.target.closest('[data-menu-toggle]')) setOpen(false);
  });
  document.addEventListener('keydown', (event) => {
    if (event.key === 'Escape') setOpen(false);
  });
  showSection(location.hash);
})();
"##;

pub fn render_html() -> String {
    let mut out = String::with_capacity(320 * 1024);
    let specs = actions::specs();
    out.push_str(
        r##"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="theme-color" content="#0f1417">
<title>sheed API documentation</title>
<link rel="icon" type="image/svg+xml" href=""##,
    );
    out.push_str(DOCS_FAVICON);
    out.push_str(
        r##"">
<style>"##,
    );
    out.push_str(DOCS_CSS);
    out.push_str(
        r##"</style>
</head>
<body>
<a class="skip-link" href="#main">Skip to content</a>
<div class="app-shell">
"##,
    );
    render_left_sidebar(&mut out, &specs);
    out.push_str(
        r##"<div class="main-column">
"##,
    );
    render_topbar(&mut out);
    out.push_str(
        r##"<main class="content" id="main"><div id="doc-view"></div></main>
</div>
</div>
<div class="doc-templates" hidden>
"##,
    );
    render_hero(&mut out, &specs);
    render_guide_sections(&mut out);
    render_endpoints(&mut out);
    render_catalog(&mut out, &specs);
    render_errors(&mut out);
    out.push_str(
        r##"</div>
<script>"##,
    );
    out.push_str(DOCS_JS);
    out.push_str("</script>\n</body>\n</html>\n");
    out
}

fn render_left_sidebar(out: &mut String, specs: &[ActionSpec]) {
    out.push_str(
        r##"<aside class="sidebar left-sidebar" id="sidebar" aria-label="Documentation navigation">
<div class="sidebar-head"><div class="brand">"##,
    );
    out.push_str(GEAR_LOGO_SVG);
    out.push_str(
        r##"<span class="brand-copy"><strong>sheed</strong><small>API docs</small></span></div><button type="button" class="sidebar-close" data-menu-close aria-label="Close navigation">&times;</button></div>
<div class="sidebar-scroll"><nav class="side-nav">
<p class="side-label">Guide</p>
"##,
    );
    for (id, title) in GUIDE_LINKS {
        let _ = writeln!(
            out,
            "<a class=\"side-link\" href=\"#{}\" data-title=\"{}\">{}</a>",
            escape(id),
            escape(title),
            escape(title)
        );
    }
    out.push_str("<p class=\"side-label\">Action catalog</p>\n");
    for category in categories(specs) {
        let title = category_title(&category);
        let count = specs
            .iter()
            .filter(|action| action.category == category)
            .count();
        let _ = writeln!(
            out,
            "<a class=\"side-link\" href=\"#category-{}\" data-title=\"{}\"><span>{}</span><span class=\"count\">{count}</span></a>",
            escape(&anchor(&category)),
            escape(&title),
            escape(&title)
        );
    }
    out.push_str(
        r##"</nav>
</div>
<div class="sidebar-foot"><a href="https://github.com/mehrnet/sheed" target="_blank" rel="noreferrer">GitHub source</a></div>
</aside>
"##,
    );
}

fn render_topbar(out: &mut String) {
    out.push_str(
        r##"<header class="topbar"><button type="button" class="menu-button" data-menu-toggle aria-label="Open navigation">&#9776;</button><span class="topbar-title" data-section-title>API documentation</span><span class="topbar-meta">Native + compatibility facades</span></header>
"##,
    );
}

fn render_hero(out: &mut String, specs: &[ActionSpec]) {
    let _ = write!(
        out,
        r##"<template data-doc-template="overview"><section class="hero anchor" id="overview" data-doc-section>
<p class="eyebrow">sheed developer reference</p>
<h1>Panel management API</h1>
<p class="lede">One permission-aware action contract for subscriptions, quotas, nodes, inbounds, outbounds, accounts, logs, backups, and the panel itself. The manifest is the source of truth: the CLI and web UI render exactly what this page documents.</p>
<div class="note"><strong>Base URL:</strong> <code>https://&lt;panel-host&gt;</code>. All action endpoints use bearer authentication and JSON bodies. Unknown fields are rejected; missing required fields return <code>400</code>.</div>
<div class="hero-links"><a class="hero-link" href="/api/v1/docs">OpenAPI document</a></div>
<div class="hero-stats"><span class="stat"><strong>{}</strong> actions</span><span class="stat"><strong>{}</strong> documented endpoints</span><span class="stat"><strong>/api/v1</strong> native API</span><span class="stat"><strong>/mb</strong> Marzban</span><span class="stat"><strong>/pg</strong> PasarGuard</span></div>
</section></template>
"##,
        specs.len(),
        documented_endpoints().len()
    );
}

fn render_guide_sections(out: &mut String) {
    out.push_str(
        r##"<template data-doc-template="base-paths"><section class="guide-section doc-section" id="base-paths" data-doc-section>
<h2 class="anchor">Panel and subscription base paths</h2>
<p class="section-lead">The panel base path and the subscription base path are independent settings:</p>
<div class="table-wrap"><table><thead><tr><th>Concept</th><th>Setting</th><th>Example</th><th>Result</th></tr></thead><tbody>
<tr><td>Panel base</td><td><code>api.public_url</code> (scheme, host, optional path)</td><td><code>https://panel.example/panel</code></td><td>Panel UI and APIs are externally addressed under <code>/panel</code>; the native API is <code>https://panel.example/panel/api/v1/...</code>, Marzban is <code>https://panel.example/panel/mb</code>, and PasarGuard is <code>https://panel.example/panel/pg</code>.</td></tr>
<tr><td>Subscription base path</td><td><code>api.sub_base_path</code> (default <code>sub/</code>)</td><td><code>sub/</code></td><td>Subscription URLs are built from the panel origin only: <code>https://panel.example/sub/&lt;token&gt;</code>. They are never nested under the panel base path.</td></tr>
</tbody></table></div>
<pre>[api]
public_url = "https://panel.example/panel"  # panel base path: /panel
sub_base_path = "sub/"                     # -&gt; https://panel.example/sub/&lt;token&gt;</pre>
<p class="small muted">Change <code>sub_base_path</code> (for example to <code>links/</code>) without moving the panel. The subscription base path is resolved against the origin of <code>public_url</code>, and all facades return absolute subscription URLs using it. The legacy <code>/sub/&lt;token&gt;</code> route remains accepted as an alias when a custom subscription base path is configured.</p>
</section></template>

<template data-doc-template="auth"><section class="guide-section doc-section" id="auth" data-doc-section>
<h2 class="anchor">Authentication</h2>
<div class="grid">
<div class="card"><h3>1. Sign in</h3><p class="small muted">Exchange a panel username and password. The raw token is returned once.</p><pre>curl -sS https://panel.example/api/v1/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"root","password":"..."}'</pre></div>
<div class="card"><h3>2. Authorize</h3><p class="small muted">Send the token on every management request.</p><pre>Authorization: Bearer &lt;token&gt;</pre></div>
<div class="card"><h3>3. Discover</h3><p class="small muted">Read the filtered manifest before calling an action.</p><pre>curl -sS https://panel.example/api/v1/manifest \
  -H 'Authorization: Bearer &lt;token&gt;'</pre></div>
</div>
<p class="small muted">The first owner is created locally with <code>sheed-panel -C /srv/sheed/panel setup --username root</code>. There is no remote owner-creation endpoint.</p>
</section></template>

<template data-doc-template="scopes"><section class="guide-section doc-section" id="scopes" data-doc-section>
<h2 class="anchor">Owner and admin accounts</h2>
<div class="table-wrap"><table><thead><tr><th>Account</th><th>Access</th></tr></thead><tbody>
<tr><td><code>owner</code></td><td>Superuser with <code>*</code>. Exactly one owner exists.</td></tr>
<tr><td><code>admin</code></td><td>A panel login with any combination of the permission scopes below. No fixed role bundle is implied.</td></tr>
</tbody></table></div>
<p class="note"><strong>Users are subscriptions.</strong> A user is a customer account managed through the <code>subscriptions.*</code> scopes. Only the owner and admins can sign in to the panel.</p>
<h3>Permission scopes</h3>
<div class="table-wrap"><table><thead><tr><th>Scope</th><th>Group</th><th>Allows</th></tr></thead><tbody>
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
</tbody></table></div>
<p class="small muted">Actions require every listed permission. The manifest hides actions the principal cannot execute. Subscription scopes can be <strong>all-data</strong> or <strong>own-data</strong>; own-data limits an admin or API key to subscriptions whose <code>managed_by</code> is that admin. A scoped admin can only grant scopes it already holds, and cannot modify the owner or a more-privileged admin.</p>
</section></template>

<template data-doc-template="compatibility"><section class="guide-section doc-section" id="compatibility" data-doc-section>
<h2 class="anchor">Marzban and PasarGuard compatibility facades</h2>
<p class="section-lead">sheed exposes one native API and two frozen compatibility projections over the same subscriptions and billing ledger. Compatibility facades are translation layers, not second panels: they do not keep separate users, quotas, or access data.</p>
<div class="table-wrap"><table><thead><tr><th>Surface</th><th>Base prefix</th><th>Authentication and purpose</th></tr></thead><tbody>
<tr><td>sheed native API</td><td><code>/api/v1</code></td><td>Always enabled. Bearer tokens or panel API keys; full action manifest and management surface.</td></tr>
<tr><td>Marzban v0.8.4 facade</td><td><code>/mb</code> (bots append <code>/api/...</code>)</td><td>Bearer login via <code>POST /mb/api/admin/token</code>. Frozen Marzban user/admin/system/inbounds shapes.</td></tr>
<tr><td>PasarGuard v5.6.0 facade</td><td><code>/pg</code> (bots append <code>/api/...</code>)</td><td>Bearer or <code>X-Api-Key</code>; <code>POST /pg/api/admin/token</code> and <code>/pg/openapi.json</code>. Frozen PasarGuard user/group/admin/system shapes.</td></tr>
</tbody></table></div>
<p>Both facades share the compatibility user mapping table, so a user created through one prefix is visible through the other. Quota updates mutate fixed-billing quota #0 in place and preserve used bytes. Subscription fetches update the shared history table exposed by PasarGuard <code>/pg/api/user/.../sub_update</code>.</p>
<h3>Concept translation</h3>
<div class="table-wrap"><table><thead><tr><th>sheed element</th><th>Marzban v0.8.4</th><th>PasarGuard v5.6.0</th></tr></thead><tbody>
<tr><td>Subscription / customer</td><td>User keyed by <code>username</code> (no numeric user ID); <code>/mb/api/user/&lt;username&gt;</code>.</td><td>User with numeric <code>id</code> equal to the subscription ID; <code>/pg/api/user/&lt;username&gt;</code>, <code>/pg/api/user/by-id/&lt;id&gt;</code>, and <code>/pg/api/user/by-username/&lt;username&gt;</code>.</td></tr>
<tr><td>Fixed quota #0</td><td><code>data_limit</code> (bytes) and <code>expire</code> (absolute Unix time), with <code>data_limit_reset_strategy</code> metadata.</td><td><code>data_limit</code> and ISO 8601 <code>expire</code>; quota #0 updated in place. Unlimited/never is <code>null</code> on output and <code>0</code>/null on input.</td></tr>
<tr><td>Access Group</td><td>Synthetic inbound under <code>vmess</code>, <code>vless</code>, <code>trojan</code>, and <code>shadowsocks</code>; tag is the Access Group ID. User <code>inbounds</code> tags select one enabled group.</td><td>Stable numeric PasarGuard group ID mapped to one sheed Access Group; <code>GET /pg/api/groups</code> lists them. User <code>group_ids</code> selects at most one enabled group.</td></tr>
<tr><td>Subscription token and URL</td><td><code>subscription_url</code> is absolute, rooted at the subscription base path; <code>links</code> is empty in the frozen response.</td><td><code>subscription_url</code> is absolute, rooted at the subscription base path; per-user subscription rendering supports native links/Xray formats.</td></tr>
<tr><td>Traffic and status</td><td><code>used_traffic</code> / <code>lifetime_used_traffic</code>; <code>active</code>, <code>disabled</code>, <code>on_hold</code>, plus derived <code>limited</code> and <code>expired</code>.</td><td><code>used_traffic</code> / <code>lifetime_used_traffic</code>; same status projection, plus bulk and expired cleanup endpoints.</td></tr>
<tr><td>Proxy metadata</td><td><code>proxies</code> and per-protocol <code>inbounds</code> JSON metadata; actual node access and credentials come from the Access Group.</td><td><code>proxy_settings</code> opaque JSON metadata; actual node access and credentials come from the Access Group. HWID fields are stored but not enforced.</td></tr>
<tr><td>Panel admin</td><td>Admin with <code>is_sudo</code> derived from owner/<code>*</code>; own-data admins see only their managed subscriptions.</td><td>Read-only built-in roles <code>owner</code>, <code>administrator</code>, and <code>operator</code> derived from sheed scopes; <code>/pg/api/admins</code> exposes ownership and traffic totals.</td></tr>
<tr><td>Audit and fetch history</td><td><code>sub_updated_at</code> and <code>sub_last_user_agent</code> response fields are reserved.</td><td><code>/pg/api/user/.../sub_update</code> lists bounded per-user-agent fetch history (time, IP, HWID).</td></tr>
<tr><td>Out of scope</td><td>Admin CRUD, nodes, hosts, core logs, and user templates are not projected; use <code>/api/v1</code>.</td><td>Admin writes, per-admin limits, custom roles, templates, group mutations, nodes/hosts/cores/settings, and API-key management are not projected; use <code>/api/v1</code>.</td></tr>
</tbody></table></div>
<ul>
<li>Every compatibility username maps one-to-one to a fixed-billing subscription. Switching a subscription to stacked billing through the native API makes facade quota writes reject with <code>409</code>.</li>
<li>Stored <code>disabled</code> and <code>on_hold</code> status is returned by both facades but is not yet projected into node traffic enforcement; calendar reset strategies are stored but not scheduled.</li>
<li>Mutations that delete a subscription with voucher redemption history still follow the native <code>409</code> retention rule.</li>
</ul>
</section></template>

<template data-doc-template="page-templates"><section class="guide-section doc-section" id="page-templates" data-doc-section>
<h2 class="anchor">Subscription page templates</h2>
<p>The public subscription URL serves the built-in SolidJS page unless an admin selects a custom template. The effective page is resolved as <strong>per-user override → admin-wide default → built-in page</strong>. Settings are merged in the same order, with per-user keys overriding default keys.</p>
<ul>
<li>Templates are HTML with Jinja-compatible syntax and are rendered server-side.</li>
<li>Top-level context includes <code>name</code>, <code>subscription_id</code>, <code>user_id</code>, <code>access_group_id</code>, <code>access_group_name</code>, <code>access_group_description</code>, <code>subscription_url</code>, <code>settings</code>, <code>page_template</code>, quota totals, <code>quotas</code>, <code>profiles</code>, <code>replica</code>, and <code>live_data</code>.</li>
<li>Panel-rendered pages set <code>live_data: true</code> with live amount/usage data, <code>quotas</code>, and <code>profiles</code>. Replica-node pages set <code>replica: true</code> and <code>live_data: false</code>; usage totals are <code>null</code> and <code>quotas</code>/<code>profiles</code> are empty arrays, so templates should guard those fields with <code>{% if live_data %}</code>.</li>
<li>Precompiled JSX output can be stored as HTML. Template scripts run sandboxed with an opaque origin and cannot read panel storage.</li>
<li>Common settings: <code>title</code>, <code>subtitle</code>, <code>brand_name</code>, <code>eyebrow</code>, <code>support_url</code>, and <code>custom_css</code>.</li>
<li><code>observations</code> presents direct quota usage windows and source-IP access windows reported by node cores, bounded by the configured retention window. It does not pair subscription fetches to inbound sessions or infer device identity.</li>
</ul>
<pre>&lt;h1&gt;&#123;&#123; settings.title &#125;&#125;&lt;/h1&gt;
&lt;p&gt;&#123;&#123; name &#125;&#125;&lt;/p&gt;</pre>
</section></template>
"##,
    );
}

fn render_endpoints(out: &mut String) {
    out.push_str(
        r##"<template data-doc-template="endpoints"><section class="guide-section doc-section" id="endpoints" data-doc-section>
<h2 class="anchor">HTTP endpoints</h2>
<div class="table-wrap"><table><thead><tr><th>Method</th><th>Path</th><th>Auth</th><th>Purpose</th></tr></thead><tbody>
"##,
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
    out.push_str(
        r##"</tbody></table></div>
<p class="small muted">Action path: <code>POST /api/v1/actions/&lt;id&gt;</code>. A preview, when available, is <code>POST /api/v1/actions/&lt;id&gt;/preview</code>. Mutations accept an optional <code>Idempotency-Key</code> header.</p>
</section></template>
"##,
    );
}

fn render_catalog(out: &mut String, specs: &[ActionSpec]) {
    for category in categories(specs) {
        let category_actions: Vec<&ActionSpec> = specs
            .iter()
            .filter(|action| action.category == category)
            .collect();
        if category_actions.is_empty() {
            continue;
        }
        let category_anchor = anchor(&category);
        let _ = writeln!(
            out,
            "<template data-doc-template=\"category-{}\"><section class=\"catalog-section doc-section anchor\" id=\"category-{}\" data-doc-section><div class=\"section-heading\"><h2>{}</h2><span class=\"count\">{} actions</span></div>",
            escape(&category_anchor),
            escape(&category_anchor),
            escape(&category_title(&category)),
            category_actions.len()
        );
        for action in category_actions {
            render_action(out, action);
        }
        out.push_str("</section></template>\n");
    }
}

fn render_errors(out: &mut String) {
    out.push_str(
        r##"<template data-doc-template="errors"><section class="guide-section doc-section" id="errors" data-doc-section>
<h2 class="anchor">Errors and replay</h2>
<div class="note"><strong>Status codes:</strong> <code>400</code> validation, <code>401</code> missing or invalid bearer token, <code>403</code> missing permission, <code>404</code> missing resource, <code>409</code> conflict, <code>429</code> too many concurrent actions, <code>503</code> detached control server.</div>
<p>Mutating actions accept an <code>Idempotency-Key</code> header; a retry with the same key returns the cached result. Reusing a key for a different action returns <code>409</code>.</p>
<pre>{ "error": { "code": "bad_request", "message": "human-readable explanation" } }</pre>
</section></template>
"##,
    );
}

fn render_action(out: &mut String, action: &ActionSpec) {
    let action_anchor = anchor(&action.id);
    let example = example_body(action);
    let curl = format!(
        "curl -sS -X {} https://panel.example{} \\\n  -H 'Authorization: Bearer <token>' \\\n  -H 'Content-Type: application/json' \\\n  -d '{}'",
        action.method, action.path, example
    );
    let response = serde_json::to_string_pretty(&json!({
        "action": action.id,
        "ok": true,
        "result": action.result,
    }))
    .unwrap_or_else(|_| "{}".into());
    let _ = write!(
        out,
        r##"<article class="action-card" id="action-{anchor}">
<div class="action-main">
<header class="action-head"><div class="action-title"><span class="method">{method}</span><h3>{title}</h3></div><code class="action-id">{id}</code></header>
<p class="action-desc">{description}</p>
<div class="badges"><span class="pill">{category}</span>{safe}{preview}{audit}</div>
<div class="path-line"><span class="method">{method}</span><code>{path}</code></div>
"##,
        anchor = escape(&action_anchor),
        method = escape(&action.method),
        title = escape(&action.title),
        id = escape(&action.id),
        description = escape(&action.description),
        category = escape(&action.category),
        safe = if action.safe {
            " <span class=\"pill safe\">safe</span>"
        } else {
            ""
        },
        preview = if action.previewable {
            " <span class=\"pill preview\">previewable</span>"
        } else {
            ""
        },
        audit = if action.audit_read {
            " <span class=\"pill\">audited read</span>"
        } else {
            ""
        },
        path = escape(&action.path),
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
            "<div class=\"pill-row\"><span class=\"perm-label\">Requires</span> {permissions}</div>"
        );
    }
    if let Some(confirm) = &action.confirm {
        let _ = writeln!(
            out,
            "<div class=\"confirm-box\"><span class=\"pill danger\">{}</span> {}</div>",
            escape(&confirm.confirm_label),
            escape(&confirm.body)
        );
    }
    let _ = writeln!(
        out,
        "<div class=\"result-note\"><strong>Returns:</strong> {}</div>",
        escape(&action.result)
    );
    if !action.fields.is_empty() {
        out.push_str("<div class=\"field-table\"><table><thead><tr><th>Field</th><th>Type</th><th>Required</th><th>Default</th><th>Notes</th></tr></thead><tbody>");
        for field in &action.fields {
            let choices = if field.choices.is_empty() {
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
            };
            let default = field
                .default
                .as_ref()
                .map(|value| format!("<code>{}</code>", escape(&value.to_string())))
                .unwrap_or_else(|| "&mdash;".into());
            let _ = writeln!(
                out,
                "<tr><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td><td>{}{}</td></tr>",
                escape(&field.name),
                escape(field_kind(field.kind)),
                if field.required { "yes" } else { "no" },
                default,
                escape(&field.description),
                choices
            );
        }
        out.push_str("</tbody></table></div>");
    }
    let _ = write!(
        out,
        r##"</div>
<div class="action-code">
<div class="tabs" data-tabs>
<div class="tab-list" role="tablist" aria-label="Request and response examples">
<button type="button" class="tab-button" role="tab" data-tab="request" aria-selected="true">Request</button>
<button type="button" class="tab-button" role="tab" data-tab="response" aria-selected="false" tabindex="-1">Response</button>
</div>
<div class="tab-panel is-active" role="tabpanel" data-panel="request">
<div class="request-bar"><span class="method">{method}</span><code>{path}</code></div>
<pre data-lang="shell">{curl}</pre>
</div>
<div class="tab-panel" role="tabpanel" data-panel="response" hidden>
<div class="response-head"><span class="status-pill">200 OK</span><span>{result}</span></div>
<p class="small muted">Illustrative success shape; the exact payload follows the action result described on the left.</p>
<pre data-lang="json">{response}</pre>
</div>
</div>
</div>
</article>
"##,
        method = escape(&action.method),
        path = escape(&action.path),
        curl = escape(&curl),
        result = escape(&action.result),
        response = escape(&response),
    );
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
        assert!(html.contains("left-sidebar"));
        assert!(html.contains("sidebar-scroll"));
        assert!(!html.contains("right-sidebar"));
        assert!(!html.contains("On this page"));
        assert!(!html.contains("Open sheed panel"));
        assert!(!html.contains("href=\"/\""));
        assert!(html.contains("rel=\"icon\""));
        assert!(html.contains("data:image/svg+xml;base64,"));
        assert!(!html.contains("href=\"/favicon.svg\""));
        assert!(html.contains("brand-svg"));
        assert!(html.contains("docs-gear"));
        assert!(!html.contains("docs-wrench"));
        assert!(html.contains("https://github.com/mehrnet/sheed"));
        assert!(html.contains("OpenAPI document"));
        assert!(html.contains("data-doc-section"));
        assert!(html.contains("data-doc-template=\"overview\""));
        assert!(html.contains("data-doc-template=\"category-subscriptions\""));
        assert!(html.contains("id=\"doc-view\""));
        assert!(html.contains("data-lang=\"shell\""));
        assert!(html.contains("data-lang=\"json\""));
        assert!(html.contains("data-tab=\"request\""));
        assert!(html.contains("data-tab=\"response\""));
        assert!(html.contains(">Request</button>"));
        assert!(html.contains(">Response</button>"));
        assert!(html.contains("tok-key"));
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
