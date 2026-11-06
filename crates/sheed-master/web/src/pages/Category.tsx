import { For, Show } from "solid-js";
import { navigate } from "../router";
import type { ActionSpec, Manifest, NavItem } from "../types";
import { Icon } from "../components/Icon";
import { DangerPill } from "../components/ui";

export function Category(props: { category: string; manifest: Manifest }) {
  const nav = () => props.manifest.navigation.find((item) => item.id === props.category);
  const actions = () => {
    const item = nav();
    if (item) {
      const byId = new Map(props.manifest.actions.map((action) => [action.id, action]));
      return item.actions.map((id) => byId.get(id)).filter((action): action is ActionSpec => Boolean(action));
    }
    return props.manifest.actions.filter((action) => action.category === props.category);
  };

  return (
    <Show
      when={nav()}
      fallback={<NotFound title="Category not found" body={`There is no "${props.category}" category in this manifest.`} />}
    >
      {(item) => (
        <div class="stack">
          <section class="page-head">
            <div>
              <div class="eyebrow"><Icon name={item().icon} size={14} /> Category</div>
              <h1>{item().label}</h1>
              <p class="muted">{categoryBlurb(item().id)}</p>
            </div>
            <span class="count-pill">{actions().length} actions</span>
          </section>

          <div class="action-grid">
            <For each={actions()}>
              {(action) => (
                <button class="action-card" onClick={() => navigate(`/actions/${action.id}`)}>
                  <div class="action-card-head">
                    <span class="action-icon"><Icon name={iconFor(action)} size={20} /></span>
                    <DangerPill level={action.danger} />
                  </div>
                  <h3>{action.title}</h3>
                  <p>{action.description}</p>
                  <div class="action-card-foot">
                    <span class="mono subtle">{action.id}</span>
                    <span class="open-link">Open <Icon name="arrow-right" size={14} /></span>
                  </div>
                </button>
              )}
            </For>
          </div>
        </div>
      )}
    </Show>
  );
}

function categoryBlurb(id: string): string {
  switch (id) {
    case "vouchers": return "Redeem single-use muv tokens into subscriptions.";
    case "nodes": return "Enroll, revoke, and drain data-plane nodes.";
    case "access": return "Create bearer tokens for CLI and automation.";
    default: return "Actions exposed by this panel instance.";
  }
}

function iconFor(action: ActionSpec): string {
  if (action.id.startsWith("nodes.")) return "server";
  if (action.id.startsWith("vouchers.")) return "ticket";
  if (action.id.startsWith("access.")) return "key";
  if (action.id.startsWith("subscriptions.")) return "users";
  return "activity";
}

export function NotFound(props: { title?: string; body?: string }) {
  return (
    <div class="empty-state">
      <div class="empty-icon"><Icon name="alert" size={28} /></div>
      <h3>{props.title ?? "Page not found"}</h3>
      <p>{props.body ?? "The route does not exist."}</p>
      <button class="primary" onClick={() => navigate("/")}>Back to overview</button>
    </div>
  );
}
