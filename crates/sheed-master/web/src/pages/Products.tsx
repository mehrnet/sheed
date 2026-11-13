import { createEffect, createSignal, For, on, onCleanup, onMount, Show } from "solid-js";
import { errorMessage, runAction } from "../api";
import type {
  ActionSpec,
  InboundSummary,
  Manifest,
  OutboundSummary,
  ProductSummary,
} from "../types";
import { Icon } from "../components/Icon";
import { Menu } from "../components/Menu";
import { ActionModal } from "../components/ActionModal";
import { ErrorPanel, Loading } from "../components/ui";
import { PageHeader } from "../components/PageHeader";
import { productsHintDetails } from "../hints";
import { dateTime, num, t, tOr } from "../i18n";
import { showToast } from "../toast";
import { isTopModal, modalDepth, newModalId, registerModal } from "../modalStack";

export function Products(props: { manifest: Manifest; refresh: number }) {
  const [products, setProducts] = createSignal<ProductSummary[]>([]);
  const [loading, setLoading] = createSignal(true);
  const [error, setError] = createSignal<string | null>(null);
  const [selectedAction, setSelectedAction] = createSignal<ActionSpec | null>(null);
  const [initial, setInitial] = createSignal<Record<string, unknown> | undefined>();
  const [editing, setEditing] = createSignal<string | null>(null);
  const [granting, setGranting] = createSignal<ProductSummary | null>(null);

  const importAction = () => props.manifest.actions.find((action) => action.id === "products.import");
  const accessAction = () => props.manifest.actions.find((action) => action.id === "products.set_access");
  const deleteAction = () => props.manifest.actions.find((action) => action.id === "products.delete");

  let inFlight = false;

  async function load() {
    if (inFlight) return;
    inFlight = true;
    const showSkeleton = products().length === 0;
    if (showSkeleton) setLoading(true);
    setError(null);
    try {
      const response = await runAction<{ products: ProductSummary[] }>("products.list", {});
      setProducts((current) => {
        const byId = new Map(current.map((product) => [product.product_id, product]));
        return response.products.map((product) => byId.get(product.product_id) ?? product);
      });
    } catch (cause) {
      setError(errorMessage(cause));
      if (products().length === 0) setProducts([]);
    } finally {
      inFlight = false;
      setLoading(false);
    }
  }

  onMount(() => void load());
  createEffect(
    on(
      () => props.refresh,
      () => void load(),
      { defer: true },
    ),
  );

  function openAction(action: ActionSpec, values?: Record<string, unknown>) {
    setInitial(values);
    setSelectedAction(action);
  }

  function createProduct() {
    const action = importAction();
    if (action) openAction(action);
  }

  async function editProduct(product: ProductSummary) {
    const action = importAction();
    if (!action) return;
    setEditing(product.product_id);
    setError(null);
    try {
      const detail = await runAction<ProductSummary>("products.get", {
        product_id: product.product_id,
      });
      openAction(action, {
        product_id: detail.product_id,
        name: detail.name,
        description: detail.description,
        inbound_ids: detail.inbound_ids,
        outbound_ids: detail.outbound_ids,
        enabled: detail.enabled,
      });
    } catch (cause) {
      setError(errorMessage(cause));
    } finally {
      setEditing(null);
    }
  }

  function removeProduct(product: ProductSummary) {
    const action = deleteAction();
    if (action) openAction(action, { product_id: product.product_id });
  }

  return (
    <div class="stack">
      <PageHeader
        title={t("nav.products")}
        info={t("products.subtitle")}
        details={productsHintDetails()}
      >
        <Show when={importAction()}>
          {(action) => (
            <button class="primary" onClick={createProduct}>
              <Icon name="plus" size={16} />
              {tOr(`actions.${action().id}.title`, action().title)}
            </button>
          )}
        </Show>
        <Menu title={t("common.moreActions")}>
          <button class="menu-item" onClick={() => void load()}>
            <Icon name="refresh" size={15} /> {t("common.refresh")}
          </button>
        </Menu>
      </PageHeader>

      <Show when={error()}>
        <ErrorPanel message={error()!} retry={() => void load()} />
      </Show>

      <Show when={loading()}>
        <Loading label={t("products.loading")} rows={5} />
      </Show>

      <Show when={!loading() && !error()}>
        <Show
          when={products().length > 0}
          fallback={
            <div class="empty-state">
              <div class="empty-icon"><Icon name="package" size={28} /></div>
              <h3>{t("products.emptyTitle")}</h3>
              <p>{t("products.emptyBody")}</p>
            </div>
          }
        >
          <section class="table-card">
            <p class="table-scroll-hint">
              <Icon name="arrow-right" class="directional" size={13} />
              {t("common.scrollTable")}
            </p>
            <div class="table-scroll">
              <table>
                <thead>
                  <tr>
                    <th class="sticky-identity">{t("products.colName")}</th>
                    <th>{t("products.colStatus")}</th>
                    <th>{t("products.colInbounds")}</th>
                    <th>{t("products.colOutbounds")}</th>
                    <th>{t("products.colUpdated")}</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  <For each={products()}>
                    {(product) => (
                      <tr>
                        <td class="sticky-identity">
                          <div class="user-cell-copy">
                            <span class="strong">{product.name}</span>
                            <span class="user-cell-name mono">{product.product_id}</span>
                            <Show when={product.description}>
                              <span class="subtle small">{product.description}</span>
                            </Show>
                          </div>
                        </td>
                        <td>
                          <span class={`node-status ${product.enabled ? "ok" : "bad"}`}>
                            <span class="status-dot" />
                            {product.enabled
                              ? t("products.enabled")
                              : t("products.disabled")}
                          </span>
                        </td>
                        <td>
                          <Show
                            when={product.inbound_ids.length > 0}
                            fallback={<span class="subtle">—</span>}
                          >
                            <span class="mono" title={product.inbound_ids.join(", ")}>
                              {num(product.inbound_ids.length)}
                            </span>
                          </Show>
                        </td>
                        <td>
                          <Show
                            when={product.outbound_ids.length > 0}
                            fallback={<span class="subtle">—</span>}
                          >
                            <span class="mono" title={product.outbound_ids.join(", ")}>
                              {num(product.outbound_ids.length)}
                            </span>
                          </Show>
                        </td>
                        <td>{dateTime(product.updated_at)}</td>
                        <td class="row-action">
                          <div class="row-actions">
                            <Show when={importAction()}>
                              <button
                                class="icon-button"
                                onClick={() => void editProduct(product)}
                                disabled={editing() === product.product_id}
                                title={t("products.edit")}
                                aria-label={t("products.edit")}
                              >
                                <Show
                                  when={editing() === product.product_id}
                                  fallback={<Icon name="code" size={16} />}
                                >
                                  <span class="spinner" />
                                </Show>
                              </button>
                            </Show>
                            <Show when={accessAction()}>
                              <button
                                class="icon-button"
                                onClick={() => setGranting(product)}
                                title={t("products.grants")}
                                aria-label={t("products.grants")}
                              >
                                <Icon name="shield" size={17} />
                              </button>
                            </Show>
                            <Show when={deleteAction()}>
                              <button
                                class="icon-button danger-hover"
                                onClick={() => removeProduct(product)}
                                title={t("products.delete")}
                                aria-label={t("products.delete")}
                              >
                                <Icon name="x" size={17} />
                              </button>
                            </Show>
                          </div>
                        </td>
                      </tr>
                    )}
                  </For>
                </tbody>
              </table>
            </div>
          </section>
        </Show>
      </Show>

      <Show when={selectedAction()}>
        {(action) => (
          <ActionModal
            action={action()}
            initial={initial()}
            onClose={() => setSelectedAction(null)}
            onExecuted={() => void load()}
          />
        )}
      </Show>

      <Show when={granting()}>
        {(product) => (
          <GrantModal
            product={product()}
            onClose={() => setGranting(null)}
            onSaved={() => void load()}
          />
        )}
      </Show>
    </div>
  );
}

/**
 * Picks the inbounds and outbounds a product grants. Uses `products.set_access`
 * so the panel stays the single source of truth.
 */
function GrantModal(props: {
  product: ProductSummary;
  onClose: () => void;
  onSaved: () => void;
}) {
  const id = newModalId("grants");
  const [inbounds, setInbounds] = createSignal<InboundSummary[]>([]);
  const [outbounds, setOutbounds] = createSignal<OutboundSummary[]>([]);
  const [selectedInbounds, setSelectedInbounds] = createSignal<string[]>([
    ...props.product.inbound_ids,
  ]);
  const [selectedOutbounds, setSelectedOutbounds] = createSignal<string[]>([
    ...props.product.outbound_ids,
  ]);
  const [loading, setLoading] = createSignal(true);
  const [saving, setSaving] = createSignal(false);
  const [error, setError] = createSignal<string | null>(null);

  onMount(() => {
    const unregister = registerModal(id);
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape" && isTopModal(id)) props.onClose();
    };
    document.addEventListener("keydown", onKey);
    onCleanup(() => {
      document.removeEventListener("keydown", onKey);
      unregister();
    });
    void (async () => {
      try {
        const [inboundList, outboundList] = await Promise.all([
          runAction<{ inbounds: InboundSummary[] }>("inbounds.list", {}),
          runAction<{ outbounds: OutboundSummary[] }>("outbounds.list", {}),
        ]);
        setInbounds(inboundList.inbounds);
        setOutbounds(outboundList.outbounds);
      } catch (cause) {
        setError(errorMessage(cause));
      } finally {
        setLoading(false);
      }
    })();
  });

  function toggle(list: string[], value: string): string[] {
    return list.includes(value) ? list.filter((item) => item !== value) : [...list, value];
  }

  async function save() {
    setSaving(true);
    setError(null);
    try {
      await runAction("products.set_access", {
        product_id: props.product.product_id,
        inbound_ids: selectedInbounds(),
        outbound_ids: selectedOutbounds(),
      });
      showToast(t("products.grantsSaved"), { duration: 3_000 });
      props.onSaved();
      props.onClose();
    } catch (cause) {
      setError(errorMessage(cause));
    } finally {
      setSaving(false);
    }
  }

  return (
    <div
      class={`modal-backdrop action-backdrop modal-depth-${Math.min(modalDepth(id), 8)}`}
      onClick={(event) => {
        if (event.target === event.currentTarget) props.onClose();
      }}
    >
      <div class="modal action-modal" role="dialog" aria-modal="true">
        <header class="modal-bar">
          <span class="modal-bar-icon"><Icon name="shield" size={22} /></span>
          <div class="modal-bar-copy">
            <h2>{t("products.grantsTitle", { name: props.product.name })}</h2>
            <p>{t("products.grantsHint")}</p>
          </div>
          <div class="modal-bar-actions">
            <button
              class="primary"
              onClick={() => void save()}
              disabled={saving() || loading()}
            >
              <Show when={saving()} fallback={<>{t("common.save")}<Icon name="check" size={16} /></>}>
                <span class="spinner" />
              </Show>
            </button>
            <button class="icon-button" onClick={props.onClose} aria-label={t("common.close")}>
              <Icon name="x" size={18} />
            </button>
          </div>
        </header>

        <div class="modal-body">
          <Show when={error()}>
            <div class="error-panel" role="alert">
              <div class="error-icon"><Icon name="alert" size={22} /></div>
              <div class="error-copy"><strong>{t("action.failed")}</strong><p>{error()}</p></div>
            </div>
          </Show>
          <Show when={loading()} fallback={
            <div class="grant-columns">
              <section>
                <h3 class="grant-heading">{t("products.inboundsHeading")}</h3>
                <Show
                  when={inbounds().length > 0}
                  fallback={<p class="muted small">{t("products.noInbounds")}</p>}
                >
                  <For each={inbounds()}>
                    {(inbound) => (
                      <label class="checkbox-row">
                        <input
                          type="checkbox"
                          checked={selectedInbounds().includes(inbound.inbound_id)}
                          onChange={() =>
                            setSelectedInbounds((current) =>
                              toggle(current, inbound.inbound_id),
                            )
                          }
                        />
                        <span>
                          {inbound.name}
                          <span class="subtle small mono"> {inbound.protocol}</span>
                        </span>
                      </label>
                    )}
                  </For>
                </Show>
              </section>
              <section>
                <h3 class="grant-heading">{t("products.outboundsHeading")}</h3>
                <Show
                  when={outbounds().length > 0}
                  fallback={<p class="muted small">{t("products.noOutbounds")}</p>}
                >
                  <For each={outbounds()}>
                    {(outbound) => (
                      <label class="checkbox-row">
                        <input
                          type="checkbox"
                          checked={selectedOutbounds().includes(outbound.outbound_id)}
                          onChange={() =>
                            setSelectedOutbounds((current) =>
                              toggle(current, outbound.outbound_id),
                            )
                          }
                        />
                        <span>
                          {outbound.name}
                          <span class="subtle small mono"> {outbound.protocol}</span>
                        </span>
                      </label>
                    )}
                  </For>
                </Show>
              </section>
            </div>
          }>
            <Loading label={t("products.loadingGrants")} rows={3} />
          </Show>
        </div>
      </div>
    </div>
  );
}
