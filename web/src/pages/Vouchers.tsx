import { createSignal, For, onMount, Show } from "solid-js";
import { errorMessage, runAction } from "../api";
import type {
  ActionSpec,
  Manifest,
  VoucherProductSummary,
} from "../types";
import { Icon } from "../components/Icon";
import { ActionModal } from "../components/ActionModal";
import { Menu } from "../components/Menu";
import { PageHeader } from "../components/PageHeader";
import { vouchersHintDetails } from "../hints";
import { dateTime, num, t, tOr } from "../i18n";
import { ErrorPanel, Loading } from "../components/ui";

export function Vouchers(props: { manifest: Manifest }) {
  const [products, setProducts] = createSignal<VoucherProductSummary[]>([]);
  const [loading, setLoading] = createSignal(true);
  const [error, setError] = createSignal<string | null>(null);
  const [selectedAction, setSelectedAction] = createSignal<ActionSpec | null>(null);
  const [initial, setInitial] = createSignal<Record<string, unknown> | undefined>();

  const redeemAction = () => props.manifest.actions.find((action) => action.id === "vouchers.redeem");
  const setAction = () => props.manifest.actions.find((action) => action.id === "vouchers.products.set");
  const deleteAction = () =>
    props.manifest.actions.find((action) => action.id === "vouchers.products.delete");

  async function load() {
    setError(null);
    try {
      const response = await runAction<{ products: VoucherProductSummary[] }>(
        "vouchers.products.list",
        {},
      );
      setProducts(response.products);
    } catch (cause) {
      setError(errorMessage(cause));
    } finally {
      setLoading(false);
    }
  }

  onMount(() => void load());

  function openAction(action: ActionSpec | undefined, values?: Record<string, unknown>) {
    if (!action) return;
    setInitial(values);
    setSelectedAction(action);
  }

  return (
    <div class="stack">
      <PageHeader
        title={t("nav.vouchers")}
        info={t("vouchers.subtitle")}
        details={vouchersHintDetails()}
      >
        <Show when={redeemAction()}>
          {(action) => (
            <button class="primary" onClick={() => openAction(action())}>
              <Icon name="ticket" size={16} />
              {tOr(`actions.${action().id}.title`, action().title)}
            </button>
          )}
        </Show>
        <Menu title={t("common.moreActions")}>
          <Show when={setAction()}>
            {(action) => (
              <button class="menu-item" onClick={() => openAction(action())}>
                <Icon name="plus" size={15} />
                {tOr(`actions.${action().id}.title`, action().title)}
              </button>
            )}
          </Show>
          <button class="menu-item" onClick={() => void load()}>
            <Icon name="refresh" size={15} /> {t("common.refresh")}
          </button>
        </Menu>
      </PageHeader>

      <section class="info-grid">
        <InfoCard icon="ticket" title={t("vouchers.infoTitle")} body={t("vouchers.infoBody")} />
        <InfoCard icon="wallet" title={t("vouchers.quotaTitle")} body={t("vouchers.quotaBody")} />
      </section>

      <Show when={error()}>
        <ErrorPanel message={error()!} retry={() => void load()} />
      </Show>

      <section class="table-card">
        <div class="packages-head">
          <div>
            <h3>{t("vouchers.productsTitle")}</h3>
            <p class="muted">{t("vouchers.productsHint")}</p>
          </div>
        </div>
        <Show when={loading()}>
          <Loading label={t("vouchers.productsLoading")} rows={3} />
        </Show>
        <Show when={!loading() && products().length === 0}>
          <p class="muted">{t("vouchers.productsEmpty")}</p>
        </Show>
        <Show when={!loading() && products().length > 0}>
          <div class="table-scroll">
            <table>
              <thead>
                <tr>
                  <th>{t("vouchers.colProvider")}</th>
                  <th>{t("vouchers.colProduct")}</th>
                  <th>{t("catalog.colAccessGroup")}</th>
                  <th>{t("catalog.colUpdated")}</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                <For each={products()}>
                  {(product) => (
                    <tr>
                      <td class="mono">{num(product.provider_id)}</td>
                      <td class="mono">{num(product.product_id)}</td>
                      <td class="mono">{product.access_group_id}</td>
                      <td>{dateTime(product.updated_at)}</td>
                      <td class="row-action">
                        <div class="row-actions">
                          <Show when={setAction()}>
                            <button
                              class="icon-button"
                              onClick={() =>
                                openAction(setAction(), {
                                  provider_id: product.provider_id,
                                  product_id: product.product_id,
                                  access_group_id: product.access_group_id,
                                })
                              }
                              title={t("common.edit")}
                              aria-label={t("common.edit")}
                            >
                              <Icon name="code" size={16} />
                            </button>
                          </Show>
                          <Show when={deleteAction()}>
                            <button
                              class="icon-button danger-hover"
                              onClick={() =>
                                openAction(deleteAction(), {
                                  provider_id: product.provider_id,
                                  product_id: product.product_id,
                                })
                              }
                              title={t("common.delete")}
                              aria-label={t("common.delete")}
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
        </Show>
      </section>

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
    </div>
  );
}

function InfoCard(props: { icon: string; title: string; body: string }) {
  return (
    <div class="card info-card">
      <span class="info-icon"><Icon name={props.icon} size={20} /></span>
      <div>
        <h3>{props.title}</h3>
        <p class="muted">{props.body}</p>
      </div>
    </div>
  );
}
