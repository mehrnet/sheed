import { For, Show, createSignal } from "solid-js";
import { runAction } from "../api";
import type {
  Manifest,
  VoucherProductSummary,
  VoucherRedemptionSummary,
} from "../types";
import { Icon } from "../components/Icon";
import { Menu } from "../components/Menu";
import { PageHeader } from "../components/PageHeader";
import { vouchersHintDetails } from "../hints";
import { dateTime, num, t, tOr } from "../i18n";
import { ErrorPanel, Loading, bytes } from "../components/ui";
import { ActionModalHost, RowActionButton } from "../components/ActionPage";
import { createActionList, createActionState } from "../actionPage";

export function Vouchers(props: { manifest: Manifest }) {
  const actions = createActionState(() => props.manifest);
  const { selectedAction, initial, open, close } = actions;
  const [refresh, setRefresh] = createSignal(0);
  const { items: products, loading, error, load } = createActionList<VoucherProductSummary>({
    fetchItems: async () =>
      (
        await runAction<{ products: VoucherProductSummary[] }>(
          "vouchers.products.list",
          {},
        )
      ).products,
    key: (product) => `${product.provider_id}:${product.product_id}`,
    refresh: () => refresh(),
  });
  const {
    items: redemptions,
    loading: redemptionsLoading,
    error: redemptionsError,
    load: loadRedemptions,
  } = createActionList<VoucherRedemptionSummary>({
    fetchItems: async () =>
      (
        await runAction<{ redemptions: VoucherRedemptionSummary[] }>(
          "vouchers.redemptions.list",
          { limit: 50 },
        )
      ).redemptions,
    key: (redemption) => String(redemption.redemption_id),
    refresh: () => refresh(),
  });

  const redeemAction = () => actions.action("vouchers.redeem");
  const setAction = () => actions.action("vouchers.products.set");
  const deleteAction = () => actions.action("vouchers.products.delete");

  return (
    <div class="stack">
      <PageHeader
        title={t("nav.vouchers")}
        info={t("vouchers.subtitle")}
        details={vouchersHintDetails()}
      >
        <Show when={redeemAction()}>
          {(action) => (
            <button class="primary" onClick={() => open(action())}>
              <Icon name="ticket" size={16} />
              {tOr(`actions.${action().id}.title`, action().title)}
            </button>
          )}
        </Show>
        <Menu title={t("common.moreActions")}>
          <Show when={setAction()}>
            {(action) => (
              <button class="menu-item" onClick={() => open(action())}>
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
        <div class="grant-section-head">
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
                  <th>{t("catalog.colQuota")}</th>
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
                      <td>
                        <Show
                          when={product.quota_bytes !== null}
                          fallback={<span class="muted">{t("vouchers.legacyPlan")}</span>}
                        >
                          <span class="mono">
                            {product.quota_bytes === 0
                              ? t("common.unlimited")
                              : bytes(product.quota_bytes ?? 0)}
                          </span>
                          <span class="subtle small">
                            {" · "}
                            {product.validity_seconds
                              ? t("time.days", {
                                  count: num(
                                    Math.max(
                                      1,
                                      Math.round((product.validity_seconds ?? 0) / 86_400),
                                    ),
                                  ),
                                })
                              : t("common.neverExpires")}
                          </span>
                        </Show>
                      </td>
                      <td>{dateTime(product.updated_at)}</td>
                      <td class="row-action">
                        <div class="row-actions">
                          <Show when={setAction()}>
                            <RowActionButton
                              icon="code"
                              iconSize={16}
                              label={t("common.edit")}
                              onClick={() =>
                                open(actions.action("vouchers.products.set"), {
                                  provider_id: product.provider_id,
                                  product_id: product.product_id,
                                  access_group_id: product.access_group_id,
                                  quota_bytes: product.quota_bytes,
                                  validity_seconds: product.validity_seconds,
                                })
                              }
                            />
                          </Show>
                          <Show when={deleteAction()}>
                            <RowActionButton
                              icon="x"
                              label={t("common.delete")}
                              danger
                              onClick={() =>
                                open(actions.action("vouchers.products.delete"), {
                                  provider_id: product.provider_id,
                                  product_id: product.product_id,
                                })
                              }
                            />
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

      <section class="table-card">
        <div class="grant-section-head">
          <div>
            <h3>{t("vouchers.historyTitle")}</h3>
            <p class="muted">{t("vouchers.historyHint")}</p>
          </div>
        </div>
        <Show when={redemptionsError()}>
          <ErrorPanel
            message={redemptionsError()!}
            retry={() => void loadRedemptions()}
          />
        </Show>
        <Show when={redemptionsLoading()}>
          <Loading label={t("vouchers.historyLoading")} rows={3} />
        </Show>
        <Show when={!redemptionsLoading() && redemptions().length === 0}>
          <p class="muted">{t("vouchers.historyEmpty")}</p>
        </Show>
        <Show when={!redemptionsLoading() && redemptions().length > 0}>
          <div class="table-scroll">
            <table>
              <thead>
                <tr>
                  <th>{t("vouchers.colProvider")}</th>
                  <th>{t("vouchers.colOrder")}</th>
                  <th>{t("vouchers.colSubscription")}</th>
                  <th>{t("vouchers.colRedeemed")}</th>
                </tr>
              </thead>
              <tbody>
                <For each={redemptions()}>
                  {(redemption) => (
                    <tr>
                      <td class="mono">{num(redemption.provider_id)}</td>
                      <td class="mono">{num(redemption.order_id)}</td>
                      <td class="mono">#{num(redemption.subscription_id)}</td>
                      <td>{dateTime(redemption.redeemed_at)}</td>
                    </tr>
                  )}
                </For>
              </tbody>
            </table>
          </div>
        </Show>
      </section>

      <ActionModalHost
        action={selectedAction()}
        initial={initial()}
        onClose={close}
        onExecuted={() => {
          void load();
          setRefresh((value) => value + 1);
        }}
      />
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
