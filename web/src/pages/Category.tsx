import { navigate } from "../router";
import { t } from "../i18n";

export function NotFound(props: { title?: string; body?: string }) {
  return (
    <div class="empty-state">
      <div class="empty-icon"><span aria-hidden="true">?</span></div>
      <h3>{props.title ?? t("app.pageNotFound")}</h3>
      <p>{props.body ?? t("app.routeNotFound")}</p>
      <button class="primary" onClick={() => navigate("/")}>{t("app.backToOverview")}</button>
    </div>
  );
}
