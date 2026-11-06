import { Icon } from "../components/Icon";
import { t } from "../i18n";

export function NoOwner() {
  return (
    <div class="auth-wrap">
      <div class="auth-card">
        <div class="brand large">
          <span class="brand-mark"><Icon name="shield" size={24} /></span>
          <span class="brand-name">sheed</span>
        </div>
        <h1>{t("auth.noOwner")}</h1>
        <p class="muted">{t("auth.noOwnerBody")}</p>
        <pre class="auth-command">sheed -C &lt;instance&gt; setup --username root</pre>
        <p class="muted small">{t("auth.noOwnerApi")}</p>
        <button class="primary" onClick={() => window.location.reload()}>
          <Icon name="refresh" size={16} /> {t("common.refresh")}
        </button>
      </div>
    </div>
  );
}
