import { Icon } from "../components/Icon";
import { BrandMark } from "../components/BrandMark";
import { t } from "../i18n";

export function NoOwner() {
  return (
    <div class="auth-wrap">
      <div class="auth-card">
        <div class="brand large">
          <BrandMark size={24} class="brand-mark" />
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
