import { createSignal, Show } from "solid-js";
import { ApiError, errorMessage, login } from "../api";
import { Icon } from "../components/Icon";
import { BrandMark } from "../components/BrandMark";
import { t } from "../i18n";

export function Login(props: { onAuthenticated: () => Promise<void> }) {
  const [username, setUsername] = createSignal("");
  const [password, setPassword] = createSignal("");
  const [totpCode, setTotpCode] = createSignal("");
  const [needsTotp, setNeedsTotp] = createSignal(false);
  const [error, setError] = createSignal<string | null>(null);
  const [loading, setLoading] = createSignal(false);

  async function submit(event: SubmitEvent) {
    event.preventDefault();
    setLoading(true);
    setError(null);
    try {
      await login(username(), password(), needsTotp() ? totpCode() : undefined);
      await props.onAuthenticated();
    } catch (cause) {
      if (cause instanceof ApiError && cause.code === "totp_required") {
        setNeedsTotp(true);
        setError(null);
      } else {
        setError(errorMessage(cause));
      }
    } finally {
      setLoading(false);
    }
  }

  return (
    <div class="auth-wrap">
      <div class="auth-visual" aria-hidden="true">
        <div class="orb orb-one" />
        <div class="orb orb-two" />
        <div class="visual-grid" />
      </div>
      <div class="auth-card">
        <div class="brand large">
          <BrandMark size={24} class="brand-mark" />
          <span class="brand-name">sheed</span>
        </div>
        <h1>{t("auth.welcomeBack")}</h1>
        <p class="muted">{t("auth.subtitle")}</p>

        <form onSubmit={submit} class="stack-sm">
          <div class="field">
            <label for="login-username">{t("auth.username")}</label>
            <input
              id="login-username"
              type="text"
              autocomplete="username"
              placeholder="root"
              value={username()}
              onInput={(event) => setUsername(event.currentTarget.value)}
              autofocus
            />
          </div>
          <div class="field">
            <label for="login-password">{t("auth.password")}</label>
            <input
              id="login-password"
              type="password"
              autocomplete="current-password"
              value={password()}
              onInput={(event) => setPassword(event.currentTarget.value)}
            />
          </div>
          <Show when={needsTotp()}>
            <div class="field">
              <label for="login-totp">{t("auth.totp")}</label>
              <input
                id="login-totp"
                type="text"
                inputmode="numeric"
                autocomplete="one-time-code"
                maxlength="6"
                placeholder="123456"
                value={totpCode()}
                onInput={(event) => setTotpCode(event.currentTarget.value)}
              />
              <p class="muted small">{t("auth.totpHint")}</p>
            </div>
          </Show>
          <Show when={error()}>
            <div class="inline-error" role="alert">
              <Icon name="alert" size={16} /> {error()}
            </div>
          </Show>
          <button
            class="primary wide"
            type="submit"
            disabled={loading() || !username() || !password() || (needsTotp() && totpCode().length !== 6)}
          >
            <Show when={loading()} fallback={<>{t("auth.signIn")} <Icon name="arrow-right" class="directional" size={16} /></>}>
              <span class="spinner" /> {t("auth.signingIn")}
            </Show>
          </button>
        </form>
        <p class="auth-foot">{t("auth.ownerCli")}</p>
      </div>
    </div>
  );
}
