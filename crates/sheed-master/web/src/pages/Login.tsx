import { createSignal, Show } from "solid-js";
import { errorMessage, login } from "../api";
import { Icon } from "../components/Icon";
import { BrandMark } from "../components/BrandMark";
import { t } from "../i18n";

export function Login(props: { onAuthenticated: () => Promise<void> }) {
  const [username, setUsername] = createSignal("");
  const [password, setPassword] = createSignal("");
  const [error, setError] = createSignal<string | null>(null);
  const [loading, setLoading] = createSignal(false);

  async function submit(event: SubmitEvent) {
    event.preventDefault();
    setLoading(true);
    setError(null);
    try {
      await login(username(), password());
      await props.onAuthenticated();
    } catch (cause) {
      setError(errorMessage(cause));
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
          <Show when={error()}>
            <div class="inline-error" role="alert">
              <Icon name="alert" size={16} /> {error()}
            </div>
          </Show>
          <button class="primary wide" type="submit" disabled={loading() || !username() || !password()}>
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
