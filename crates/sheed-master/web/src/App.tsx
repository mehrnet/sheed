import { createEffect, createSignal, onCleanup, onMount, Show, Switch, Match } from "solid-js";
import { ApiError, errorMessage, fetchManifest, getToken, setToken, setupStatus } from "./api";
import { initRouter, matchRoute, path } from "./router";
import { RealtimeClient, type RealtimeMode } from "./realtime";
import type { Manifest } from "./types";
import { Shell } from "./components/Shell";
import { Icon } from "./components/Icon";
import { Overview } from "./pages/Overview";
import { Subscriptions } from "./pages/Subscriptions";
import { Nodes } from "./pages/Nodes";
import { Routing } from "./pages/Routing";
import { Vouchers } from "./pages/Vouchers";
import { Access } from "./pages/Access";
import { Logs } from "./pages/Logs";
import { Alerts } from "./pages/Alerts";
import { Category, NotFound } from "./pages/Category";
import { Login } from "./pages/Login";
import { NoOwner } from "./pages/NoOwner";
import { t, tOr } from "./i18n";
import { ToastHost } from "./toast";

type View = "boot" | "no-owner" | "login" | "app" | "fatal";

export default function App() {
  const [view, setView] = createSignal<View>("boot");
  const [manifest, setManifest] = createSignal<Manifest | null>(null);
  const [bootError, setBootError] = createSignal<string | null>(null);
  const [mode, setMode] = createSignal<RealtimeMode>("connecting");
  const [refreshTick, setRefreshTick] = createSignal(0);

  async function loadManifest() {
    const loaded = await fetchManifest();
    setManifest(loaded);
    setView("app");
  }

  function logout() {
    setToken(null);
    setManifest(null);
    setView("login");
  }

  function acceptEvent() {
    setRefreshTick((value) => value + 1);
  }

  onMount(() => {
    const stopRouter = initRouter();
    onCleanup(stopRouter);
    void (async () => {
      try {
        const setup = await setupStatus();
        if (setup.needs_setup) {
          setView("no-owner");
          return;
        }
        if (!getToken()) {
          setView("login");
          return;
        }
        try {
          await loadManifest();
        } catch (cause) {
          if (cause instanceof ApiError && cause.status === 401) {
            setToken(null);
            setView("login");
            return;
          }
          setBootError(errorMessage(cause));
          setView("fatal");
        }
      } catch (cause) {
        setBootError(errorMessage(cause));
        setView("fatal");
      }
    })();
  });

  createEffect(() => {
    if (view() !== "app" || !manifest()) return;
    const client = new RealtimeClient({
      onEvent: acceptEvent,
      onStatus: setMode,
      onAuthError: logout,
    });
    client.start();
    onCleanup(() => client.stop());
  });

  const route = () => matchRoute(path());
  const title = () => {
    const current = route();
    if (current.name === "overview") return t("nav.overview");
    if (current.name === "category") {
      const item = manifest()?.navigation.find((candidate) => candidate.id === current.params.category);
      return item ? tOr(`nav.${item.id}`, item.label) : t("app.notFound");
    }
    return t("app.notFound");
  };

  return (
    <>
      <Switch>
        <Match when={view() === "boot"}>
          <div class="boot-screen">
            <div class="brand large">
              <span class="brand-mark"><Icon name="shield" size={24} /></span>
              <span class="brand-name">sheed</span>
            </div>
            <div class="spinner large" />
          </div>
        </Match>

        <Match when={view() === "no-owner"}>
          <NoOwner />
        </Match>

        <Match when={view() === "login"}>
          <Login onAuthenticated={loadManifest} />
        </Match>

        <Match when={view() === "fatal"}>
          <div class="auth-wrap">
            <div class="auth-card">
              <div class="brand large">
                <span class="brand-mark"><Icon name="shield" size={24} /></span>
                <span class="brand-name">sheed</span>
              </div>
              <h1>{t("auth.cannotReach")}</h1>
              <p class="muted">{bootError()}</p>
              <button class="primary" onClick={() => window.location.reload()}>
                <Icon name="refresh" size={16} /> {t("common.retry")}
              </button>
            </div>
          </div>
        </Match>

        <Match when={view() === "app" && manifest()}>
          {(loaded) => (
            <Shell
              manifest={loaded()}
              mode={mode()}
              title={title()}
              subtitle={t(`role.${loaded().principal.role}`)}
              onLogout={logout}
            >
              <Switch fallback={<NotFound />}>
                <Match when={route().name === "overview"}>
                  <Overview refresh={refreshTick()} />
                </Match>
                <Match when={route().name === "category" && route().params.category === "subscriptions"}>
                  <Subscriptions refresh={refreshTick()} manifest={loaded()} />
                </Match>
                <Match when={route().name === "category" && route().params.category === "nodes"}>
                  <Nodes manifest={loaded()} refresh={refreshTick()} />
                </Match>
                <Match when={route().name === "category" && route().params.category === "vouchers"}>
                  <Vouchers manifest={loaded()} />
                </Match>
                <Match when={route().name === "category" && route().params.category === "access"}>
                  <Access manifest={loaded()} />
                </Match>
                <Match when={route().name === "category" && route().params.category === "routing"}>
                  <Routing refresh={refreshTick()} />
                </Match>
                <Match when={route().name === "category" && route().params.category === "logs"}>
                  <Logs manifest={loaded()} refresh={refreshTick()} />
                </Match>
                <Match when={route().name === "category" && route().params.category === "alerts"}>
                  <Alerts manifest={loaded()} refresh={refreshTick()} />
                </Match>
                <Match when={route().name === "category"}>
                  <Category category={route().params.category} manifest={loaded()} />
                </Match>
              </Switch>
            </Shell>
          )}
        </Match>
      </Switch>

      <ToastHost />
    </>
  );
}

