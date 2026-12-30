import { createEffect, createSignal, Match, onCleanup, onMount, Show, Switch } from "solid-js";
import { ApiError, errorMessage, fetchPrincipal, getToken, setToken, setupStatus } from "./api";
import { initRouter, matchRoute, path } from "./router";
import { RealtimeClient } from "./realtime";
import { connectionStatus, initNetworkMonitoring } from "./network";
import type { Manifest } from "./types";
import { Shell } from "./components/Shell";
import { ConnectionStatus } from "./components/ConnectionStatus";
import { Icon } from "./components/Icon";
import { IconSprite } from "./components/IconSprite";
import { BrandMark } from "./components/BrandMark";
import { Overview } from "./pages/Overview";
import { Subscriptions } from "./pages/Subscriptions";
import { ApiKeys } from "./pages/ApiKeys";
import { SubscriptionSettings } from "./pages/SubscriptionSettings";
import { Nodes } from "./pages/Nodes";
import { Fleet } from "./pages/Fleet";
import { Inbounds } from "./pages/Inbounds";
import { Outbounds } from "./pages/Outbounds";
import { AccessGroups } from "./pages/AccessGroups";
import { ProvisioningTemplates } from "./pages/ProvisioningTemplates";
import { Routing } from "./pages/Routing";
import { Vouchers } from "./pages/Vouchers";
import { Logs } from "./pages/Logs";
import { NotFound } from "./pages/Category";
import { Admins } from "./pages/Admins";
import { curatedManifest } from "./curated";
import { Login } from "./pages/Login";
import { NoOwner } from "./pages/NoOwner";
import { t, tOr } from "./i18n";
import { ToastHost } from "./toast";

type View = "boot" | "no-owner" | "login" | "app" | "fatal";

export default function App() {
  const [view, setView] = createSignal<View>("boot");
  const [manifest, setManifest] = createSignal<Manifest | null>(null);
  const [bootError, setBootError] = createSignal<string | null>(null);
  const [refreshTick, setRefreshTick] = createSignal(0);

  async function loadManifest() {
    const principal = await fetchPrincipal();
    setManifest(curatedManifest(principal));
    setView("app");
  }

  function logout() {
    setToken(null);
    setManifest(null);
    setView("login");
  }

  let refreshTimer: number | undefined;
  function acceptEvent() {
    if (refreshTimer !== undefined) return;
    refreshTimer = window.setTimeout(() => {
      refreshTimer = undefined;
      setRefreshTick((value) => value + 1);
    }, 150);
  }

  onMount(() => {
    initNetworkMonitoring();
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
      onStatus: () => {},
      onAuthError: logout,
    });
    client.start();
    onCleanup(() => {
      client.stop();
      if (refreshTimer !== undefined) {
        window.clearTimeout(refreshTimer);
        refreshTimer = undefined;
      }
    });
  });

  const route = () => matchRoute(path());
  const routeId = () => {
    const current = route();
    return current.name === "category" ? (current.params.id ?? "") : "";
  };
  const routeKey = () => {
    const current = route();
    if (current.name === "not-found") return "__not-found";
    return current.name === "category" ? current.params.category : current.name;
  };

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
    <div
      class="app-frame"
      classList={{ "connection-line-open": connectionStatus() !== "online" }}
    >
      <IconSprite />
      <ConnectionStatus />
      <Switch>
        <Match when={view() === "boot"}>
          <div class="boot-screen">
            <div class="brand large">
              <BrandMark size={24} class="brand-mark" />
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
                <BrandMark size={24} class="brand-mark" />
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
              title={title()}
              onLogout={logout}
              refresh={refreshTick()}
            >
              <div class="route-page">
                <RoutePage
                  routeKey={routeKey()}
                  routeId={routeId()}
                  manifest={loaded()}
                  refresh={refreshTick()}
                />
              </div>
            </Shell>
          )}
        </Match>
      </Switch>

      <ToastHost />
    </div>
  );
}

function RoutePage(props: {
  routeKey: string;
  routeId: string;
  manifest: Manifest;
  refresh: number;
}) {
  return (
    <Switch fallback={<NotFound />}>
      <Match when={props.routeKey === "overview"}>
        <Overview refresh={props.refresh} manifest={props.manifest} />
      </Match>
      <Match when={props.routeKey === "subscriptions"}>
        <Subscriptions refresh={props.refresh} manifest={props.manifest} />
      </Match>
      <Match when={props.routeKey === "subscription"}>
        <SubscriptionSettings refresh={props.refresh} manifest={props.manifest} />
      </Match>
      <Match when={props.routeKey === "api_keys"}>
        <ApiKeys refresh={props.refresh} manifest={props.manifest} />
      </Match>
      <Match when={props.routeKey === "nodes"}>
        <Nodes manifest={props.manifest} refresh={props.refresh} />
      </Match>
      <Match when={props.routeKey === "inbounds"}>
        <Inbounds manifest={props.manifest} refresh={props.refresh} />
      </Match>
      <Match when={props.routeKey === "outbounds"}>
        <Outbounds manifest={props.manifest} refresh={props.refresh} focus={props.routeId} />
      </Match>
      <Match when={props.routeKey === "access_groups"}>
        <AccessGroups manifest={props.manifest} refresh={props.refresh} focus={props.routeId} />
      </Match>
      <Match when={props.routeKey === "provisioning_templates"}>
        <ProvisioningTemplates
          manifest={props.manifest}
          refresh={props.refresh}
          focus={props.routeId}
        />
      </Match>
      <Match when={props.routeKey === "vouchers"}>
        <Vouchers manifest={props.manifest} />
      </Match>
      <Match when={props.routeKey === "fleet"}>
        <Fleet />
      </Match>
      <Match when={props.routeKey === "routing"}>
        <Routing refresh={props.refresh} />
      </Match>
      <Match when={props.routeKey === "logs"}>
        <Logs manifest={props.manifest} refresh={props.refresh} />
      </Match>
      <Match when={props.routeKey === "panel"}>
        <Admins manifest={props.manifest} refresh={props.refresh} />
      </Match>
    </Switch>
  );
}
