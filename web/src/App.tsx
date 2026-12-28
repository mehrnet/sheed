import { createEffect, createSignal, For, on, onCleanup, onMount, Show, Switch, Match } from "solid-js";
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

  function acceptEvent() {
    setRefreshTick((value) => value + 1);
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
    onCleanup(() => client.stop());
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
  // Keep visited pages mounted and just hide them. Switching back then shows
  // the already-loaded content immediately instead of remounting the page and
  // flashing its skeleton again.
  const [visited, setVisited] = createSignal<string[]>([routeKey()]);
  createEffect(() => {
    const key = routeKey();
    setVisited((current) => (current.includes(key) ? current : [...current, key]));
  });
  createEffect(
    on(
      view,
      (current) => {
        // Drop the mounted page set on logout so the next login starts from a
        // single page instead of reviving every previously visited tab.
        if (current !== "app") setVisited([]);
      },
      { defer: true },
    ),
  );
  const mountedKeys = () => {
    const current = routeKey();
    const list = visited();
    return list.includes(current) ? list : [...list, current];
  };

  function renderRoutePage(key: string, current: Manifest) {
    switch (key) {
      case "overview":
        return <Overview refresh={refreshTick()} manifest={current} />;
      case "subscriptions":
        return <Subscriptions refresh={refreshTick()} manifest={current} />;
      case "subscription":
        return <SubscriptionSettings refresh={refreshTick()} manifest={current} />;
      case "api_keys":
        return <ApiKeys refresh={refreshTick()} manifest={current} />;
      case "nodes":
        return <Nodes manifest={current} refresh={refreshTick()} />;
      case "inbounds":
        return <Inbounds manifest={current} refresh={refreshTick()} />;
      case "outbounds":
        return (
          <Outbounds manifest={current} refresh={refreshTick()} focus={routeId()} />
        );
      case "access_groups":
        return (
          <AccessGroups manifest={current} refresh={refreshTick()} focus={routeId()} />
        );
      case "provisioning_templates":
        return (
          <ProvisioningTemplates manifest={current} refresh={refreshTick()} focus={routeId()} />
        );
      case "vouchers":
        return <Vouchers manifest={current} />;
      case "fleet":
        return <Fleet />;
      case "routing":
        return <Routing refresh={refreshTick()} />;
      case "logs":
        return <Logs manifest={current} refresh={refreshTick()} active={key === routeKey()} />;
      case "panel":
        return <Admins manifest={current} refresh={refreshTick()} />;
      case "__not-found":
        return <NotFound />;
      default:
        return <NotFound />;
    }
  }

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
              <For each={mountedKeys()}>
                {(key) => (
                  <div class="route-page" hidden={key !== routeKey()}>
                    {renderRoutePage(key, loaded())}
                  </div>
                )}
              </For>
            </Shell>
          )}
        </Match>
      </Switch>

      <ToastHost />
    </div>
  );
}

