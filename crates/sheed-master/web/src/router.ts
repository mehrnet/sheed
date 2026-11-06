import { createSignal } from "solid-js";

const [path, setPath] = createSignal(window.location.pathname);

export { path };

export function navigate(to: string, replace = false) {
  if (to === window.location.pathname) return;
  if (replace) window.history.replaceState(null, "", to);
  else window.history.pushState(null, "", to);
  setPath(to);
  window.scrollTo({ top: 0, behavior: "smooth" });
}

export function initRouter() {
  const onPop = () => setPath(window.location.pathname);
  window.addEventListener("popstate", onPop);
  return () => window.removeEventListener("popstate", onPop);
}

export interface Route {
  name: "overview" | "subscriptions" | "subscription" | "category" | "action" | "not-found";
  params: Record<string, string>;
}

export function matchRoute(value: string): Route {
  const parts = value.split("/").filter(Boolean);
  if (parts.length === 0) return { name: "overview", params: {} };
  if (parts[0] === "subscriptions" && parts.length === 1) {
    return { name: "subscriptions", params: {} };
  }
  if (parts[0] === "subscriptions" && parts.length === 2) {
    return { name: "subscription", params: { id: parts[1] } };
  }
  if (parts[0] === "actions" && parts.length === 2) {
    return { name: "action", params: { id: parts[1] } };
  }
  if (parts.length === 1) {
    return { name: "category", params: { category: parts[0] } };
  }
  return { name: "not-found", params: {} };
}
