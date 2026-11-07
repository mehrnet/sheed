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
  name: "overview" | "category" | "not-found";
  params: Record<string, string>;
}

export function matchRoute(value: string): Route {
  const parts = value.split("/").filter(Boolean);
  if (parts.length === 0) return { name: "overview", params: {} };
  if (parts.length === 1) {
    return { name: "category", params: { category: parts[0] } };
  }
  return { name: "not-found", params: {} };
}
