import { createSignal } from "solid-js";

const [path, setPath] = createSignal(window.location.pathname);

export { path };

export function navigate(to: string, replace = false, scroll = true) {
  if (to === window.location.pathname) return;
  if (replace) window.history.replaceState(null, "", to);
  else window.history.pushState(null, "", to);
  setPath(to);
  if (scroll) window.scrollTo(0, 0);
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

function decodeParts(value: string): string[] {
  return value
    .split("/")
    .filter(Boolean)
    .map((segment) => {
      try {
        return decodeURIComponent(segment);
      } catch {
        return segment;
      }
    });
}

export function pathParts(): string[] {
  return decodeParts(path());
}

export function buildPath(parts: Array<string | number | null | undefined>): string {
  return `/${parts
    .filter((part): part is string | number => part !== null && part !== undefined && part !== "")
    .map((part) => encodeURIComponent(String(part)))
    .join("/")}`;
}

export function matchRoute(value: string): Route {
  const parts = decodeParts(value);
  if (parts.length === 0) return { name: "overview", params: {} };
  const first = parts[0];
  const category =
    first === "users" || first === "subscriptions" ? "subscriptions" : first;
  // Users and logs own their nested paths for deep links such as
  // /users/edit/12 and /logs/level/error.
  if (parts.length === 1 || category === "subscriptions" || category === "logs") {
    return { name: "category", params: { category } };
  }
  // /outbounds/<id>, /access_groups/<id>, and /provisioning_templates/<id> open that row's editor.
  if ((category === "outbounds" || category === "access_groups" || category === "provisioning_templates") && parts[1]) {
    return { name: "category", params: { category, id: parts[1] } };
  }
  return { name: "not-found", params: {} };
}

export interface UsersRoute {
  query: string;
  cursor: string | null;
  editId: number | null;
}

export function readUsersRoute(value = path()): UsersRoute {
  const parts = decodeParts(value);
  if (parts[0] !== "users" && parts[0] !== "subscriptions") {
    return { query: "", cursor: null, editId: null };
  }
  if (parts[1] === "edit" && parts[2]) {
    const id = Number(parts[2]);
    return {
      query: "",
      cursor: null,
      editId: Number.isInteger(id) && id > 0 ? id : null,
    };
  }
  let query = "";
  let cursor: string | null = null;
  for (let index = 1; index < parts.length; index += 2) {
    const key = parts[index];
    const value = parts[index + 1];
    if (value === undefined) break;
    if (key === "search") query = value;
    else if (key === "page") cursor = value || null;
  }
  return { query, cursor, editId: null };
}

export function isUsersRoute(value = path()): boolean {
  return (
    value === "/users" ||
    value.startsWith("/users/") ||
    value === "/subscriptions" ||
    value.startsWith("/subscriptions/")
  );
}

export function isLogsRoute(value = path()): boolean {
  return value === "/logs" || value.startsWith("/logs/");
}

export function usersPath(options: {
  query?: string;
  cursor?: string | null;
  editId?: number | null;
}): string {
  if (options.editId) {
    return buildPath(["users", "edit", options.editId]);
  }
  const parts: Array<string> = ["users"];
  const query = options.query?.trim() ?? "";
  if (query) parts.push("search", query);
  if (options.cursor) parts.push("page", options.cursor);
  return buildPath(parts);
}

export interface LogsRoute {
  scope: string;
  source: string;
  levels: string[];
  query: string;
  fullText: boolean;
  sort: string;
  actor: string;
  since: string;
  until: string;
}

const DEFAULT_LOGS_ROUTE: LogsRoute = {
  scope: "hot",
  source: "all",
  levels: [],
  query: "",
  fullText: false,
  sort: "desc",
  actor: "",
  since: "",
  until: "",
};

export function readLogsRoute(value = path()): LogsRoute {
  const parts = decodeParts(value);
  if (parts[0] !== "logs") return { ...DEFAULT_LOGS_ROUTE };
  const route: LogsRoute = { ...DEFAULT_LOGS_ROUTE };
  for (let index = 1; index < parts.length; index += 2) {
    const key = parts[index];
    const value = parts[index + 1];
    if (value === undefined) break;
    if (key === "scope") route.scope = value;
    else if (key === "source") route.source = value;
    else if (key === "levels") {
      route.levels = value
        .split(",")
        .map((level) => level.trim())
        .filter(Boolean);
    } else if (key === "q") route.query = value;
    else if (key === "full") route.fullText = value === "1" || value === "true";
    else if (key === "sort") route.sort = value;
    else if (key === "actor") route.actor = value;
    else if (key === "since") route.since = value;
    else if (key === "until") route.until = value;
  }
  return route;
}

export function logsPath(route: LogsRoute): string {
  const parts: Array<string> = ["logs"];
  if (route.scope !== DEFAULT_LOGS_ROUTE.scope) parts.push("scope", route.scope);
  if (route.source !== DEFAULT_LOGS_ROUTE.source) parts.push("source", route.source);
  if (route.levels.length > 0) parts.push("levels", route.levels.join(","));
  if (route.query.trim()) parts.push("q", route.query.trim());
  if (route.fullText) parts.push("full", "1");
  if (route.sort !== DEFAULT_LOGS_ROUTE.sort) parts.push("sort", route.sort);
  if (route.actor.trim()) parts.push("actor", route.actor.trim());
  if (route.since.trim()) parts.push("since", route.since.trim());
  if (route.until.trim()) parts.push("until", route.until.trim());
  return buildPath(parts);
}
