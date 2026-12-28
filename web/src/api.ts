import type { Principal, SubscriptionPage, SubscriptionSummary } from "./types";
import { beginRequest, endRequest } from "./network";

const TOKEN_KEY = "sheed_token";

export class ApiError extends Error {
  readonly status: number;
  readonly code?: string;

  constructor(message: string, status: number, code?: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
  }
}

export function getToken(): string | null {
  return localStorage.getItem(TOKEN_KEY);
}

export function setToken(token: string | null) {
  if (token) localStorage.setItem(TOKEN_KEY, token);
  else localStorage.removeItem(TOKEN_KEY);
}

async function request<T>(
  path: string,
  options: RequestInit = {},
  authenticated = true,
): Promise<T> {
  const headers = new Headers(options.headers ?? {});
  headers.set("Content-Type", "application/json");
  headers.set("X-Sheed-Client", "web");
  headers.set("X-Sheed-Client-Version", "0.1.0");
  const token = getToken();
  if (authenticated && token) headers.set("Authorization", `Bearer ${token}`);

  beginRequest();
  let reachable: boolean | null = false;
  try {
    let response: Response;
    try {
      response = await fetch(path, { ...options, headers });
      reachable = true;
    } catch (error) {
      if (error instanceof DOMException && error.name === "AbortError") reachable = null;
      throw new ApiError(
        error instanceof Error && error.message ? `network error: ${error.message}` : "network error",
        0,
      );
    }

    let body: unknown = null;
    const text = await response.text();
    if (text) {
      try {
        body = JSON.parse(text);
      } catch {
        body = text;
      }
    }

    if (!response.ok) {
      const envelope = body as { error?: { code?: string; message?: string } } | null;
      const message = envelope?.error?.message ?? `HTTP ${response.status}`;
      if (response.status === 401 && authenticated) setToken(null);
      throw new ApiError(message, response.status, envelope?.error?.code);
    }
    return body as T;
  } finally {
    endRequest(reachable);
  }
}

export async function setupStatus(): Promise<{ needs_setup: boolean }> {
  return request("/api/v1/setup", {}, false);
}

export async function login(
  username: string,
  password: string,
  totpCode?: string,
): Promise<{ token: string; principal: { username: string; role: string } }> {
  const response = await request<{
    token: string;
    principal: { username: string; role: string };
  }>("/api/v1/auth/login", {
    method: "POST",
    body: JSON.stringify({ username, password, totp_code: totpCode || null }),
  }, false);
  setToken(response.token);
  return response;
}

export async function fetchPrincipal(): Promise<Principal> {
  return request("/api/v1/me");
}

export async function runAction<T = unknown>(id: string, input: Record<string, unknown>): Promise<T> {
  return request(`/api/v1/actions/${encodeURIComponent(id)}`, {
    method: "POST",
    body: JSON.stringify(input),
  });
}

export async function previewAction<T = import("./types").PreviewResult>(
  id: string,
  input: Record<string, unknown>,
): Promise<T> {
  return request(`/api/v1/actions/${encodeURIComponent(id)}/preview`, {
    method: "POST",
    body: JSON.stringify(input),
  });
}

export async function eventTicket(): Promise<{ ticket: string; expires_in: number }> {
  return request("/api/v1/events/ticket", { method: "POST", body: "{}" });
}

export async function pollEvents(
  ticket: string,
  since: number,
  signal?: AbortSignal,
): Promise<{ events: import("./types").ApiEvent[]; cursor: number }> {
  return request(
    `/api/v1/events/poll?ticket=${encodeURIComponent(ticket)}&since=${since}`,
    { signal },
    false,
  );
}

export async function listSubscriptions(
  query: string,
  cursor: string | null,
  limit = 50,
): Promise<SubscriptionPage> {
  return runAction<SubscriptionPage>("subscriptions.list", {
    query,
    limit,
    ...(cursor ? { cursor } : {}),
  });
}

export async function getSubscription(id: number): Promise<{
  subscription_id: number;
  user_id: number;
  name: string | null;
  billing_mode: import("./types").BillingMode;
  control_version: number;
  snapshot: import("./types").SubscriptionSnapshot;
  summary: SubscriptionSummary;
  access_group_id: string | null;
  subscription_url: string;
  inbound_ids: string[];
  outbound_ids: string[];
  assignments: string[];
  observations: import("./types").SubscriptionObservations;
}> {
  return runAction("subscriptions.get", { subscription_id: id });
}

export function errorMessage(error: unknown): string {
  if (error instanceof ApiError) {
    return error.code ? `${error.message} (${error.code})` : error.message;
  }
  if (error instanceof Error) return error.message;
  return String(error);
}

export function wsUrl(ticket: string, since: number): string {
  const protocol = window.location.protocol === "https:" ? "wss:" : "ws:";
  return `${protocol}//${window.location.host}/api/v1/events?ticket=${encodeURIComponent(ticket)}&since=${since}`;
}

export function liveMetricsUrl(ticket: string): string {
  const protocol = window.location.protocol === "https:" ? "wss:" : "ws:";
  return `${protocol}//${window.location.host}/api/v1/live/metrics/ws?ticket=${encodeURIComponent(ticket)}`;
}

export async function fetchLiveMetrics(): Promise<import("./types").LiveSnapshot> {
  return request("/api/v1/live/metrics");
}
