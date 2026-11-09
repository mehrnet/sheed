import { createSignal } from "solid-js";

export type ConnectionStatus = "online" | "offline" | "restored";

// A single failed request is normal (a deploy, a dropped keep-alive, a
// transient proxy hiccup). Only a short run of consecutive network failures
// means the browser has actually lost its connection.
const FAILURES_BEFORE_OFFLINE = 2;
const RESTORED_VISIBLE_MS = 4_000;
// Keep quick background refreshes from flashing the header line. Calls that
// finish inside this window never paint a loader at all.
const LOADER_SHOW_DELAY_MS = 120;

const [loading, setLoading] = createSignal(false);
const [status, setStatus] = createSignal<ConnectionStatus>("online");

export { loading as loadingIndicator, status as connectionStatus };

let inFlight = 0;
let failures = 0;
let showTimer: number | null = null;
let restoredTimer: number | null = null;
let probeInFlight = false;
let monitoring = false;

export function beginRequest() {
  inFlight += 1;
  if (inFlight !== 1) return;
  if (showTimer !== null) window.clearTimeout(showTimer);
  showTimer = window.setTimeout(() => {
    showTimer = null;
    setLoading(true);
  }, LOADER_SHOW_DELAY_MS);
}

export function endRequest(ok: boolean | null) {
  inFlight = Math.max(0, inFlight - 1);
  if (inFlight === 0) {
    if (showTimer !== null) {
      window.clearTimeout(showTimer);
      showTimer = null;
    }
    setLoading(false);
  }
  if (ok === true) noteSuccess();
  else if (ok === false) noteFailure();
}

export function noteSuccess() {
  failures = 0;
  if (status() === "offline") {
    setStatus("restored");
    scheduleRestoredReset();
  }
}

export function noteFailure() {
  failures += 1;
  if (failures < FAILURES_BEFORE_OFFLINE) return;
  showOffline();
}

function showOffline() {
  if (restoredTimer !== null) {
    window.clearTimeout(restoredTimer);
    restoredTimer = null;
  }
  setStatus("offline");
}

function scheduleRestoredReset() {
  if (restoredTimer !== null) window.clearTimeout(restoredTimer);
  restoredTimer = window.setTimeout(() => {
    restoredTimer = null;
    setStatus((current) => (current === "restored" ? "online" : current));
  }, RESTORED_VISIBLE_MS);
}

async function probe() {
  if (probeInFlight) return;
  probeInFlight = true;
  try {
    const response = await fetch("/healthz", {
      method: "GET",
      cache: "no-store",
      headers: { "X-Sheed-Client": "web" },
    });
    if (response.ok) noteSuccess();
  } catch {
    noteFailure();
  } finally {
    probeInFlight = false;
  }
}

function handleOffline() {
  failures = Math.max(failures, FAILURES_BEFORE_OFFLINE);
  showOffline();
}

function handleOnline() {
  // Being "online" only says the OS has a link again. Confirm the control
  // plane actually answers before clearing the offline line.
  void probe();
}

export function initNetworkMonitoring() {
  if (monitoring || typeof window === "undefined") return;
  monitoring = true;
  window.addEventListener("offline", handleOffline);
  window.addEventListener("online", handleOnline);
  if (typeof navigator !== "undefined" && !navigator.onLine) handleOffline();
}
