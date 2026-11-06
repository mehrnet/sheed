import { ApiError, eventTicket, pollEvents, wsUrl } from "./api";
import type { ApiEvent } from "./types";

export type RealtimeMode = "connecting" | "live" | "polling" | "offline";

interface Handlers {
  onEvent: (event: ApiEvent) => void;
  onStatus: (mode: RealtimeMode) => void;
  onAuthError: () => void;
}

const STABLE_AFTER_MS = 12_000;
const STABLE_CONNECTIONS_TO_RESTORE = 3;

/**
 * WebSocket-first invalidation transport.
 *
 * WebSocket is the default. If it fails, long-polling takes over while
 * background WebSocket probes run with backoff. Three probes that stay open
 * long enough switch the main transport back to WebSocket.
 */
export class RealtimeClient {
  private cursor = 0;
  private stopped = true;
  private mode: "ws" | "poll" = "ws";
  private socket: WebSocket | null = null;
  private pollController: AbortController | null = null;
  private probeTimer: number | null = null;
  private stableTimer: number | null = null;
  private stableCount = 0;
  private backoff = 1_000;
  private ticket: string | null = null;
  private ticketAt = 0;
  private handlers: Handlers;

  constructor(handlers: Handlers) {
    this.handlers = handlers;
  }

  start() {
    if (!this.stopped) return;
    this.stopped = false;
    this.mode = "ws";
    this.stableCount = 0;
    void this.openSocket();
  }

  stop() {
    if (this.stopped) return;
    this.stopped = true;
    this.closeSocket();
    this.stopPolling();
    this.clearProbe();
    this.clearStable();
    this.handlers.onStatus("offline");
  }

  private setMode(mode: RealtimeMode) {
    if (!this.stopped) this.handlers.onStatus(mode);
  }

  private async getTicket(force = false): Promise<string> {
    if (!force && this.ticket && Date.now() - this.ticketAt < 45_000) return this.ticket;
    const response = await eventTicket();
    this.ticket = response.ticket;
    this.ticketAt = Date.now();
    return response.ticket;
  }

  private async openSocket() {
    if (this.stopped) return;
    this.setMode("connecting");
    let ticket: string;
    try {
      ticket = await this.getTicket();
    } catch (error) {
      this.handleAuth(error);
      this.fallback();
      return;
    }
    if (this.stopped) return;

    let socket: WebSocket;
    try {
      socket = new WebSocket(wsUrl(ticket, this.cursor));
    } catch (error) {
      this.handleAuth(error);
      this.fallback();
      return;
    }
    this.socket = socket;
    this.clearStable();

    socket.onopen = () => {
      this.backoff = 1_000;
      this.setMode("live");
      this.stableTimer = window.setTimeout(() => {
        this.stableTimer = null;
        if (this.stopped) return;
        this.stableCount += 1;
        if (this.mode === "poll" && this.stableCount >= STABLE_CONNECTIONS_TO_RESTORE) {
          this.switchToSocket();
        }
      }, STABLE_AFTER_MS);
    };

    socket.onmessage = (event) => this.receive(event.data);
    socket.onerror = () => {
      // onclose carries the actual transition.
    };
    socket.onclose = () => {
      this.clearStable();
      if (this.socket === socket) this.socket = null;
      if (this.stopped) return;
      this.fallback();
    };
  }

  private fallback() {
    if (this.stopped || this.mode === "poll") return;
    this.mode = "poll";
    this.stableCount = 0;
    this.setMode("polling");
    this.closeSocket();
    this.startPolling();
    this.scheduleProbe(20_000);
  }

  private startPolling() {
    if (this.pollController || this.stopped) return;
    const controller = new AbortController();
    this.pollController = controller;

    void (async () => {
      while (!this.stopped && this.mode === "poll" && !controller.signal.aborted) {
        try {
          const ticket = await this.getTicket();
          const batch = await pollEvents(ticket, this.cursor, controller.signal);
          this.backoff = 1_000;
          this.setMode("polling");
          for (const event of batch.events) this.receiveEvent(event);
          this.cursor = Math.max(this.cursor, batch.cursor);
        } catch (error) {
          if (this.stopped || controller.signal.aborted) break;
          if (error instanceof ApiError && error.status === 401) {
            this.handleAuth(error);
            this.stop();
            return;
          }
          this.setMode("offline");
          this.ticket = null;
          await sleep(this.backoff);
          this.backoff = Math.min(this.backoff * 2, 30_000);
        }
      }
      if (this.pollController === controller) this.pollController = null;
    })();
  }

  private stopPolling() {
    this.pollController?.abort();
    this.pollController = null;
  }

  private scheduleProbe(delay: number) {
    if (this.stopped || this.mode !== "poll") return;
    this.clearProbe();
    this.probeTimer = window.setTimeout(() => void this.probe(), delay);
  }

  private async probe() {
    this.probeTimer = null;
    if (this.stopped || this.mode !== "poll") return;

    let opened = false;
    let socket: WebSocket;
    try {
      const ticket = await this.getTicket();
      socket = new WebSocket(wsUrl(ticket, this.cursor));
    } catch (error) {
      this.handleAuth(error);
      this.retryProbe();
      return;
    }

    let timer: number | null = null;
    socket.onopen = () => {
      timer = window.setTimeout(() => {
        opened = true;
        this.stableCount += 1;
        this.backoff = 1_000;
        socket.close();
        if (this.stableCount >= STABLE_CONNECTIONS_TO_RESTORE && this.mode === "poll") {
          this.switchToSocket();
        } else {
          this.scheduleProbe(30_000);
        }
      }, STABLE_AFTER_MS);
    };
    socket.onmessage = (event) => this.receive(event.data);
    socket.onerror = () => {
      // onclose handles the retry.
    };
    socket.onclose = () => {
      if (timer !== null) window.clearTimeout(timer);
      if (!opened && !this.stopped && this.mode === "poll") {
        this.stableCount = 0;
        this.retryProbe();
      }
    };
  }

  private retryProbe() {
    if (this.stopped || this.mode !== "poll") return;
    this.scheduleProbe(this.backoff);
    this.backoff = Math.min(this.backoff * 2, 60_000);
  }

  private switchToSocket() {
    this.mode = "ws";
    this.stableCount = 0;
    this.stopPolling();
    this.clearProbe();
    void this.openSocket();
  }

  private receive(raw: string) {
    let event: ApiEvent;
    try {
      event = JSON.parse(raw) as ApiEvent;
    } catch {
      return;
    }
    this.receiveEvent(event);
  }

  private receiveEvent(event: ApiEvent) {
    if (event.kind === "resync") {
      this.cursor = Math.max(this.cursor, event.id);
      this.handlers.onEvent(event);
      return;
    }
    if (typeof event.id !== "number" || event.id <= this.cursor) return;
    this.cursor = event.id;
    this.handlers.onEvent(event);
  }

  private handleAuth(error: unknown) {
    if (error instanceof ApiError && error.status === 401) {
      this.handlers.onAuthError();
    }
  }

  private clearStable() {
    if (this.stableTimer !== null) {
      window.clearTimeout(this.stableTimer);
      this.stableTimer = null;
    }
  }

  private clearProbe() {
    if (this.probeTimer !== null) {
      window.clearTimeout(this.probeTimer);
      this.probeTimer = null;
    }
  }

  private closeSocket() {
    const socket = this.socket;
    this.socket = null;
    if (socket) {
      socket.onclose = null;
      socket.close();
    }
  }
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => window.setTimeout(resolve, ms));
}
