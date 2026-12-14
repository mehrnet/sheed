import { createEffect, createSignal, on, onCleanup, Show } from "solid-js";
import { connectionStatus, loadingIndicator } from "../network";
import { t } from "../i18n";
import { Icon } from "./Icon";

type BarPhase = "" | "running" | "finishing" | "filled" | "filled holding";

// Mirrors the gateway top loading bar: one steady segment loops while any
// tracked request is in flight, then a quicker final pass settles into a full
// bar that holds for a beat and fades out.
const FINISH_COALESCE_MS = 300;
const HOLD_MS = 200;

export function ConnectionStatus() {
  const [phase, setPhase] = createSignal<BarPhase>("");
  let coalesceTimer: number | null = null;
  let holdTimer: number | null = null;

  function clearTimers() {
    if (coalesceTimer !== null) {
      window.clearTimeout(coalesceTimer);
      coalesceTimer = null;
    }
    if (holdTimer !== null) {
      window.clearTimeout(holdTimer);
      holdTimer = null;
    }
  }

  createEffect(
    on(
      loadingIndicator,
      (loading) => {
        if (connectionStatus() !== "online") return;
        if (loading) {
          clearTimers();
          setPhase("running");
          return;
        }
        if (phase() !== "running") return;
        if (coalesceTimer !== null) window.clearTimeout(coalesceTimer);
        coalesceTimer = window.setTimeout(() => {
          coalesceTimer = null;
          setPhase("finishing");
        }, FINISH_COALESCE_MS);
      },
      { defer: true },
    ),
  );

  createEffect(
    on(
      connectionStatus,
      (current) => {
        if (current === "online") return;
        clearTimers();
        setPhase("");
      },
    ),
  );

  function onSegmentAnimationEnd() {
    if (phase() !== "finishing") return;
    setPhase("filled holding");
    if (holdTimer !== null) window.clearTimeout(holdTimer);
    holdTimer = window.setTimeout(() => {
      holdTimer = null;
      setPhase("filled");
    }, HOLD_MS);
  }

  function onBarTransitionEnd(event: TransitionEvent) {
    if (event.propertyName !== "opacity" || phase() !== "filled") return;
    setPhase("");
  }

  onCleanup(clearTimers);

  return (
    <>
      <Show when={connectionStatus() === "online"}>
        <div
          id="top-loading-bar"
          class={phase()}
          aria-hidden="true"
          onTransitionEnd={onBarTransitionEnd}
        >
          <div class="seg" onAnimationEnd={onSegmentAnimationEnd} />
        </div>
      </Show>

      <Show when={connectionStatus() !== "online"}>
        <div
          class={`connection-line ${connectionStatus()}`}
          role="status"
          aria-live="polite"
        >
          <Icon
            name={connectionStatus() === "offline" ? "wifi-off" : "wifi"}
            size={14}
          />
          <span>
            {connectionStatus() === "offline"
              ? t("connection.youAreOffline")
              : t("connection.backOnline")}
          </span>
        </div>
      </Show>
    </>
  );
}
