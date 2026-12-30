import { createEffect, createSignal, on, onCleanup, onMount } from "solid-js";
import { errorMessage } from "./api";
import type { ActionSpec, Manifest } from "./types";

export function findAction(manifest: Manifest, id: string): ActionSpec | undefined {
  return manifest.actions.find((action) => action.id === id);
}

export function createActionState(manifest: () => Manifest) {
  const [selectedAction, setSelectedAction] = createSignal<ActionSpec | null>(null);
  const [initial, setInitial] = createSignal<Record<string, unknown> | undefined>();

  function action(id: string) {
    return findAction(manifest(), id);
  }

  function open(spec: ActionSpec | undefined, values?: Record<string, unknown>) {
    if (!spec) return;
    setInitial(values);
    setSelectedAction(spec);
  }

  function close() {
    setSelectedAction(null);
  }

  return { selectedAction, initial, action, open, close };
}

export function createActionList<T>(options: {
  fetchItems: () => Promise<T[]>;
  key: (item: T) => string;
  refresh?: () => number;
}) {
  const [items, setItems] = createSignal<T[]>([]);
  const [loading, setLoading] = createSignal(true);
  const [error, setError] = createSignal<string | null>(null);
  let inFlight = false;
  let pending = false;
  let disposed = false;

  async function load() {
    if (disposed) return;
    if (inFlight) {
      pending = true;
      return;
    }
    inFlight = true;
    const showSkeleton = items().length === 0;
    if (showSkeleton) setLoading(true);
    setError(null);
    try {
      const next = await options.fetchItems();
      if (disposed) return;
      setItems((current) => {
        const byId = new Map(current.map((item) => [options.key(item), item]));
        return next.map((item) => byId.get(options.key(item)) ?? item);
      });
    } catch (cause) {
      if (disposed) return;
      setError(errorMessage(cause));
      if (items().length === 0) setItems([]);
    } finally {
      inFlight = false;
      if (!disposed) setLoading(false);
      if (pending && !disposed) {
        pending = false;
        void load();
      }
    }
  }

  onMount(() => void load());
  const refresh = options.refresh;
  if (refresh) {
    createEffect(
      on(
        refresh,
        () => void load(),
        { defer: true },
      ),
    );
  }

  onCleanup(() => {
    disposed = true;
    pending = false;
  });

  return { items, loading, error, setError, load };
}
