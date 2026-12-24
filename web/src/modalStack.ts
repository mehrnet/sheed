import { createSignal, onCleanup, onMount } from "solid-js";

let nextId = 1;

export function newModalId(prefix: string): string {
  return `${prefix}-${nextId++}`;
}

const [stack, setStack] = createSignal<string[]>([]);
let previousFocus: HTMLElement | null = null;
let trapInstalled = false;

const FOCUSABLE =
  'a[href], button:not([disabled]), input:not([disabled]):not([type="hidden"]), select:not([disabled]), textarea:not([disabled]), summary, [tabindex]:not([tabindex="-1"])';

function modalDepthOf(element: Element): number {
  for (const name of element.classList) {
    if (name.startsWith("modal-depth-")) {
      return Number(name.slice("modal-depth-".length)) || 0;
    }
  }
  return 0;
}

function topModal(): HTMLElement | null {
  const backdrops = [...document.querySelectorAll<HTMLElement>(".modal-backdrop")];
  if (backdrops.length === 0) return null;
  return backdrops.reduce((top, candidate) =>
    modalDepthOf(candidate) >= modalDepthOf(top) ? candidate : top,
  );
}

function focusableIn(root: HTMLElement): HTMLElement[] {
  return [...root.querySelectorAll<HTMLElement>(FOCUSABLE)].filter(
    (element) => element.getClientRects().length > 0,
  );
}

function focusTopModal() {
  window.requestAnimationFrame(() => {
    if (stack().length === 0) return;
    const root = topModal();
    if (!root || root.contains(document.activeElement)) return;
    const focusables = focusableIn(root);
    const preferred =
      focusables.find((element) =>
        element.matches('input:not([type="hidden"]), select, textarea'),
      ) ?? focusables[0];
    (preferred ?? root).focus();
  });
}

function installFocusTrap() {
  if (trapInstalled) return;
  trapInstalled = true;
  document.addEventListener("keydown", (event) => {
    if (event.key !== "Tab" || stack().length === 0) return;
    const root = topModal();
    if (!root) return;
    const focusables = focusableIn(root);
    if (focusables.length === 0) {
      event.preventDefault();
      return;
    }
    const first = focusables[0];
    const last = focusables[focusables.length - 1];
    const active = document.activeElement as HTMLElement | null;
    if (!active || !root.contains(active)) {
      event.preventDefault();
      (event.shiftKey ? last : first).focus();
      return;
    }
    if (event.shiftKey && active === first) {
      event.preventDefault();
      last.focus();
    } else if (!event.shiftKey && active === last) {
      event.preventDefault();
      first.focus();
    }
  });
}

export function registerModal(id: string): () => void {
  if (stack().length === 0) {
    previousFocus = document.activeElement as HTMLElement | null;
  }
  installFocusTrap();
  setStack((current) => [...current, id]);
  document.body.classList.add("modal-open");
  focusTopModal();
  return () => {
    setStack((current) => {
      const next = current.filter((entry) => entry !== id);
      if (next.length === 0) {
        document.body.classList.remove("modal-open");
        const restore = previousFocus;
        previousFocus = null;
        window.requestAnimationFrame(() => {
          if (restore?.isConnected) restore.focus();
        });
      } else {
        focusTopModal();
      }
      return next;
    });
  };
}

export function isTopModal(id: string): boolean {
  const current = stack();
  return current.length > 0 && current[current.length - 1] === id;
}

export function modalDepth(id: string): number {
  const index = stack().indexOf(id);
  return index < 0 ? 0 : index;
}

export interface ModalController {
  id: string;
  backdropClass: () => string;
  onBackdropClick: (event: MouseEvent) => void;
}

/** Register a modal with the shared focus trap and escape/dismiss handling. */
export function useModal(
  prefix: string,
  onClose: () => void,
  canClose: () => boolean = () => true,
): ModalController {
  const id = newModalId(prefix);
  onMount(() => {
    const unregister = registerModal(id);
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape" && canClose() && isTopModal(id)) onClose();
    };
    document.addEventListener("keydown", onKey);
    onCleanup(() => {
      document.removeEventListener("keydown", onKey);
      unregister();
    });
  });
  return {
    id,
    backdropClass: () =>
      `modal-backdrop action-backdrop modal-depth-${Math.min(modalDepth(id), 8)}`,
    onBackdropClick: (event: MouseEvent) => {
      if (event.target === event.currentTarget) onClose();
    },
  };
}
