import { createSignal } from "solid-js";

let nextId = 1;

export function newModalId(prefix: string): string {
  return `${prefix}-${nextId++}`;
}

const [stack, setStack] = createSignal<string[]>([]);

export function registerModal(id: string): () => void {
  setStack((current) => [...current, id]);
  document.body.classList.add("modal-open");
  return () => {
    setStack((current) => {
      const next = current.filter((entry) => entry !== id);
      if (next.length === 0) document.body.classList.remove("modal-open");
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
