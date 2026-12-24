import { createSignal, onCleanup, onMount, type Accessor, type Setter } from "solid-js";

type MenuItems = (dropdown: HTMLDivElement | undefined) => HTMLElement[];

export interface MenuController {
  open: Accessor<boolean>;
  setOpen: Setter<boolean>;
  openMenu: (last?: boolean) => void;
  closeMenu: (restore?: boolean) => void;
  onMenuKeyDown: (event: KeyboardEvent) => void;
  bindRoot: (element: HTMLDivElement) => void;
  bindTrigger: (element: HTMLButtonElement) => void;
  bindDropdown: (element: HTMLDivElement) => void;
}

/**
 * Shared keyboard navigation, focus restoration, and dismiss behavior for
 * header/dropdown menus.
 */
export function createMenu(itemsFor: MenuItems): MenuController {
  const [open, setOpen] = createSignal(false);
  let root: HTMLDivElement | undefined;
  let trigger: HTMLButtonElement | undefined;
  let dropdown: HTMLDivElement | undefined;

  function items(): HTMLElement[] {
    return itemsFor(dropdown);
  }

  function openMenu(last = false) {
    setOpen(true);
    window.requestAnimationFrame(() => {
      const list = items();
      (last ? list[list.length - 1] : list[0])?.focus();
    });
  }

  function closeMenu(restore = true) {
    setOpen(false);
    if (restore) trigger?.focus();
  }

  function onMenuKeyDown(event: KeyboardEvent) {
    if (event.key === "Escape") {
      event.preventDefault();
      closeMenu();
      return;
    }
    if (event.key === "Tab") {
      setOpen(false);
      return;
    }
    const list = items();
    if (list.length === 0) return;
    const active = document.activeElement as HTMLElement | null;
    const index = active ? list.indexOf(active) : -1;
    if (event.key === "ArrowDown") {
      event.preventDefault();
      list[(index + 1 + list.length) % list.length].focus();
    } else if (event.key === "ArrowUp") {
      event.preventDefault();
      list[(index - 1 + list.length) % list.length].focus();
    } else if (event.key === "Home") {
      event.preventDefault();
      list[0].focus();
    } else if (event.key === "End") {
      event.preventDefault();
      list[list.length - 1].focus();
    }
  }

  const onDocumentClick = (event: MouseEvent) => {
    if (open() && root && !root.contains(event.target as Node)) setOpen(false);
  };
  const onKeyDown = (event: KeyboardEvent) => {
    if (event.key === "Escape") setOpen(false);
  };

  onMount(() => {
    document.addEventListener("click", onDocumentClick);
    document.addEventListener("keydown", onKeyDown);
  });
  onCleanup(() => {
    document.removeEventListener("click", onDocumentClick);
    document.removeEventListener("keydown", onKeyDown);
  });

  return {
    open,
    setOpen,
    openMenu,
    closeMenu,
    onMenuKeyDown,
    bindRoot: (element: HTMLDivElement) => {
      root = element;
    },
    bindTrigger: (element: HTMLButtonElement) => {
      trigger = element;
    },
    bindDropdown: (element: HTMLDivElement) => {
      dropdown = element;
    },
  };
}
