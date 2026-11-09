import {
  createEffect,
  createSignal,
  For,
  on,
  onCleanup,
  onMount,
  Show,
  type JSX,
} from "solid-js";
import type { Manifest, NavItem } from "../types";
import { path, navigate } from "../router";
import { Icon } from "./Icon";
import { BrandMark } from "./BrandMark";
import { AccountMenu } from "./AccountMenu";
import { NotificationBell } from "./Notifications";
import { Menu } from "./Menu";
import { t, tOr } from "../i18n";

export function Shell(props: {
  manifest: Manifest;
  title: string;
  onLogout: () => void;
  refresh: number;
  children: JSX.Element;
}) {
  const navItems = () => [...props.manifest.navigation].sort((a, b) => a.order - b.order);
  const navPath = (item: NavItem) =>
    item.id === "overview" ? "/" : `/${item.id}`;
  const isActive = (item: NavItem) => {
    const current = path();
    if (item.id === "overview") return current === "/" || current === "/overview";
    if (item.id === "subscriptions") return current.startsWith("/subscriptions");
    return current === `/${item.id}` || current.startsWith(`/${item.id}/`);
  };

  let header: HTMLElement | undefined;
  let brand: HTMLButtonElement | undefined;
  let actions: HTMLDivElement | undefined;
  let page: HTMLDivElement | undefined;
  let headerFrame = 0;

  // Keep the nav centered in the viewport by reserving equal space for the
  // widest side (brand or actions). The nav then centers its items inside that
  // measured width.
  function layoutHeader() {
    if (!header || !brand || !actions) return;
    const style = getComputedStyle(header);
    const padLeft = Number.parseFloat(style.paddingLeft) || 0;
    const padRight = Number.parseFloat(style.paddingRight) || 0;
    const side = Math.max(
      brand.getBoundingClientRect().width,
      actions.getBoundingClientRect().width,
    );
    const available = Math.max(
      0,
      header.clientWidth - padLeft - padRight - 2 * (side + 16),
    );
    const rootSize =
      Number.parseFloat(getComputedStyle(document.documentElement).fontSize) || 16;
    header.style.setProperty("--header-nav-width", `${available / rootSize}rem`);
  }

  function scheduleHeader() {
    if (headerFrame) cancelAnimationFrame(headerFrame);
    headerFrame = requestAnimationFrame(() => {
      headerFrame = 0;
      layoutHeader();
    });
  }

  onMount(() => {
    const observer = new ResizeObserver(scheduleHeader);
    if (header) observer.observe(header);
    if (brand) observer.observe(brand);
    if (actions) observer.observe(actions);
    window.addEventListener("resize", scheduleHeader);
    if (document.fonts?.ready) void document.fonts.ready.then(scheduleHeader);
    scheduleHeader();
    onCleanup(() => {
      observer.disconnect();
      window.removeEventListener("resize", scheduleHeader);
      if (headerFrame) cancelAnimationFrame(headerFrame);
    });
  });

  createEffect(() => {
    document.title = `${props.title} · sheed`;
  });

  // The page wrapper stays mounted across routes, so restart its enter
  // animation on path changes. Rapid tab switching must not keep resetting
  // opacity to zero, though: while navigations keep arriving inside the
  // cooldown window, leave the page alone instead of replaying from scratch.
  // That makes a fast back-and-forth settle instantly rather than strobing.
  const PAGE_ENTER_COOLDOWN_MS = 500;
  let lastNavigationAt = 0;

  function replayPageEnter() {
    if (!page) return;
    const now = performance.now();
    const sinceLast = now - lastNavigationAt;
    lastNavigationAt = now;
    const animating = page.getAnimations().some((animation) => {
      const effect = animation.effect as KeyframeEffect | null;
      return (
        animation.playState === "running" &&
        effect !== null &&
        effect.target === page
      );
    });
    if (animating || sinceLast < PAGE_ENTER_COOLDOWN_MS) return;
    page.classList.remove("page-enter");
    void page.offsetWidth;
    page.classList.add("page-enter");
  }

  createEffect(
    on(
      path,
      () => replayPageEnter(),
      { defer: true },
    ),
  );

  return (
    <div class="app-shell">
      <header class="app-header" ref={header}>
        <button class="brand" ref={brand} onClick={() => navigate("/")} aria-label="sheed home">
          <BrandMark size={20} class="brand-mark" />
          <span class="brand-name">sheed</span>
        </button>

        <HeaderNav
          items={navItems()}
          isActive={isActive}
          onNavigate={(item) => navigate(navPath(item))}
        />

        <div class="header-actions" ref={actions}>
          <NotificationBell manifest={props.manifest} refresh={props.refresh} />
          <AccountMenu principal={props.manifest.principal} manifest={props.manifest} onLogout={props.onLogout} />
        </div>
      </header>

      <main class="app-main">
        <div class="page" ref={page}>{props.children}</div>
      </main>

      <nav class="bottom-nav" aria-label={t("common.primaryNav")}>
        <div class="bottom-nav-inner">
          <For each={navItems()}>
            {(item) => (
              <button
                class={`bottom-nav-item ${isActive(item) ? "active" : ""}`}
                onClick={() => navigate(navPath(item))}
                aria-current={isActive(item) ? "page" : undefined}
              >
                <Icon name={item.icon} size={20} />
                <span>{tOr(`nav.${item.id}`, item.label)}</span>
              </button>
            )}
          </For>
        </div>
      </nav>
    </div>
  );
}

function HeaderNav(props: {
  items: NavItem[];
  isActive: (item: NavItem) => boolean;
  onNavigate: (item: NavItem) => void;
}) {
  const [visibleCount, setVisibleCount] = createSignal(props.items.length);
  let container: HTMLDivElement | undefined;
  let measure: HTMLDivElement | undefined;
  let frame = 0;

  const visible = () => props.items.slice(0, visibleCount());
  const overflow = () => props.items.slice(visibleCount());
  const moreActive = () => overflow().some((item) => props.isActive(item));

  function measureNow() {
    if (!container || !measure) return;
    const total = props.items.length;
    if (total === 0) {
      setVisibleCount(0);
      return;
    }
    const available = container.clientWidth;
    if (available <= 0) {
      // Hidden at this breakpoint (mobile bottom nav takes over).
      setVisibleCount(total);
      return;
    }
    const children = Array.from(measure.children) as HTMLElement[];
    const widths = children.map((child) => child.getBoundingClientRect().width);
    const itemWidths = widths.slice(0, total);
    const moreWidth = widths[total] ?? 0;
    const style = getComputedStyle(measure);
    const gap = Number.parseFloat(style.columnGap || style.gap || "0") || 0;

    const fit = (limit: number) => {
      let count = 0;
      let used = 0;
      for (let index = 0; index < total; index += 1) {
        const next = used + (index === 0 ? 0 : gap) + itemWidths[index];
        if (next > limit) break;
        used = next;
        count = index + 1;
      }
      return count;
    };

    const withoutMore = fit(available);
    if (withoutMore === total) {
      setVisibleCount(total);
      return;
    }

    let count = fit(Math.max(0, available - moreWidth - gap));
    let remaining = total - count;
    if (remaining === 1) {
      // A "More" menu must never contain exactly one item.
      count = total >= 2 ? total - 2 : total;
      remaining = total - count;
    }
    setVisibleCount(remaining >= 2 ? count : total);
  }

  function schedule() {
    if (frame) cancelAnimationFrame(frame);
    frame = requestAnimationFrame(() => {
      frame = 0;
      measureNow();
    });
  }

  onMount(() => {
    const observer = new ResizeObserver(schedule);
    if (container) observer.observe(container);
    if (measure) observer.observe(measure);
    window.addEventListener("resize", schedule);
    if (document.fonts?.ready) void document.fonts.ready.then(schedule);
    schedule();
    onCleanup(() => {
      observer.disconnect();
      window.removeEventListener("resize", schedule);
      if (frame) cancelAnimationFrame(frame);
    });
  });

  createEffect(
    on(
      () => props.items.map((item) => item.id).join("|"),
      schedule,
      { defer: true },
    ),
  );

  return (
    <div class="header-nav-wrap">
      <nav class="header-nav" ref={container} aria-label={t("common.primaryNav")}>
        <For each={visible()}>
          {(item) => (
            <button
              class={`header-nav-item ${props.isActive(item) ? "active" : ""}`}
              onClick={() => props.onNavigate(item)}
              aria-current={props.isActive(item) ? "page" : undefined}
            >
              <Icon name={item.icon} size={17} />
              <span>{tOr(`nav.${item.id}`, item.label)}</span>
            </button>
          )}
        </For>
        <Show when={overflow().length >= 2}>
          <Menu
            label={t("common.more")}
            icon="more"
            title={t("common.more")}
            active={moreActive()}
          >
            <For each={overflow()}>
              {(item) => (
                <button
                  class={`menu-item header-nav-more-item ${props.isActive(item) ? "active" : ""}`}
                  onClick={() => props.onNavigate(item)}
                >
                  <Icon name={item.icon} size={15} />
                  <span>{tOr(`nav.${item.id}`, item.label)}</span>
                </button>
              )}
            </For>
          </Menu>
        </Show>
      </nav>
      <div class="header-nav-measure" ref={measure} aria-hidden="true">
        <For each={props.items}>
          {(item) => (
            <span class="header-nav-item">
              <Icon name={item.icon} size={17} />
              <span>{tOr(`nav.${item.id}`, item.label)}</span>
            </span>
          )}
        </For>
        <span class="header-nav-item">
          <Icon name="more" size={17} />
          <span>{t("common.more")}</span>
          <Icon name="chevron-down" size={14} />
        </span>
      </div>
    </div>
  );
}
