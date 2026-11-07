import { createSignal } from "solid-js";

export type Direction = "ltr" | "rtl";
export const THEME_CODES = ["dark", "light", "midnight"] as const;
export type Theme = (typeof THEME_CODES)[number];
export const LOCALE_CODES = ["en", "fa"] as const;
export type LocaleCode = (typeof LOCALE_CODES)[number];

const THEME_KEY = "sheed_theme";
const LOCALE_KEY = "sheed_locale";

export interface LocaleDefinition {
  code: LocaleCode;
  name: string;
  nativeName: string;
  dir: Direction;
  icon: string;
  messages: Record<string, string>;
}

function flag(svg: string): string {
  return `data:image/svg+xml,${encodeURIComponent(svg)}`;
}

const US_FLAG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 16"><rect width="24" height="16" fill="#fff"/><g fill="#b22234"><rect width="24" height="1.23"/><rect y="2.46" width="24" height="1.23"/><rect y="4.92" width="24" height="1.23"/><rect y="7.38" width="24" height="1.23"/><rect y="9.84" width="24" height="1.23"/><rect y="12.30" width="24" height="1.23"/><rect y="14.76" width="24" height="1.23"/></g><rect width="10" height="8.61" fill="#3c3b6e"/></svg>`;
const IRAN_FLAG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 16"><rect width="24" height="16" fill="#fff"/><rect width="24" height="5.33" fill="#239f40"/><rect y="10.67" width="24" height="5.33" fill="#da0000"/></svg>`;

const en: Record<string, string> = {
  "nav.overview": "Overview",
  "nav.subscriptions": "Subscriptions",
  "nav.vouchers": "Vouchers",
  "nav.nodes": "Nodes",
  "nav.access": "Access",

  "common.actions": "Actions",
  "common.refresh": "Refresh",
  "common.retry": "Retry",
  "common.cancel": "Cancel",
  "common.confirm": "Confirm",
  "common.search": "Search",
  "common.total": "total",
  "common.previous": "Previous",
  "common.next": "Next",
  "common.page": "Page",
  "common.loading": "Loading",
  "common.result": "Result",
  "common.ok": "OK",
  "common.back": "Back",
  "common.open": "Open",
  "common.clearSearch": "Clear search",
  "common.required": "Required",
  "common.advancedFields": "Advanced fields",
  "common.choices": "Choices",
  "common.role": "Role",
  "common.language": "Language",
  "common.theme": "Theme",
  "common.appearance": "Appearance",
  "common.account": "Account",
  "common.signOut": "Sign out",
  "common.updated": "Updated",
  "common.packages": "packages",
  "time.secondsAgo": "{count}s ago",
  "time.minutesAgo": "{count}m ago",
  "time.hoursAgo": "{count}h ago",
  "time.daysAgo": "{count}d ago",
  "common.primaryNav": "Primary navigation",
  "common.moreActions": "More actions",
  "common.selectAllPage": "Select all on page",
  "subscriptions.create": "Create subscription",

  "connection.live": "Live",
  "connection.polling": "Polling",
  "connection.connecting": "Connecting",
  "connection.offline": "Offline",
  "danger.normal": "Normal",
  "danger.warning": "Warning",
  "danger.danger": "Danger",

  "theme.dark": "Dark",
  "theme.light": "Light",
  "theme.midnight": "Midnight",

  "role.owner": "Owner",
  "role.admin": "Admin",
  "role.viewer": "Viewer",

  "auth.welcomeBack": "Welcome back",
  "auth.subtitle": "Sign in to this panel instance.",
  "auth.username": "Username",
  "auth.password": "Password",
  "auth.signIn": "Sign in",
  "auth.signingIn": "Signing in…",
  "auth.ownerCli": "Owner creation is CLI-only by design.",
  "auth.noOwner": "No owner yet",
  "auth.noOwnerBody": "For security, owner creation is CLI-only. Run this on the panel host:",
  "auth.noOwnerApi": "The API never accepts an owner-creation request over HTTP.",
  "auth.cannotReach": "Cannot reach the panel",

  "overview.eyebrow": "Control plane",
  "overview.title": "Overview",
  "overview.subtitle": "Lifecycle, database reachability, and ledger size for this panel instance.",
  "overview.serving": "Serving",
  "overview.notReady": "Not ready",
  "overview.readiness": "Readiness",
  "overview.ready": "Ready",
  "overview.blocked": "Blocked",
  "overview.database": "Database",
  "overview.subscriptions": "Subscriptions",
  "overview.nodes": "Nodes",
  "overview.inThisInstance": "in this instance",
  "overview.registered": "registered",
  "overview.runtime": "Runtime",
  "overview.runtimeSubtitle": "Process and clock details.",
  "overview.lifecycle": "Lifecycle",
  "overview.started": "Started",
  "overview.uptime": "Uptime",
  "overview.serverTime": "Server time",
  "overview.jumpBack": "Jump back in",
  "overview.jumpBackSubtitle": "Each category is a nav item.",
  "overview.quickSubscriptionsBody": "Search, inspect, and credit subscriptions.",
  "overview.quickVouchersBody": "Redeem a muv token.",
  "overview.quickNodesBody": "Provision, revoke, and drain.",
  "overview.quickAccessBody": "Create API tokens.",
  "overview.loading": "Loading server status",
  "lifecycle.serving": "Serving",
  "lifecycle.draining": "Draining",
  "lifecycle.failed": "Failed",
  "lifecycle.starting": "Starting",
  "database.ok": "OK",
  "database.unreachable": "Unreachable",

  "subscriptions.eyebrow": "Ledger",
  "subscriptions.title": "Subscriptions",
  "subscriptions.subtitle": "Search by subscription id, page through the ledger, and open an exact snapshot.",
  "subscriptions.searchPlaceholder": "Search subscription id…",
  "subscriptions.loading": "Loading subscriptions",
  "subscriptions.emptyTitle": "No subscriptions yet",
  "subscriptions.emptySearchTitle": "No matching subscriptions",
  "subscriptions.emptyBody": "Create one from the Actions menu, then credit it.",
  "subscriptions.emptySearchBody": "Try a different id.",
  "subscriptions.colSubscription": "Subscription",
  "subscriptions.colBalance": "Balance",
  "subscriptions.colActivePackage": "Active package",
  "subscriptions.colRemaining": "Remaining",
  "subscriptions.colPackages": "Packages",
  "subscriptions.colLastEvent": "Last event",

  "subscription.back": "Subscriptions",
  "subscription.eyebrow": "Subscription",
  "subscription.title": "Subscription",
  "subscription.balance": "Balance",
  "subscription.balanceUnit": "centi units",
  "subscription.remaining": "Remaining",
  "subscription.remainingUnit": "packages",
  "subscription.controlVersion": "Control version",
  "subscription.monotonic": "monotonic",
  "subscription.lastEvent": "Last event",
  "subscription.ledgerTime": "ledger time",
  "subscription.snapshot": "Persisted snapshot",
  "subscription.snapshotSubtitle": "The exact engine state stored in Postgres.",
  "subscription.invalidId": "Invalid subscription id",
  "subscription.loading": "Loading subscription",

  "category.eyebrow": "Category",
  "category.actions": "actions",
  "category.blurbVouchers": "Redeem single-use muv tokens into subscriptions.",
  "category.blurbNodes": "Enroll, revoke, and drain data-plane nodes.",
  "category.blurbAccess": "Create bearer tokens for CLI and automation.",
  "category.blurbDefault": "Actions exposed by this panel instance.",
  "category.notFound": "Category not found",
  "category.notFoundBody": "There is no \"{category}\" category in this manifest.",

  "action.eyebrow": "Action",
  "action.failed": "Action failed",
  "action.noFields": "This action has no input fields.",
  "action.running": "Running…",
  "action.run": "Run action",
  "action.resultSubtitle": "The API response for this execution.",
  "action.mutation": "mutation",
  "action.readOnly": "read-only",
  "action.advanced": "Advanced fields",

  "common.close": "Close",
  "common.integer": "must be an integer",
  "common.invalidJson": "must be valid JSON",
  "common.invalidChoice": "has an invalid choice",
  "common.restore": "Restore",
  "launcher.subtitle": "Choose an operation. It opens in a modal on this page.",
  "nodes.eyebrow": "Infrastructure",
  "nodes.subtitle": "Data-plane nodes connected to this panel.",
  "nodes.colNode": "Node",
  "nodes.colStatus": "Status",
  "nodes.colLastSeen": "Last seen",
  "nodes.colCreated": "Created",
  "nodes.colFingerprint": "Certificate fingerprint",
  "nodes.active": "Active",
  "nodes.revoked": "Revoked",
  "nodes.loading": "Loading nodes",
  "nodes.emptyTitle": "No nodes yet",
  "nodes.emptyBody": "Provision a node to connect a data-plane instance to this panel.",
  "nodes.revoke": "Revoke",
  "nodes.restore": "Restore",
  "vouchers.eyebrow": "Billing",
  "vouchers.subtitle": "Redeem single-use muv tokens into subscriptions.",
  "vouchers.infoTitle": "Single-use by design",
  "vouchers.infoBody": "A voucher is bound to a provider and order. Once redeemed, replay is rejected atomically.",
  "vouchers.balanceTitle": "Balance and packages",
  "vouchers.balanceBody": "A voucher can bootstrap an account or top up an existing subscription.",
  "access.eyebrow": "Security",
  "access.subtitle": "Create bearer tokens for CLI and automation.",
  "access.infoTitle": "Bearer tokens",
  "access.infoBody": "Tokens authenticate the HTTP API. The raw value is shown once; only its SHA-256 hash is stored.",
  "access.hashingTitle": "Scoped and revocable",
  "access.hashingBody": "Tokens belong to a panel user and can be revoked in the database.",
  "category.noActions": "No actions in this category.",
  "category.actionsHint": "These operations open in a modal on this page.",

  "subscription.tabOverview": "Overview",
  "subscription.tabs.quota": "Quota",
  "subscription.tabs.roaming": "Roaming",
  "subscription.tabs.credit": "Credit",
  "subscription.tabs.debit": "Debit",
  "subscription.tabs.burn": "Burn",
  "subscription.tabs.devices": "Devices",
  "subscription.tabs.assign": "Assign",
  "subscription.tabs.unassign": "Unassign",
  "common.pageSize": "Per page",
  "common.selectAll": "Select all",
  "common.selectRow": "Select subscription",
  "bulk.title": "Batch actions",
  "bulk.selected": "{count} selected",
  "bulk.clear": "Clear",
  "bulk.credit": "Credit",
  "bulk.debit": "Debit",
  "bulk.quota": "Quota",
  "bulk.roaming": "Roaming",
  "bulk.devices": "Devices",
  "bulk.assign": "Assign",
  "bulk.unassign": "Unassign",


  "action.cancel": "Cancel",

  "app.pageNotFound": "Page not found",
  "app.routeNotFound": "The route does not exist.",
  "app.backToOverview": "Back to overview",
  "app.actionNotFound": "Action not found",
  "app.actionUnavailable": "This action is not available to your role.",
  "app.updated": "Updated",
  "app.notFound": "Not found",
  "app.notFoundTitle": "Page not found",

  "error.loadView": "Could not load this view",
  "empty.continue": "Continue",
};

const fa: Record<string, string> = {
  "nav.overview": "نمای کلی",
  "nav.subscriptions": "اشتراک‌ها",
  "nav.vouchers": "واچرها",
  "nav.nodes": "نودها",
  "nav.access": "دسترسی",

  "common.actions": "عملیات",
  "common.refresh": "تازه‌سازی",
  "common.retry": "تلاش دوباره",
  "common.cancel": "انصراف",
  "common.confirm": "تأیید",
  "common.search": "جستجو",
  "common.total": "مجموع",
  "common.previous": "قبلی",
  "common.next": "بعدی",
  "common.page": "صفحه",
  "common.loading": "در حال بارگذاری",
  "common.result": "نتیجه",
  "common.ok": "تأیید",
  "common.back": "بازگشت",
  "common.open": "باز کردن",
  "common.clearSearch": "پاک کردن جستجو",
  "common.required": "الزامی",
  "common.advancedFields": "فیلدهای پیشرفته",
  "common.choices": "گزینه‌ها",
  "common.role": "نقش",
  "common.language": "زبان",
  "common.theme": "پوسته",
  "common.appearance": "ظاهر",
  "common.account": "حساب",
  "common.signOut": "خروج",
  "common.updated": "به‌روزرسانی شد",
  "common.packages": "بسته‌ها",
  "time.secondsAgo": "{count} ثانیه پیش",
  "time.minutesAgo": "{count} دقیقه پیش",
  "time.hoursAgo": "{count} ساعت پیش",
  "time.daysAgo": "{count} روز پیش",
  "common.primaryNav": "ناوبری اصلی",
  "common.moreActions": "اقدامات بیشتر",
  "common.selectAllPage": "انتخاب همه در این صفحه",
  "subscriptions.create": "ساخت اشتراک",
  "actions.subscriptions.create.title": "ساخت اشتراک",
  "actions.subscriptions.create.description": "یک اشتراک خالی با شناسه تعیین‌شده توسط سیستم بسازید.",

  "connection.live": "زنده",
  "connection.polling": "نظرسنجی",
  "connection.connecting": "در حال اتصال",
  "connection.offline": "آفلاین",
  "danger.normal": "عادی",
  "danger.warning": "هشدار",
  "danger.danger": "خطر",

  "theme.dark": "تیره",
  "theme.light": "روشن",
  "theme.midnight": "نیمه‌شب",

  "role.owner": "مالک",
  "role.admin": "مدیر",
  "role.viewer": "بیننده",

  "auth.welcomeBack": "خوش آمدید",
  "auth.subtitle": "به این نمونه پنل وارد شوید.",
  "auth.username": "نام کاربری",
  "auth.password": "رمز عبور",
  "auth.signIn": "ورود",
  "auth.signingIn": "در حال ورود…",
  "auth.ownerCli": "ساخت مالک طبق طراحی فقط از خط فرمان است.",
  "auth.noOwner": "هنوز مالکی وجود ندارد",
  "auth.noOwnerBody": "برای امنیت، ساخت مالک فقط از خط فرمان ممکن است. این را روی میزبان پنل اجرا کنید:",
  "auth.noOwnerApi": "API هرگز درخواست ساخت مالک را از طریق HTTP نمی‌پذیرد.",
  "auth.cannotReach": "دسترسی به پنل ممکن نیست",

  "overview.eyebrow": "صفحه کنترل",
  "overview.title": "نمای کلی",
  "overview.subtitle": "چرخه عمر، دسترسی پایگاه داده و اندازه دفتر کل برای این نمونه پنل.",
  "overview.serving": "در حال سرویس",
  "overview.notReady": "آماده نیست",
  "overview.readiness": "آمادگی",
  "overview.ready": "آماده",
  "overview.blocked": "مسدود",
  "overview.database": "پایگاه داده",
  "overview.subscriptions": "اشتراک‌ها",
  "overview.nodes": "نودها",
  "overview.inThisInstance": "در این نمونه",
  "overview.registered": "ثبت‌شده",
  "overview.runtime": "زمان اجرا",
  "overview.runtimeSubtitle": "جزئیات فرایند و ساعت.",
  "overview.lifecycle": "چرخه عمر",
  "overview.started": "شروع",
  "overview.uptime": "زمان کارکرد",
  "overview.serverTime": "زمان سرور",
  "overview.jumpBack": "برگرد به کار",
  "overview.jumpBackSubtitle": "هر دسته یک آیتم ناوبری است.",
  "overview.quickSubscriptionsBody": "جستجو، بررسی و شارژ اشتراک‌ها.",
  "overview.quickVouchersBody": "یک توکن muv را مصرف کنید.",
  "overview.quickNodesBody": "ثبت، لغو و تخلیه نودها.",
  "overview.quickAccessBody": "توکن‌های API بسازید.",
  "overview.loading": "در حال بارگذاری وضعیت سرور",
  "lifecycle.serving": "در حال سرویس",
  "lifecycle.draining": "در حال تخلیه",
  "lifecycle.failed": "ناموفق",
  "lifecycle.starting": "در حال شروع",
  "database.ok": "سالم",
  "database.unreachable": "غیرقابل دسترس",

  "subscriptions.eyebrow": "دفتر کل",
  "subscriptions.title": "اشتراک‌ها",
  "subscriptions.subtitle": "بر اساس شناسه اشتراک جستجو کنید، در دفتر کل صفحه‌بندی کنید و تصویر دقیق را ببینید.",
  "subscriptions.searchPlaceholder": "جستجوی شناسه اشتراک…",
  "subscriptions.loading": "در حال بارگذاری اشتراک‌ها",
  "subscriptions.emptyTitle": "هنوز اشتراکی وجود ندارد",
  "subscriptions.emptySearchTitle": "اشتراکی مطابق جستجو نیست",
  "subscriptions.emptyBody": "از منوی عملیات یکی بسازید و سپس آن را شارژ کنید.",
  "subscriptions.emptySearchBody": "شناسه دیگری امتحان کنید.",
  "subscriptions.colSubscription": "اشتراک",
  "subscriptions.colBalance": "موجودی",
  "subscriptions.colActivePackage": "بسته فعال",
  "subscriptions.colRemaining": "باقیمانده",
  "subscriptions.colPackages": "بسته‌ها",
  "subscriptions.colLastEvent": "آخرین رویداد",

  "subscription.back": "اشتراک‌ها",
  "subscription.eyebrow": "اشتراک",
  "subscription.title": "اشتراک",
  "subscription.balance": "موجودی",
  "subscription.balanceUnit": "واحد سنتی",
  "subscription.remaining": "باقیمانده",
  "subscription.remainingUnit": "بسته‌ها",
  "subscription.controlVersion": "نسخه کنترل",
  "subscription.monotonic": "یکنوا",
  "subscription.lastEvent": "آخرین رویداد",
  "subscription.ledgerTime": "زمان دفتر کل",
  "subscription.snapshot": "تصویر ذخیره‌شده",
  "subscription.snapshotSubtitle": "وضعیت دقیق موتور که در پستگرس ذخیره شده است.",
  "subscription.invalidId": "شناسه اشتراک نامعتبر است",
  "subscription.loading": "در حال بارگذاری اشتراک",

  "category.eyebrow": "دسته",
  "category.actions": "عملیات",
  "category.blurbVouchers": "واچرهای یک‌بارمصرف muv را به اشتراک تبدیل کنید.",
  "category.blurbNodes": "نودهای صفحه داده را ثبت، لغو و تخلیه کنید.",
  "category.blurbAccess": "توکن‌های دسترسی برای CLI و خودکارسازی بسازید.",
  "category.blurbDefault": "عملیات ارائه‌شده توسط این نمونه پنل.",
  "category.notFound": "دسته پیدا نشد",
  "category.notFoundBody": "دسته‌ای با نام «{category}» در این مانیفست وجود ندارد.",

  "action.eyebrow": "عملیات",
  "action.failed": "عملیات ناموفق",
  "action.noFields": "این عملیات فیلد ورودی ندارد.",
  "action.running": "در حال اجرا…",
  "action.run": "اجرای عملیات",
  "action.resultSubtitle": "پاسخ API برای این اجرا.",
  "action.mutation": "تغییر",
  "action.readOnly": "فقط خواندنی",
  "action.advanced": "فیلدهای پیشرفته",

  "common.close": "بستن",
  "common.integer": "باید عدد صحیح باشد",
  "common.invalidJson": "باید JSON معتبر باشد",
  "common.invalidChoice": "گزینه نامعتبر است",
  "common.restore": "بازیابی",
  "launcher.subtitle": "یک عملیات را انتخاب کنید؛ در همان صفحه به صورت مودال باز می‌شود.",
  "nodes.eyebrow": "زیرساخت",
  "nodes.subtitle": "نودهای صفحه داده متصل به این پنل.",
  "nodes.colNode": "نود",
  "nodes.colStatus": "وضعیت",
  "nodes.colLastSeen": "آخرین مشاهده",
  "nodes.colCreated": "ایجاد",
  "nodes.colFingerprint": "اثر انگشت گواهی",
  "nodes.active": "فعال",
  "nodes.revoked": "لغوشده",
  "nodes.loading": "در حال بارگذاری نودها",
  "nodes.emptyTitle": "هنوز نودی وجود ندارد",
  "nodes.emptyBody": "یک نود ثبت کنید تا یک نمونه صفحه داده به این پنل متصل شود.",
  "nodes.revoke": "لغو",
  "nodes.restore": "بازیابی",
  "vouchers.eyebrow": "صورتحساب",
  "vouchers.subtitle": "واچرهای یک‌بارمصرف muv را به اشتراک تبدیل کنید.",
  "vouchers.infoTitle": "یک‌بارمصرف",
  "vouchers.infoBody": "هر واچر به ارائه‌دهنده و سفارش متصل است. پس از مصرف، تکرار به صورت اتمی رد می‌شود.",
  "vouchers.balanceTitle": "موجودی و بسته‌ها",
  "vouchers.balanceBody": "واچر می‌تواند حساب بسازد یا اشتراک موجود را شارژ کند.",
  "access.eyebrow": "امنیت",
  "access.subtitle": "توکن‌های دسترسی برای CLI و خودکارسازی بسازید.",
  "access.infoTitle": "توکن‌های دسترسی",
  "access.infoBody": "توکن‌ها API را احراز هویت می‌کنند. مقدار خام یک بار نمایش داده می‌شود و فقط هش SHA-256 ذخیره می‌شود.",
  "access.hashingTitle": "محدود و قابل لغو",
  "access.hashingBody": "توکن‌ها به یک کاربر پنل تعلق دارند و در پایگاه داده قابل لغو هستند.",
  "category.noActions": "عملیاتی در این دسته وجود ندارد.",
  "category.actionsHint": "این عملیات در همان صفحه به صورت مودال باز می‌شوند.",

  "subscription.tabOverview": "نمای کلی",
  "subscription.tabs.quota": "حجم",
  "subscription.tabs.roaming": "رومینگ",
  "subscription.tabs.credit": "شارژ",
  "subscription.tabs.debit": "برداشت",
  "subscription.tabs.burn": "سوزاندن",
  "subscription.tabs.devices": "دستگاه‌ها",
  "subscription.tabs.assign": "تخصیص",
  "subscription.tabs.unassign": "حذف تخصیص",
  "common.pageSize": "در هر صفحه",
  "common.selectAll": "انتخاب همه",
  "common.selectRow": "انتخاب اشتراک",
  "bulk.title": "عملیات گروهی",
  "bulk.selected": "{count} انتخاب‌شده",
  "bulk.clear": "پاک کردن",
  "bulk.credit": "شارژ",
  "bulk.debit": "برداشت",
  "bulk.quota": "حجم",
  "bulk.roaming": "رومینگ",
  "bulk.devices": "دستگاه‌ها",
  "bulk.assign": "تخصیص",
  "bulk.unassign": "حذف تخصیص",


  "action.cancel": "انصراف",

  "app.pageNotFound": "صفحه پیدا نشد",
  "app.routeNotFound": "این مسیر وجود ندارد.",
  "app.backToOverview": "بازگشت به نمای کلی",
  "app.actionNotFound": "عملیات پیدا نشد",
  "app.actionUnavailable": "این عملیات برای نقش شما در دسترس نیست.",
  "app.updated": "به‌روزرسانی شد",
  "app.notFound": "پیدا نشد",
  "app.notFoundTitle": "صفحه پیدا نشد",

  "error.loadView": "بارگذاری این نما ممکن نشد",
  "empty.continue": "ادامه",

  "field.subscription_id.label": "شناسه اشتراک",
  "field.limit.label": "محدودیت",
  "field.query.label": "جستجو",
  "field.cursor.label": "نشانگر صفحه",
  "field.gb.label": "حجم (گیبی‌بایت)",
  "field.duration_h.label": "اعتبار (ساعت)",
  "field.priority.label": "اولویت (۰ بالاترین)",
  "field.device_limit.label": "محدودیت دستگاه (۰ نامحدود)",
  "field.burnable.label": "کاربر می‌تواند بسوزاند",
  "field.schedule.label": "پنجره روزانه (JSON)",
  "field.centi_per_gb.label": "نرخ (سنتی/گیبی‌بایت)",
  "field.centi.label": "مقدار (سنتی)",
  "field.note.label": "یادداشت",
  "field.package_id.label": "شناسه بسته",
  "field.devices.label": "دستگاه‌های فعال",
  "field.node_id.label": "شناسه نود",
  "field.reason.label": "دلیل",
  "field.token.label": "توکن",
  "field.cert_fingerprint.label": "اثر انگشت SHA-256 گواهی (هگزا)",
  "field.revoked.label": "لغوشده",
  "field.deadline_seconds.label": "مهلت (ثانیه)",
  "field.name.label": "نام",
  "field.target.label": "هدف",

  "choice.bootstrap": "ساخت حساب جدید",
  "choice.topup": "شارژ حساب موجود",
  "choice.expired": "منقضی",
  "choice.revoked": "لغوشده",
  "choice.moved": "منتقل‌شده",
  "choice.other": "سایر",
  "choice.upgrade": "ارتقا",
  "choice.shutdown": "خاموشی",
  "choice.maintenance": "نگهداری",

  "actions.server.status.title": "وضعیت سرور",
  "actions.server.status.description": "چرخه عمر، دسترسی پایگاه داده و اندازه دفتر کل.",
  "actions.subscriptions.list.title": "فهرست اشتراک‌ها",
  "actions.subscriptions.list.description": "فهرست فشرده اشتراک‌ها به ترتیب شناسه.",
  "actions.subscriptions.get.title": "بررسی اشتراک",
  "actions.subscriptions.get.description": "تصویر دقیق ذخیره‌شده و خلاصه را برمی‌گرداند.",
  "actions.subscriptions.create_empty.title": "ساخت اشتراک خالی",
  "actions.subscriptions.create_empty.description": "اشتراکی بدون بسته و با موجودی صفر بسازید.",
  "actions.subscriptions.activate_quota.title": "فعال‌سازی بسته حجمی",
  "actions.subscriptions.activate_quota.description": "یک بسته حجمی پیش‌پرداخت تمام‌روز یا زمان‌دار فعال کنید.",
  "actions.subscriptions.activate_roaming.title": "فعال‌سازی بسته رومینگ",
  "actions.subscriptions.activate_roaming.description": "بسته‌ای بر اساس هر گیبی‌بایت که از موجودی مشترک برداشت می‌کند.",
  "actions.subscriptions.credit.title": "شارژ موجودی",
  "actions.subscriptions.credit.description": "واحدهای سنتی به موجودی اشتراک اضافه کنید.",
  "actions.subscriptions.burn.title": "سوزاندن بسته",
  "actions.subscriptions.burn.description": "حجم یا بودجه باقی‌مانده بسته را از بین ببرید.",
  "actions.subscriptions.set_devices.title": "تنظیم دستگاه‌های فعال",
  "actions.subscriptions.set_devices.description": "تعداد دستگاه‌های هم‌زمان را برای محدودیت بسته به‌روزرسانی کنید.",
  "actions.subscriptions.assign.title": "تخصیص به نود",
  "actions.subscriptions.assign.description": "اشتراک را برای اندازه‌گیری به یک نود تخصیص دهید.",
  "actions.subscriptions.unassign.title": "حذف تخصیص از نود",
  "actions.subscriptions.unassign.description": "تخصیص اشتراک را از یک نود حذف کنید.",
  "actions.vouchers.redeem.title": "مصرف واچر",
  "actions.vouchers.redeem.description": "یک توکن muv را مصرف کنید و حساب بسازید یا شارژ کنید.",
  "actions.nodes.list.title": "فهرست نودها",
  "actions.nodes.list.description": "نودهای ثبت‌شده و وضعیت لغو آن‌ها را فهرست کنید.",
  "actions.nodes.provision.title": "ثبت نود",
  "actions.nodes.provision.description": "شناسه نود را به اثر انگشت گواهی و توکن متصل کنید.",
  "actions.nodes.revoke.title": "لغو نود",
  "actions.nodes.revoke.description": "نود را در Hello بعدی رد کنید.",
  "actions.nodes.drain.title": "تخلیه این مستر",
  "actions.nodes.drain.description": "به نودهای متصل Drain بفرستید و منتظر خروج فرایند بمانید.",
  "actions.access.token.create.title": "ساخت توکن API",
  "actions.access.token.create.description": "یک توکن دسترسی برای CLI یا خودکارسازی بسازید. فقط یک بار نمایش داده می‌شود.",

  "field.subscriptions.label": "اشتراک‌های انتخاب‌شده",
  "field.subscriptions.description": "آرایه JSON از شناسه اشتراک‌ها (۱ تا ۱۰۰۰).",
  "actions.subscriptions.debit.title": "برداشت از موجودی",
  "actions.subscriptions.debit.description": "واحدهای سنتی از موجودی اشتراک کم کنید.",
  "actions.subscriptions.debit.confirmTitle": "از این موجودی برداشت شود؟",
  "actions.subscriptions.debit.confirmBody": "موجودی نمی‌تواند منفی شود؛ در غیر این صورت تغییر رد می‌شود.",
  "actions.subscriptions.debit.confirmLabel": "برداشت",
  "actions.subscriptions.batch_credit.title": "شارژ اشتراک‌های انتخاب‌شده",
  "actions.subscriptions.batch_credit.description": "به موجودی همه اشتراک‌های انتخاب‌شده در یک تراکنش اضافه کنید.",
  "actions.subscriptions.batch_credit.confirmTitle": "اشتراک‌های انتخاب‌شده شارژ شوند؟",
  "actions.subscriptions.batch_credit.confirmBody": "موجودی همه انتخاب‌شده‌ها فوراً و به صورت اتمی تغییر می‌کند.",
  "actions.subscriptions.batch_credit.confirmLabel": "شارژ همه",
  "actions.subscriptions.batch_debit.title": "برداشت از اشتراک‌های انتخاب‌شده",
  "actions.subscriptions.batch_debit.description": "از موجودی همه اشتراک‌های انتخاب‌شده در یک تراکنش کم کنید.",
  "actions.subscriptions.batch_debit.confirmTitle": "از اشتراک‌های انتخاب‌شده برداشت شود؟",
  "actions.subscriptions.batch_debit.confirmBody": "اگر موجودی هر اشتراک منفی شود، کل دسته رد می‌شود.",
  "actions.subscriptions.batch_debit.confirmLabel": "برداشت همه",
  "actions.subscriptions.batch_activate_quota.title": "فعال‌سازی بسته حجمی روی انتخاب‌شده‌ها",
  "actions.subscriptions.batch_activate_quota.description": "همان بسته حجمی را روی همه اشتراک‌های انتخاب‌شده فعال کنید.",
  "actions.subscriptions.batch_activate_quota.confirmTitle": "بسته حجمی روی انتخاب‌شده‌ها فعال شود؟",
  "actions.subscriptions.batch_activate_quota.confirmBody": "این یک بسته جدید روی هر اشتراک انتخاب‌شده ایجاد می‌کند.",
  "actions.subscriptions.batch_activate_quota.confirmLabel": "فعال‌سازی همه",
  "actions.subscriptions.batch_activate_roaming.title": "فعال‌سازی رومینگ روی انتخاب‌شده‌ها",
  "actions.subscriptions.batch_activate_roaming.description": "همان بسته رومینگ را روی همه اشتراک‌های انتخاب‌شده فعال کنید.",
  "actions.subscriptions.batch_activate_roaming.confirmTitle": "رومینگ روی انتخاب‌شده‌ها فعال شود؟",
  "actions.subscriptions.batch_activate_roaming.confirmBody": "این یک بسته جدید با بودجه موجودی روی هر اشتراک انتخاب‌شده ایجاد می‌کند.",
  "actions.subscriptions.batch_activate_roaming.confirmLabel": "فعال‌سازی همه",
  "actions.subscriptions.batch_set_devices.title": "تنظیم دستگاه‌ها روی انتخاب‌شده‌ها",
  "actions.subscriptions.batch_set_devices.description": "همان تعداد دستگاه فعال را روی همه اشتراک‌های انتخاب‌شده تنظیم کنید.",
  "actions.subscriptions.batch_set_devices.confirmTitle": "تعداد دستگاه‌ها تنظیم شود؟",
  "actions.subscriptions.batch_set_devices.confirmBody": "صلاحیت بسته برای هر اشتراک انتخاب‌شده دوباره ارزیابی می‌شود.",
  "actions.subscriptions.batch_set_devices.confirmLabel": "تنظیم همه",
  "actions.subscriptions.batch_assign.title": "تخصیص انتخاب‌شده‌ها به نود",
  "actions.subscriptions.batch_assign.description": "همه اشتراک‌های انتخاب‌شده را به یک نود تخصیص دهید.",
  "actions.subscriptions.batch_assign.confirmTitle": "اشتراک‌های انتخاب‌شده تخصیص داده شوند؟",
  "actions.subscriptions.batch_assign.confirmBody": "همه اشتراک‌های انتخاب‌شده به نود انتخاب‌شده متصل می‌شوند.",
  "actions.subscriptions.batch_assign.confirmLabel": "تخصیص همه",
  "actions.subscriptions.batch_unassign.title": "حذف تخصیص انتخاب‌شده‌ها از نود",
  "actions.subscriptions.batch_unassign.description": "همه اشتراک‌های انتخاب‌شده را از یک نود جدا کنید.",
  "actions.subscriptions.batch_unassign.confirmTitle": "تخصیص انتخاب‌شده‌ها حذف شود؟",
  "actions.subscriptions.batch_unassign.confirmBody": "همه اشتراک‌های انتخاب‌شده از نود انتخاب‌شده جدا می‌شوند.",
  "actions.subscriptions.batch_unassign.confirmLabel": "حذف همه",

  "field.query.description": "شناسه اشتراک‌ها را مطابقت می‌دهد.",
  "field.cursor.description": "نشانگر صفحه از پاسخ قبلی.",
  "field.node_id.description": "شناسه ۲۶ کاراکتری نود که توسط سیستم تعیین می‌شود.",
  "field.cert_fingerprint.description": "۶۴ کاراکتر هگزادسیمال؛ خلاصه DER گواهی کلاینت.",
  "field.schedule.description": "اختیاری: {\"tz_offset_15m\":14,\"days\":127,\"start_slot\":8,\"end_slot\":28}. برای بسته تمام‌روز حذف کنید.",
  "actions.subscriptions.credit.confirmTitle": "این موجودی شارژ شود؟",
  "actions.subscriptions.credit.confirmBody": "تغییرات موجودی فوری و قابل حسابرسی هستند.",
  "actions.subscriptions.credit.confirmLabel": "شارژ",
  "actions.subscriptions.burn.confirmTitle": "این بسته سوزانده شود؟",
  "actions.subscriptions.burn.confirmBody": "حجم یا بودجه باقی‌مانده فوراً از بین می‌رود.",
  "actions.subscriptions.burn.confirmLabel": "سوزاندن",
  "actions.subscriptions.activate_quota.confirmTitle": "بسته حجمی فعال شود؟",
  "actions.subscriptions.activate_quota.confirmBody": "این یک بسته جدید روی اشتراک ایجاد می‌کند.",
  "actions.subscriptions.activate_quota.confirmLabel": "فعال‌سازی",
  "actions.subscriptions.activate_roaming.confirmTitle": "بسته رومینگ فعال شود؟",
  "actions.subscriptions.activate_roaming.confirmBody": "این یک بسته جدید با بودجه موجودی روی اشتراک ایجاد می‌کند.",
  "actions.subscriptions.activate_roaming.confirmLabel": "فعال‌سازی",
  "actions.vouchers.redeem.confirmTitle": "این واچر مصرف شود؟",
  "actions.vouchers.redeem.confirmBody": "هر واچر فقط یک بار قابل مصرف است. بسته حاصل فوراً فعال می‌شود.",
  "actions.vouchers.redeem.confirmLabel": "مصرف",
  "actions.nodes.provision.confirmTitle": "این نود ثبت یا چرخش شود؟",
  "actions.nodes.provision.confirmBody": "توکن و اثر انگشت گواهی نود جایگزین می‌شود و لغو آن برداشته می‌شود.",
  "actions.nodes.provision.confirmLabel": "ثبت",
  "actions.nodes.revoke.confirmTitle": "وضعیت لغو نود تغییر کند؟",
  "actions.nodes.revoke.confirmBody": "نود لغوشده نمی‌تواند نشست کنترل برقرار کند.",
  "actions.nodes.revoke.confirmLabel": "تأیید",
  "actions.nodes.drain.confirmTitle": "این مستر تخلیه شود؟",
  "actions.nodes.drain.confirmBody": "آمادگی ۵۰۳ می‌شود، نودها به جایگزین وصل می‌شوند و صفحه داده متوقف نمی‌شود.",
  "actions.nodes.drain.confirmLabel": "تخلیه",
  "actions.access.token.create.confirmTitle": "یک توکن API ساخته شود؟",
  "actions.access.token.create.confirmBody": "توکن خام فقط یک بار نمایش داده می‌شود. آن را امن نگه دارید.",
  "actions.access.token.create.confirmLabel": "ساخت",
};

export const LOCALES: LocaleDefinition[] = [
  {
    code: "en",
    name: "English",
    nativeName: "English",
    dir: "ltr",
    icon: flag(US_FLAG),
    messages: en,
  },
  {
    code: "fa",
    name: "Persian",
    nativeName: "فارسی",
    dir: "rtl",
    icon: flag(IRAN_FLAG),
    messages: fa,
  },
];

export const DEFAULT_LOCALE: LocaleCode = "en";
const BY_CODE = new Map(LOCALES.map((definition) => [definition.code, definition]));

function readTheme(): Theme {
  const value = localStorage.getItem(THEME_KEY);
  return value === "light" || value === "midnight" || value === "dark" ? value : "dark";
}

function readLocale(): LocaleCode {
  const value = localStorage.getItem(LOCALE_KEY);
  return value === "fa" || value === "en" ? value : DEFAULT_LOCALE;
}

const [theme, setThemeSignal] = createSignal<Theme>(readTheme());
const [locale, setLocaleSignal] = createSignal<LocaleCode>(readLocale());

export { theme, locale };

export const themes: Theme[] = [...THEME_CODES];

export function setTheme(value: Theme) {
  setThemeSignal(value);
  localStorage.setItem(THEME_KEY, value);
  applyAppearance();
}

export function setLocale(value: LocaleCode) {
  setLocaleSignal(value);
  localStorage.setItem(LOCALE_KEY, value);
  applyAppearance();
}

export function currentLocale(): LocaleDefinition {
  return BY_CODE.get(locale()) ?? BY_CODE.get(DEFAULT_LOCALE)!;
}

export function applyAppearance() {
  const root = document.documentElement;
  const definition = currentLocale();
  root.dataset.theme = theme();
  root.lang = definition.code;
  root.dir = definition.dir;
}

export function themeLabel(value: Theme): string {
  return t(`theme.${value}`);
}

export function localeLabel(value: LocaleCode): string {
  return BY_CODE.get(value)?.nativeName ?? value;
}

export function t(key: string, vars?: Record<string, string | number>): string {
  const definition = currentLocale();
  let text = definition.messages[key] ?? en[key] ?? key;
  if (vars) {
    for (const [name, value] of Object.entries(vars)) {
      text = text.replaceAll(`{${name}}`, String(value));
    }
  }
  return text;
}

export function tOr(key: string, fallback: string, vars?: Record<string, string | number>): string {
  const translated = t(key, vars);
  return translated === key ? fallback : translated;
}

export function num(value: number, options?: Intl.NumberFormatOptions): string {
  return value.toLocaleString(locale() === "fa" ? "fa-IR" : undefined, options);
}

export function dateTime(value: number): string {
  if (!value) return "—";
  return new Date(value * 1000).toLocaleString(locale() === "fa" ? "fa-IR" : undefined);
}
