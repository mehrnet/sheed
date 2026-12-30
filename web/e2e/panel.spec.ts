import { expect, test, type APIRequestContext, type Page } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";

const baseURL = process.env.SHEED_E2E_URL ?? "http://127.0.0.1:55430";
const ownerToken = process.env.SHEED_E2E_TOKEN ?? "";
const ownerPassword = process.env.SHEED_E2E_PASSWORD ?? "";

async function action(
  request: APIRequestContext,
  token: string,
  id: string,
  input: Record<string, unknown>,
): Promise<Record<string, any>> {
  const response = await request.post(`${baseURL}/api/v1/actions/${id}`, {
    headers: { Authorization: `Bearer ${token}` },
    data: input,
  });
  if (!response.ok()) {
    throw new Error(`${id}: ${response.status()} ${await response.text()}`);
  }
  return response.json();
}

async function login(request: APIRequestContext, username: string, password: string) {
  const response = await request.post(`${baseURL}/api/v1/auth/login`, {
    data: { username, password },
  });
  if (!response.ok()) {
    throw new Error(`login: ${response.status()} ${await response.text()}`);
  }
  return response.json() as Promise<{ token: string }>;
}

async function loginUi(page: Page, username: string, password: string) {
  await page.goto("/");
  await page.getByLabel("Username").fill(username);
  await page.getByLabel("Password").fill(password);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("heading", { name: "Overview" })).toBeVisible();
}

async function expectNoSeriousAccessibilityViolations(page: Page) {
  const results = await new AxeBuilder({ page }).analyze();
  const violations = results.violations.filter(
    (violation) => violation.impact === "serious" || violation.impact === "critical",
  );
  expect(violations, JSON.stringify(violations, null, 2)).toEqual([]);
}

test("owner login is accessible", async ({ page }) => {
  await loginUi(page, "root", ownerPassword);
  await expectNoSeriousAccessibilityViolations(page);
});

test("scoped admin sees only owned users", async ({ page, request }) => {
  const suffix = `${Date.now()}-${Math.random().toString(16).slice(2)}`;
  const username = `e2e-admin-${suffix}`;
  const password = `e2e-admin-pass-${suffix}`;
  const admin = await action(request, ownerToken, "panel.admins.create", {
    username,
    password,
    permissions: [],
    own_permissions: ["subscriptions.read", "subscriptions.write"],
  });
  const adminId = admin.admin.admin_id as number;
  const adminToken = (await login(request, username, password)).token;

  const ownerSubscription = 910_000 + Math.floor(Math.random() * 10_000);
  const adminSubscription = ownerSubscription + 1;
  await action(request, ownerToken, "subscriptions.create_empty", {
    subscription_id: ownerSubscription,
    name: `owner-e2e-${suffix}`,
  });
  await action(request, adminToken, "subscriptions.create_empty", {
    subscription_id: adminSubscription,
    name: `admin-e2e-${suffix}`,
  });

  const listed = await action(request, adminToken, "subscriptions.list", {});
  expect(listed.subscriptions.map((item: any) => item.subscription_id)).toEqual([
    adminSubscription,
  ]);
  const foreign = await request.post(
    `${baseURL}/api/v1/actions/subscriptions.get`,
    {
      headers: { Authorization: `Bearer ${adminToken}` },
      data: { subscription_id: ownerSubscription },
    },
  );
  expect(foreign.status()).toBe(404);

  await loginUi(page, username, password);
  await page.goto("/users");
  await expect(page.getByText(`admin-e2e-${suffix}`).first()).toBeVisible();
  await expect(page.getByText(`owner-e2e-${suffix}`)).toHaveCount(0);
  await expectNoSeriousAccessibilityViolations(page);

  await action(request, ownerToken, "panel.admins.delete", { admin_id: adminId });
});

test("API key create, revoke, restore, and delete", async ({ page }) => {
  const suffix = `${Date.now()}-${Math.random().toString(16).slice(2)}`;
  await loginUi(page, "root", ownerPassword);
  await page.goto("/api_keys");
  await expect(page.getByRole("heading", { name: "API keys" })).toBeVisible();

  await page.getByRole("button", { name: "Create key" }).click();
  const actionModal = page.locator(".action-modal");
  await actionModal.getByLabel("Name").fill(`e2e-key-${suffix}`);
  await actionModal.getByRole("button", { name: "Create key" }).click();
  await page.locator(".confirm-modal").getByRole("button", { name: "Create key" }).click();
  const token = page.locator(".token-value");
  await expect(token).toBeVisible();
  expect((await token.textContent())?.length ?? 0).toBeGreaterThan(32);
  await page.locator(".action-modal").getByRole("button", { name: "Close" }).last().click();

  const row = page.getByRole("row", { name: new RegExp(`e2e-key-${suffix}`) });
  await expect(row).toBeVisible();
  await row.getByRole("button", { name: "Revoke" }).click();
  await page.locator(".action-modal").getByRole("button", { name: "Update API key" }).click();
  await expect(row).toHaveCount(0);
  await page.locator(".action-modal").getByRole("button", { name: "Close" }).last().click();

  await page.getByLabel("Include revoked").check();
  const revokedRow = page.getByRole("row", { name: new RegExp(`e2e-key-${suffix}`) });
  await expect(revokedRow).toBeVisible();
  await revokedRow.getByRole("button", { name: "Remove" }).click();
  await page.locator(".action-modal").getByRole("button", { name: "Delete key" }).click();
  await page.locator(".confirm-modal").getByRole("button", { name: "Delete key" }).click();
  await expect(revokedRow).toHaveCount(0);

  await expectNoSeriousAccessibilityViolations(page);
});

test("custom subscription template renders and runs sandboxed scripts", async ({
  page,
  request,
}) => {
  const suffix = `${Date.now()}-${Math.random().toString(16).slice(2)}`;
  const subscriptionId = 920_000 + Math.floor(Math.random() * 10_000);
  await action(request, ownerToken, "subscriptions.create_empty", {
    subscription_id: subscriptionId,
    name: `template-e2e-${suffix}`,
  });
  const accessGroup = await action(request, ownerToken, "access_groups.import", {
    name: `template-access-${suffix}`,
    description: "e2e",
    inbound_ids: [],
    outbound_ids: [],
    enabled: true,
  });
  const userTemplate = await action(request, ownerToken, "provisioning_templates.import", {
    name: `template-${suffix}`,
    description: "e2e",
    access_group_id: accessGroup.access_group_id,
    quota_bytes: 1_073_741_824,
    validity_seconds: 86_400,
    burnable: false,
    enabled: true,
  });
  const grant = await action(request, ownerToken, "subscriptions.apply_template", {
    subscription_id: subscriptionId,
    template_id: userTemplate.template_id,
  });
  const pageTemplate = await action(request, ownerToken, "subscription.templates.create", {
    name: `e2e-template-${suffix}`,
    content:
      '<h1>{{ settings.title }}</h1><p id="sub">{{ name }}</p><script>document.body.dataset.e2e="ran"</script>',
  });
  await action(request, ownerToken, "subscription.settings.update", {
    default_template_id: pageTemplate.template.template_id,
    settings: { title: "E2E Template" },
  });

  const subscriptionUrl = new URL(grant.subscription_url, baseURL);
  await page.goto(`${subscriptionUrl.pathname}${subscriptionUrl.search}`);
  await expect(page.getByRole("heading", { name: "E2E Template" })).toBeVisible();
  await expect(page.locator("#sub")).toContainText(`template-e2e-${suffix}`);
  await expect(page.locator("body")).toHaveAttribute("data-e2e", "ran");
});

test("batch create, apply template, and delete from the users table", async ({
  page,
  request,
}) => {
  const suffix = `${Date.now()}-${Math.random().toString(16).slice(2)}`;
  const nodeId = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
  await action(request, ownerToken, "nodes.provision", {
    node_id: nodeId,
    token: "batch-node-secret",
    cert_fingerprint: "11".repeat(32),
  });
  const outbound = await action(request, ownerToken, "outbounds.import", {
    name: `batch-direct-${suffix}`,
    protocol: "direct",
    settings: { display_name: "Germany", country: "DE", country_name: "Germany" },
    node_ids: [nodeId],
    enabled: true,
  });
  const inbound = await action(request, ownerToken, "inbounds.import", {
    name: `batch-ss-${suffix}`,
    protocol: "shadowsocks",
    settings: {
      method: "2022-blake3-aes-128-gcm",
      port: 8388,
      listen: "0.0.0.0",
      mtu: 1400,
    },
    node_ids: [nodeId],
    users: [],
    enabled: true,
  });
  const accessGroup = await action(request, ownerToken, "access_groups.import", {
    name: `batch-access-${suffix}`,
    description: "e2e batch",
    inbound_ids: [inbound.inbound_id],
    outbound_ids: [outbound.outbound_id],
    enabled: true,
  });
  const template = await action(request, ownerToken, "provisioning_templates.import", {
    name: `batch-template-${suffix}`,
    description: "e2e batch",
    access_group_id: accessGroup.access_group_id,
    quota_bytes: 10_737_418_240,
    validity_seconds: 86_400,
    burnable: false,
    enabled: true,
  });

  await loginUi(page, "root", ownerPassword);
  await page.goto("/users");
  const firstName = `batch-a-${suffix}`;
  const secondName = `batch-b-${suffix}`;

  await page.getByRole("button", { name: "More actions" }).click();
  await page.getByRole("button", { name: "Batch create" }).click();
  const actionModal = page.locator(".action-modal");
  await actionModal.getByLabel("Users (JSON)").fill(
    JSON.stringify([{ name: firstName }, { name: secondName }]),
  );
  await actionModal.getByRole("button", { name: "Create users" }).click();
  await page.locator(".confirm-modal").getByRole("button", { name: "Create users" }).click();
  await expect(page.locator(".action-result")).toBeVisible();
  await page.locator(".action-modal").getByRole("button", { name: "Close" }).last().click();
  await expect(page.getByText(firstName).first()).toBeVisible();
  await expect(page.getByText(secondName).first()).toBeVisible();

  const selectImported = async () => {
    await page.locator("tr", { hasText: firstName }).getByLabel("Select user").check();
    await page.locator("tr", { hasText: secondName }).getByLabel("Select user").check();
  };
  await selectImported();
  await page.getByRole("button", { name: "More actions" }).click();
  await page.getByRole("button", { name: "Apply template" }).click();
  await page
    .locator(".action-modal")
    .getByLabel("Provisioning template")
    .selectOption(template.template_id);
  await page.locator(".action-modal").getByRole("button", { name: "Apply template" }).click();
  await page.locator(".confirm-modal").getByRole("button", { name: "Apply template" }).click();
  await expect(page.locator(".action-result")).toBeVisible();
  await page.locator(".action-modal").getByRole("button", { name: "Close" }).last().click();

  let listed = await action(request, ownerToken, "subscriptions.list", {});
  let imported = listed.subscriptions.filter(
    (item: any) => item.name === firstName || item.name === secondName,
  );
  expect(imported.map((item: any) => item.access_group_id)).toEqual([
    accessGroup.access_group_id,
    accessGroup.access_group_id,
  ]);
  expect(imported.map((item: any) => item.quotas)).toEqual([1, 1]);

  await selectImported();
  await page.getByRole("button", { name: "More actions" }).click();
  await page.getByRole("button", { name: "Delete users" }).click();
  await page.locator(".action-modal").getByRole("button", { name: "Delete users" }).click();
  await page.locator(".confirm-modal").getByRole("button", { name: "Delete users" }).click();
  await expect(page.locator(".action-result")).toBeVisible();
  await page.locator(".action-modal").getByRole("button", { name: "Close" }).last().click();
  await expect(page.getByText(firstName)).toHaveCount(0);
  await expect(page.getByText(secondName)).toHaveCount(0);

  await expectNoSeriousAccessibilityViolations(page);
});

test("navigation away from filtered users and logs stays on the destination", async ({
  page,
}) => {
  await loginUi(page, "root", ownerPassword);

  await page.goto("/users/search/no-such-e2e-user");
  await expect(page.getByRole("heading", { name: "Users", exact: true })).toBeVisible();
  await page.getByRole("button", { name: "sheed home" }).click();
  await expect(page.getByRole("heading", { name: "Overview", exact: true })).toBeVisible();
  await expect(page).toHaveURL(/\/$/);

  await page.goto("/logs/scope/archive");
  await expect(page.getByRole("heading", { name: "Logs", exact: true })).toBeVisible();
  await page.getByRole("button", { name: "sheed home" }).click();
  await expect(page.getByRole("heading", { name: "Overview", exact: true })).toBeVisible();
  await expect(page).toHaveURL(/\/$/);
});

test("docs page renders one section at a time with highlighted code", async ({ page }) => {
  await page.goto("/docs");
  await expect(page.locator("#doc-view h1")).toHaveText("Panel management API");
  await expect(page.locator("#doc-view [data-doc-section]")).toHaveCount(1);

  await page
    .getByRole("link", { name: /Users, access groups, and quotas/ })
    .click();
  await expect(page).toHaveURL(/#category-subscriptions$/);
  await expect(page.locator("#doc-view [data-doc-section]")).toHaveCount(1);

  const card = page.locator("#doc-view .action-card").first();
  await expect(card).toBeVisible();
  await expect(card.locator("pre.highlighted").first()).toBeVisible();
  await card.getByRole("tab", { name: "Response" }).click();
  await expect(card.locator('[data-panel="response"]')).toBeVisible();
});
