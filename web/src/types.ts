export interface Principal {
  user_id: number;
  username: string;
  role: string;
  permissions: string[];
  own_permissions: string[];
}

export interface ApiKeySummary {
  key_id: number;
  admin_id: number;
  name: string;
  description: string;
  permissions: string[] | null;
  own_permissions: string[];
  created_at: number;
  updated_at: number;
  last_used_at: number | null;
  expires_at: number | null;
  revoked: boolean;
}

export interface ApiKeyPage {
  admin_id: number;
  keys: ApiKeySummary[];
}

export interface AccountSettingsData {
  password_changed_at: number | null;
  mfa_enabled: boolean;
}

export type FieldKind =
  | "string"
  | "text"
  | "secret"
  | "integer"
  | "boolean"
  | "select"
  | "multi_select"
  | "json";
export type DangerLevel = "normal" | "warning" | "danger";

export interface Choice {
  value: string;
  label: string;
}

export interface Field {
  name: string;
  label: string;
  description: string;
  type: FieldKind;
  required: boolean;
  default: unknown;
  choices: Choice[];
  min: number | null;
  max: number | null;
  placeholder: string | null;
  advanced: boolean;
}

export interface Confirm {
  title: string;
  body: string;
  confirm_label: string;
  danger: DangerLevel;
}

export interface ActionSpec {
  id: string;
  title: string;
  description: string;
  category: string;
  method: string;
  path: string;
  permissions: string[];
  fields: Field[];
  confirm: Confirm | null;
  danger: DangerLevel;
  result: string;
  safe: boolean;
  previewable: boolean;
  audit_read?: boolean;
}

export interface PreviewChange {
  field: string;
  before: unknown;
  after: unknown;
}

export interface PreviewResult {
  dry_run: true;
  action_id: string;
  summary: string;
  description: string;
  changes: PreviewChange[];
  warnings: string[];
  details: unknown;
}

export interface JournalEntry {
  log_id: number;
  source: string;
  source_id: string | null;
  level: string;
  message: string;
  context: unknown;
  actor: string | null;
  request_id: string | null;
  actor_ip: string | null;
  user_agent: string | null;
  auth_method: string | null;
  client_type: string | null;
  client_version: string | null;
  status: string | null;
  duration_ms: number | null;
  error_code: string | null;
  prev_hash: string | null;
  entry_hash: string | null;
  created_at: number;
}

export interface JournalCounts {
  job: number;
  action: number;
  schedule: number;
  backup: number;
  system: number;
  security: number;
  voucher: number;
  node: number;
  alert: number;
  errors: number;
}

export interface InboundOutbound {
  outbound_id: string;
  enabled: boolean;
}

export interface InboundSummary {
  inbound_id: string;
  name: string;
  protocol: string;
  enabled: boolean;
  generation: number;
  nodes: string[];
  users: number;
  enabled_users: number;
  outbounds?: InboundOutbound[];
  created_at: number;
  updated_at: number;
}

export interface InboundUser {
  subscription_id: number;
  credentials: unknown;
  enabled: boolean;
}

export interface InboundDetail extends Omit<InboundSummary, "users" | "enabled_users"> {
  settings: unknown;
  users: InboundUser[];
}

export interface OutboundSummary {
  outbound_id: string;
  name: string;
  protocol: string;
  enabled: boolean;
  generation: number;
  nodes: string[];
  created_at: number;
  updated_at: number;
}

export interface OutboundDetail extends OutboundSummary {
  settings: unknown;
}

export interface AccessGroupSummary {
  access_group_id: string;
  name: string;
  description: string | null;
  enabled: boolean;
  inbound_ids: string[];
  outbound_ids: string[];
  created_at: number;
  updated_at: number;
}

export interface VoucherProductSummary {
  provider_id: number;
  product_id: number;
  access_group_id: string;
  quota_bytes: number | null;
  validity_seconds: number | null;
  created_at: number;
  updated_at: number;
}

export interface VoucherRedemptionSummary {
  redemption_id: number;
  provider_id: number;
  order_id: number;
  subscription_id: number;
  redeemed_at: number;
}

export interface ProvisioningTemplateSummary {
  template_id: string;
  access_group_id: string;
  name: string;
  description: string | null;
  enabled: boolean;
  /// null = access-only, 0 = unlimited data, >0 = bytes.
  quota_bytes: number | null;
  /// null = never expires, >0 = seconds from creation.
  validity_seconds: number | null;
  burnable: boolean;
  created_at: number;
  updated_at: number;
}

export interface NavItem {
  id: string;
  label: string;
  icon: string;
  order: number;
  actions: string[];
}

export interface Manifest {
  version: number;
  generated_at: number;
  principal: Principal;
  navigation: NavItem[];
  actions: ActionSpec[];
}

export interface ApiEvent {
  id: number;
  kind: string;
  action?: string;
  at: number;
}

export type BillingMode = "stacked" | "fixed";

export interface SubscriptionSummary {
  subscription_id: number;
  user_id: number;
  name: string | null;
  billing_mode: BillingMode;
  control_version: number;
  access_group_id: string | null;
  active_quota_id: number | null;
  remaining_bytes: number | null;
  overage_bytes: number;
  net_remaining_bytes: number | null;
  quotas: number;
  last_event_at: number;
  last_usage_at: number | null;
}

export interface SubscriptionChannel {
  subscription_id: number;
  name: string | null;
  billing_mode: BillingMode;
  access_group_id: string | null;
  inbound_ids: string[];
  outbound_ids: string[];
  quotas: number;
  active_quota_id: number | null;
  remaining_bytes: number | null;
  overage_bytes: number;
  net_remaining_bytes: number | null;
  subscription_url: string;
}

export interface SubscriptionChannels {
  user_id: number;
  subscription_id: number;
  canonical_url: string;
  channels: SubscriptionChannel[];
}

export interface SubscriptionPage {
  subscriptions: SubscriptionSummary[];
  next_cursor: string | null;
  total: number;
  query: string | null;
}

export interface QuotaSnapshot {
  id: number;
  terms: {
    bytes: number | null;
    expires_at: number | null;
    schedule: unknown;
    priority: number;
    burnable: boolean;
  };
  activation_seq: number;
  remaining_bytes: number | null;
  used_bytes: number;
  overage_bytes?: number;
  net_remaining_bytes?: number | null;
  burned: boolean;
  exhausted: boolean;
}

export interface SubscriptionSnapshot {
  version: number;
  id: number;
  last_event_at: number;
  next_quota_id: number;
  next_activation_seq: number;
  quotas: QuotaSnapshot[];
}

export interface SubscriptionUsageWindow {
  started_at: number;
  ended_at: number;
  bytes: number;
}

export interface SubscriptionIpAccessWindow {
  protocol: string;
  ip: string;
  version: number;
  started_at: number;
  ended_at: number;
  bytes: number;
  node_id?: string;
}

export interface SubscriptionObservations {
  generated_at: number;
  retention_days: number;
  quota_usage_windows: SubscriptionUsageWindow[];
  ip_access_windows: SubscriptionIpAccessWindow[];
  notes?: Record<string, string>;
}

export interface SubscriptionAccess {
  subscription_id: number;
  fwmark: number;
  access_group_id: string | null;
  access_group_name: string | null;
  inbound_ids: string[];
  outbound_ids: string[];
  routes: Array<{ inbound_id: string | null; outbound_id: string; fwmark: number }>;
}

export interface NodeSummary {
  node_id: string;
  revoked: boolean;
  created_at: number;
  last_seen_at: number | null;
  cert_fingerprint: string;
  address: string | null;
  display_name: string | null;
  country: string | null;
  country_name: string | null;
  online?: boolean;
  applied_policy_generation?: number | null;
  applied_inbound_generation?: number | null;
  expected_policy_generation?: number | null;
  policy_matches?: boolean | null;
  last_error?: string | null;
  apply_ms?: number | null;
  blackholed_routes?: number | null;
  cores?: CoreCapability[];
  core_health?: CoreMetrics[];
  features?: string[];
  software_version?: string | null;
  version?: string | null;
  update_supported?: boolean;
  update_available?: boolean;
  update_job?: UpdateJob | null;
}

export type UpdateJobStatus =
  | "queued"
  | "preparing"
  | "downloading"
  | "verifying"
  | "installing"
  | "restarting"
  | "completed"
  | "failed";

export interface UpdateJob {
  id: number;
  target: "panel" | "node";
  node_id: string | null;
  from_version: string | null;
  target_version: string;
  status: UpdateJobStatus;
  progress: number;
  message: string | null;
  error: string | null;
  asset_name: string | null;
  source_url: string | null;
  bytes_total: number | null;
  bytes_downloaded: number;
  requested_by: string | null;
  request_id: string | null;
  created_at: number;
  started_at: number | null;
  finished_at: number | null;
  updated_at: number;
}

export interface PanelUpdateStatus {
  current_version: string;
  latest_version: string | null;
  latest_tag: string | null;
  release_url: string | null;
  published_at: string | null;
  checked_at: number | null;
  mirror_url: string | null;
  update_available: boolean;
  job: UpdateJob | null;
}

export interface NodesUpdateSummary {
  latest_version: string | null;
  latest_tag: string | null;
  checked_at: number | null;
  mirror_url: string | null;
}

export type JobStatus = "pending" | "applied" | "failed";

export interface Job {
  job_id: number;
  kind: string;
  payload: unknown;
  status: JobStatus;
  attempts: number;
  replay_count: number;
  error: string | null;
  result: unknown;
  requested_by: string | null;
  request_id: string | null;
  actor_ip: string | null;
  user_agent: string | null;
  client_type: string | null;
  client_version: string | null;
  created_at: number;
  started_at: number | null;
  finished_at: number | null;
  updated_at: number;
}

export interface JobLog {
  log_id: number;
  level: string;
  message: string;
  context: unknown;
  actor: string | null;
  request_id: string | null;
  status: string | null;
  duration_ms: number | null;
  error_code: string | null;
  created_at: number;
}

export interface JobCounts {
  pending: number;
  applied: number;
  failed: number;
}

export interface ServerStatus {
  ready: boolean;
  lifecycle: string;
  database: string;
  subscriptions: number;
  nodes: number;
  jobs: JobCounts;
  started_at: number;
  now: number;
  version: string;
  update: PanelUpdateStatus;
}

export interface AlertState {
  rule: string;
  last_fired_at: number;
  status: string;
  acknowledged_at: number | null;
  acknowledged_by: string | null;
}

export interface Notification {
  notification_id: number;
  scope: "panel" | "subscription";
  kind: string;
  severity: "info" | "warn" | "error";
  title: string;
  body: string | null;
  context: unknown;
  source: string | null;
  source_id: string | null;
  subscription_id: number | null;
  created_at: number;
  read_at: number | null;
  acknowledged_at: number | null;
}

export interface NotificationPage {
  notifications: Notification[];
  unread: number;
  next_cursor: string | null;
}

export interface NotificationHook {
  hook_id: number;
  scope: "panel" | "subscription" | "all";
  kind: string | null;
  url: string;
  has_secret: boolean;
  enabled: boolean;
  created_at: number;
}

export interface NodeHealth {
  load1_centi: number;
  mem_used_bytes: number;
  mem_total_bytes: number;
  process_rss_bytes: number;
  uptime_secs: number;
}

export interface CoreMetrics {
  core: string;
  running: boolean;
  sessions: number;
  rx_bytes: number;
  tx_bytes: number;
  drops: number;
  requests: number;
  auth_failures: number;
}

export interface RouteMetrics {
  subscription_id: number;
  fwmark: number;
  rx_bytes: number;
  tx_bytes: number;
  rx_packets: number;
  tx_packets: number;
  drops: number;
}

export interface LivePoint {
  at: number;
  rx_bps: number;
  tx_bps: number;
  rx_bytes: number;
  tx_bytes: number;
  drops: number;
}

export interface CoreCapability {
  core: string;
  available: boolean;
  version: string | null;
}

export interface NodeCapabilities {
  protocol_version: number;
  os: string;
  arch: string;
  kernel_release: string;
  features: string[];
  cores: CoreCapability[];
}

export interface NodeStateReport {
  node_id: string;
  epoch: number;
  sampled_at: number;
  applied_policy_generation: number;
  applied_inbound_generation: number;
  policy_checksum: number;
  last_error: string | null;
  apply_ms: number;
  blackholed_routes: number;
  capabilities: NodeCapabilities;
}

export interface LiveNode {
  node_id: string;
  online: boolean;
  updated_at: number;
  boot_id: string;
  seq: number;
  health: NodeHealth;
  latest: LivePoint;
  history: LivePoint[];
  cores: CoreMetrics[];
  routes: RouteMetrics[];
  state: NodeStateReport | null;
  expected_policy_generation: number | null;
  policy_matches: boolean | null;
}

export interface LiveSnapshot {
  generated_at: number;
  nodes: LiveNode[];
}

// Public subscription page (`/sub/<token>`). The shape is produced by the
// panel's subscription endpoint with `?format=json`.
export interface SubscriptionQuotaView {
  quota_id: number;
  total_bytes: number | null;
  remaining_bytes: number | null;
  overage_bytes?: number;
  net_remaining_bytes?: number | null;
  used_bytes: number;
  expires_at: number | null;
  burned: boolean;
  exhausted: boolean;
  expired: boolean;
  active: boolean;
  burnable: boolean;
}

export interface SubscriptionProfileOption {
  protocol: string;
  url: string;
  websocket?: boolean;
}

export interface SubscriptionEndpoint {
  node_id: string;
  address: string;
  options: SubscriptionProfileOption[];
}

export interface SubscriptionProfile {
  id: string;
  name: string;
  display_name: string | null;
  country: string | null;
  country_name: string | null;
  endpoints: SubscriptionEndpoint[];
}

export interface SubscriptionView {
  subscription_id: number;
  user_id: number;
  name: string | null;
  access_group_id: string | null;
  access_group_name: string | null;
  subscription_url: string;
  settings: Record<string, unknown>;
  page_template: { id: string | null; name: string | null } | null;
  total_bytes: number | null;
  remaining_bytes: number | null;
  overage_bytes?: number;
  net_remaining_bytes?: number | null;
  used_bytes: number;
  expires_at: number | null;
  active: boolean;
  quotas: SubscriptionQuotaView[];
  profiles: SubscriptionProfile[];
  observations?: SubscriptionObservations | null;
}
