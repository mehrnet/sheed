export interface Principal {
  user_id: number;
  username: string;
  role: string;
  permissions: string[];
}

export type FieldKind = "string" | "text" | "secret" | "integer" | "boolean" | "select" | "json";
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

export interface SubscriptionSummary {
  subscription_id: number;
  control_version: number;
  balance_centi: number;
  active_package_id: number | null;
  remaining_bytes: number;
  packages: number;
  last_event_at: number;
}

export interface SubscriptionPage {
  subscriptions: SubscriptionSummary[];
  next_cursor: string | null;
  total: number;
  query: string | null;
}

export type PackageAmount =
  | { Quota: { gb: number } }
  | { Roaming: { centi_per_gb: number } };

export interface PackageSnapshot {
  id: number;
  terms: {
    amount: PackageAmount;
    schedule: unknown;
    duration_h: number;
    device_limit: number;
    priority: number;
    burnable: boolean;
  };
  activated_at: number;
  expires_at: number;
  activation_seq: number;
  remaining_bytes: number;
  roam_remainder_num: number;
  burned: boolean;
  exhausted: boolean;
}

export interface SubscriptionSnapshot {
  version: number;
  id: number;
  balance_centi: number;
  last_event_at: number;
  active_devices: number;
  next_package_id: number;
  next_activation_seq: number;
  packages: PackageSnapshot[];
}

export interface NodeSummary {
  node_id: string;
  revoked: boolean;
  created_at: number;
  last_seen_at: number | null;
  cert_fingerprint: string;
}

export type JobStatus = "pending" | "applied" | "failed";

export interface AssignmentJob {
  job_id: number;
  subscription_id: number;
  node_ids: string[];
  status: JobStatus;
  created_at: number;
  applied_at: number | null;
  error: string | null;
}

export interface ServerStatus {
  ready: boolean;
  lifecycle: string;
  database: string;
  subscriptions: number;
  nodes: number;
  started_at: number;
  now: number;
  version: string;
}
