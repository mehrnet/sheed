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

export interface NodeSummary {
  node_id: string;
  revoked: boolean;
  created_at: number;
  last_seen_at: number | null;
  cert_fingerprint: string;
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
