import raw from "./surface.json";
import type {
  ActionSpec,
  Confirm,
  DangerLevel,
  Field,
  Manifest,
  NavItem,
  Principal,
} from "./types";

interface RawNavigation {
  id: string;
  label: string;
  icon: string;
  order: number;
}

interface RawAction {
  action: string;
  entries: string[];
  screen: string;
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
  audit_read: boolean;
}

interface RawCatalog {
  surface: string;
  navigation: RawNavigation[];
  actions: RawAction[];
}

const catalog = raw as unknown as RawCatalog;

function can(principal: Principal, permission: string): boolean {
  return (
    principal.permissions.some((item) => item === "*" || item === permission) ||
    principal.own_permissions.some((item) => item === permission)
  );
}

/** Build the panel's local curated manifest from the hand-authored WebUI catalog. */
export function curatedManifest(principal: Principal): Manifest {
  const actions: ActionSpec[] = catalog.actions
    .filter((action) => action.permissions.every((permission) => can(principal, permission)))
    .map((action) => ({
      id: action.action,
      title: action.title,
      description: action.description,
      category: action.category,
      method: action.method,
      path: action.path,
      permissions: action.permissions,
      fields: action.fields,
      confirm: action.confirm,
      danger: action.danger,
      result: action.result,
      safe: action.safe,
      previewable: action.previewable,
      audit_read: action.audit_read,
    }));
  const navigation: NavItem[] = catalog.navigation
    .map((item) => ({
      ...item,
      actions: actions
        .filter((action) => action.category === item.id)
        .map((action) => action.id),
    }))
    .filter((item) => item.id === "fleet" || item.actions.length > 0);
  return {
    version: 1,
    generated_at: Math.floor(Date.now() / 1000),
    principal,
    navigation,
    actions,
  };
}
