import { t } from "./i18n";
import { showToast } from "./toast";

export async function copyText(value: string): Promise<void> {
  if (!value) return;
  try {
    await navigator.clipboard.writeText(value);
    showToast(t("common.copied"), { duration: 2_000 });
  } catch {
    showToast(t("common.copyFailed"), { tone: "danger", duration: 3_000 });
  }
}
