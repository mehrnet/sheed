import { t } from "./i18n";
import { showToast } from "./toast";

/**
 * Copy text to the clipboard.
 *
 * `navigator.clipboard` is only available in a secure context (HTTPS or
 * localhost). The panel is often served over plain HTTP on a LAN or public IP,
 * so fall back to the legacy `execCommand("copy")` path there.
 */
export async function copyText(value: string): Promise<void> {
  if (!value) return;
  let copied = false;
  if (navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(value);
      copied = true;
    } catch {
      copied = legacyCopy(value);
    }
  } else {
    copied = legacyCopy(value);
  }
  if (copied) {
    showToast(t("common.copied"), { duration: 2_000 });
  } else {
    showToast(t("common.copyFailed"), { tone: "danger", duration: 3_000 });
  }
}

function legacyCopy(value: string): boolean {
  try {
    const area = document.createElement("textarea");
    area.value = value;
    area.setAttribute("readonly", "");
    area.style.position = "fixed";
    area.style.top = "-9999px";
    area.style.left = "-9999px";
    document.body.appendChild(area);
    area.select();
    area.setSelectionRange(0, area.value.length);
    const copied = document.execCommand("copy");
    document.body.removeChild(area);
    return copied;
  } catch {
    return false;
  }
}
