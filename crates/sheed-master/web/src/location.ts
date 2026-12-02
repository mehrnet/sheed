import { locale, tOr } from "./i18n";

let regionNames: { locale: string; names: Intl.DisplayNames } | null = null;

export function countryLabel(code: string | null | undefined, fallback?: string | null): string {
  const value = code?.trim();
  if (!value) return fallback?.trim() ?? "";
  try {
    if (!regionNames || regionNames.locale !== locale()) {
      regionNames = {
        locale: locale(),
        names: new Intl.DisplayNames([locale()], { type: "region" }),
      };
    }
    return regionNames.names.of(value.toUpperCase()) ?? fallback?.trim() ?? value;
  } catch {
    return fallback?.trim() ?? value;
  }
}

function slug(value: string): string {
  return value
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "");
}

export function cityLabel(city: string): string {
  const value = city.trim();
  return value ? tOr(`location.city.${slug(value)}`, value) : "";
}

export function locationLabel(node: {
  display_name?: string | null;
  country?: string | null;
  country_name?: string | null;
}): string {
  const storedCountry = node.country_name?.trim() ?? "";
  const raw = node.display_name?.trim() ?? "";
  const country = countryLabel(node.country, storedCountry);

  if (raw && storedCountry && !raw.startsWith(storedCountry) && !raw.includes("·")) {
    // Preserve an operator-provided custom display name.
    return raw;
  }

  let city = "";
  if (raw.includes("·")) {
    city = raw.split("·").slice(1).join("·").trim();
  } else if (raw && storedCountry && raw.startsWith(storedCountry)) {
    city = raw.slice(storedCountry.length).trim().replace(/^[-·]\s*/, "");
  } else if (raw && !storedCountry) {
    city = raw;
  }

  return [country, cityLabel(city)].filter(Boolean).join(" · ");
}
