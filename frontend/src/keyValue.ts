// Keys stored as one colon-joined value get a field per part (#140); the scan stages split them the same way.
export const KEY_PARTS: Record<string, string[]> = {
  cloud_aws: ["Access key ID", "Secret access key"],
  cloud_azure: ["Tenant ID", "Client ID", "Client secret", "Subscription ID"],
};

/** The value to store for a key from what was typed in its fields, or an error message. */
export function keyValue(name: string, parts: string[]): { value: string } | { error: string } {
  const p = parts.map((x) => x.trim());
  if (KEY_PARTS[name]) {
    if (p.some((x) => x.includes(":"))) return { error: "A part can't contain ':' (the parts are joined with it)" };
    return { value: p.join(":") };
  }
  if (name === "cloud_gcp") {
    try {
      return { value: JSON.stringify(JSON.parse(p[0])) };   // one line: stored values can't hold line breaks
    } catch {
      return { error: "Paste the whole service-account JSON file" };
    }
  }
  if (name === "censys" && p[0].includes(":")) return { error: "Censys no longer issues API IDs and secrets: paste a personal access token" };
  return { value: p[0] };
}
