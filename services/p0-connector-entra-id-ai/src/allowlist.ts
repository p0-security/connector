// modelled on services/p0-connector-argocd/src/allowlist.ts, with an
// exact-match list in place of a regex
import type { Logger } from "@p0security/connector-core";
import { ConnectorError } from "@p0security/connector-core";

/**
 * The environment variable that holds the Microsoft Graph app roles a
 * per-grant app may receive, as a comma-separated list of role values
 * (`User.Read.All,Group.Read.All`). The customer's Terraform sets it. P0
 * never sends it, so nothing in a call can widen it.
 */
export const APP_ROLE_ALLOWLIST_ENV = "P0_APP_ROLE_ALLOWLIST";

/**
 * `P0_APP_ROLE_ALLOWLIST`, read now. Entries are trimmed and empty ones
 * dropped. Matching is exact, so a role value is never treated as a pattern.
 * `undefined` when the variable is unset or lists nothing.
 */
const readAllowlist = (): ReadonlySet<string> | undefined => {
  const entries = (process.env[APP_ROLE_ALLOWLIST_ENV] ?? "")
    .split(",")
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0);
  return entries.length > 0 ? new Set(entries) : undefined;
};

/**
 * Refuses, with a `validation_error`, any role this install doesn't allow.
 * Fails closed: an unset or empty allowlist refuses every role.
 *
 * Read on every call, before any call to Graph. Removing roles never comes
 * here: taking access away mustn't depend on the allowlist still listing it.
 */
export const assertAllowedAppRoles = (
  roles: readonly string[],
  { requestId, logger }: { requestId: string; logger: Logger }
): void => {
  if (roles.length === 0) return;
  const allowlist = readAllowlist();
  if (!allowlist) {
    // Every grant fails until someone fixes the connector's setup, so the
    // customer's own logs say so.
    logger.warn(
      { requestId },
      "the app role allowlist is unset, so every app role is refused"
    );
    throw new ConnectorError({
      type: "validation_error",
      message: `The Microsoft Entra ID (AI) connector refuses every app role: ${APP_ROLE_ALLOWLIST_ENV} isn't set on its Container App. Run terraform apply again on the configuration you installed it with, which sets it to the directory's allowed app roles.`,
      payload: { requestId },
    });
  }
  const refused = roles.filter((role) => !allowlist.has(role));
  if (refused.length > 0) {
    throw new ConnectorError({
      type: "validation_error",
      message: `This Microsoft Entra ID (AI) connector doesn't allow the app role${refused.length > 1 ? "s" : ""} ${refused.join(", ")}. To allow ${refused.length > 1 ? "them" : "it"}, remove the directory from Microsoft Entra ID (AI) in P0 and add it again with ${refused.length > 1 ? "them" : "it"} in its allowed app roles.`,
      payload: { requestId, refused: refused.join(",") },
    });
  }
};
