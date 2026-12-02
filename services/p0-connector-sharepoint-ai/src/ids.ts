/**
 * The shapes of the IDs this connector writes into Microsoft Graph paths.
 *
 * Every ID is checked before it reaches a URL: a `/` or `?` in an interpolated
 * site ID would point a call made with `Sites.FullControl.All` at a different
 * Graph path. Patterns are anchored and wildcard-free.
 */

const GUID_PATTERN =
  "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}";

/** An Entra client ID or object ID. */
const GUID = new RegExp(`^${GUID_PATTERN}$`, "i");

/** Graph's composite site ID, `<host>,<site collection id>,<web id>`, lowercased.
 * Commercial SharePoint Online only: sovereign clouds use other hosts. */
const SITE_ID = new RegExp(
  `^[a-z0-9-]+\\.sharepoint\\.com,${GUID_PATTERN},${GUID_PATTERN}$`
);

/** The host of a OneDrive personal site, for which there's a site ID too. */
const PERSONAL_HOST = /-my\.sharepoint\.com$/;

/** Name of a per-grant app: `p0a-`, an adjective, an animal and eight hex
 * characters. Copied from the Microsoft Entra ID (AI) connector's
 * `AGENTIC_IDENTITY_NAME`, not imported. */
const PER_GRANT_APP_NAME = /^p0a-[a-z]+-[a-z]+-[0-9a-f]{8}$/;

/** Keeps the name a fixed shape rather than a free string. */
const MAX_PER_GRANT_APP_NAME_LENGTH = 64;

export const isGuid = (value: string): boolean => GUID.test(value);

/** Whether an app's `uniqueName` is a per-grant app's. */
export const isPerGrantAppName = (name: string | undefined): boolean =>
  name !== undefined &&
  name.length <= MAX_PER_GRANT_APP_NAME_LENGTH &&
  PER_GRANT_APP_NAME.test(name);

/**
 * The site ID in the one spelling this connector uses, or `undefined` when
 * it isn't a commercial SharePoint Online site ID at all. Graph spells the
 * GUIDs in either case.
 */
export const siteKey = (siteId: string): string | undefined => {
  const key = siteId.toLowerCase();
  return SITE_ID.test(key) ? key : undefined;
};

/** Whether a site ID names a OneDrive personal site by its host. */
export const isPersonalHost = (key: string): boolean =>
  PERSONAL_HOST.test(key.split(",")[0] ?? "");
