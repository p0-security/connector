/**
 * The shapes a per-grant agent identity's name, ID and sponsor may take, in
 * one place.
 *
 * P0's control plane chooses the agent identity's name and its sponsor. Both
 * are re-checked here, inside the customer-hosted connector, because a
 * compromised control plane is exactly the case the check exists for. Every
 * pattern is anchored, bounded and wildcard-free.
 */

/** Name of a per-grant agent identity: `p0a-`, an adjective, an animal and
 * eight hex characters, e.g. `p0a-agile-otter-1f2e3d4c`. */
export const AGENTIC_IDENTITY_NAME = /^p0a-[a-z]+-[a-z]+-[0-9a-f]{8}$/;

/** Keeps the name a fixed shape rather than a free string. The names are far
 * shorter. */
const MAX_NAME_LENGTH = 64;

/** An Entra client ID or object ID. Checked before any ID is written into a
 * Graph path, since a quote or a slash there would point the call elsewhere. */
const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** A user principal name: a local part, `@` and a domain. No `/`, `?`, `#`
 * or quote, so it can't point a Graph path elsewhere. */
const UPN = /^[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$/;

/** Entra caps a user principal name at 113 characters. */
const MAX_UPN_LENGTH = 113;

export const isAgenticIdentityName = (name: string | undefined): boolean =>
  name !== undefined &&
  name.length <= MAX_NAME_LENGTH &&
  AGENTIC_IDENTITY_NAME.test(name);

export const isGuid = (value: string): boolean => GUID.test(value);

export const isUserPrincipalName = (value: string): boolean =>
  value.length <= MAX_UPN_LENGTH && UPN.test(value);
