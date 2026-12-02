/**
 * The shapes a per-grant app registration is allowed to take, in one place.
 *
 * P0's control plane chooses the app's name and the federated subject that may
 * sign in as it. Both are re-checked here, inside the customer-hosted
 * connector, because a compromised control plane is exactly the case the check
 * exists for. Every pattern is anchored, bounded and wildcard-free.
 *
 * The name and subject patterns are copied from
 * packages/gcloud/src/agentic-identity/naming.ts, not imported, so this
 * connector depends on no GCP code.
 */

/** Name of a per-grant app: `p0a-`, an adjective, an animal and eight hex
 * characters, e.g. `p0a-agile-otter-1f2e3d4c`. Written to both `displayName`
 * and `uniqueName`. */
export const AGENTIC_IDENTITY_NAME = /^p0a-[a-z]+-[a-z]+-[0-9a-f]{8}$/;

/** Keeps the name a fixed shape rather than a free string. The app's names are
 * far shorter. */
const MAX_NAME_LENGTH = 64;

/** The federated subject a per-grant app trusts: the gateway's own access
 * subject for one MCP backend in one session, `mcps/<backendId>/<hash>`, as
 * on GCP.
 *
 * The gateway signs this subject into its own token, so a requester cannot
 * choose it. The session and actor are hashed so that a P0 session identifier
 * never lands in a customer-readable app registration. */
export const AGENTIC_IDENTITY_SUBJECT =
  /^mcps\/[A-Za-z0-9._-]{1,64}\/([0-9a-f]{16})$/;

/** An Entra client ID or object ID. Checked before any ID is written into a
 * Graph path, since a quote or a slash there would point the call elsewhere. */
const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export const isAgenticIdentityName = (name: string | undefined): boolean =>
  name !== undefined &&
  name.length <= MAX_NAME_LENGTH &&
  AGENTIC_IDENTITY_NAME.test(name);

export const isAgenticIdentitySubject = (subject: string): boolean =>
  AGENTIC_IDENTITY_SUBJECT.test(subject);

export const isGuid = (value: string): boolean => GUID.test(value);

/**
 * The name of the federated credential a subject gets: `p0-` and the subject's
 * hash. Credential names allow only letters, digits, `-` and `_`, which the
 * subject's `/` and a backend ID's `.` aren't.
 *
 * @throws if `subject` isn't an agentic identity subject. Callers check first.
 */
export const federatedCredentialName = (subject: string): string => {
  const match = AGENTIC_IDENTITY_SUBJECT.exec(subject);
  if (!match) throw new Error("Not an agentic identity subject");
  return `p0-${match[1]}`;
};
