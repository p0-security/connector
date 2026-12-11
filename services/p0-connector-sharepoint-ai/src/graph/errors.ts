// copy of services/p0-connector-entra-id-ai/src/graph/errors.ts, with this
// connector's permissions in the 403 message
import type { ConnectorErrorType } from "@p0security/connector-core";
import { ConnectorError } from "@p0security/connector-core";

/** Contextual fields attached to every {@link ConnectorError} this module raises. */
export type GraphErrorPayload = Record<string, boolean | number | string>;

/**
 * The HTTP status behind a Microsoft Graph failure, or `undefined` when the
 * call never reached Graph at all.
 *
 * The SDK's `GraphError` carries it on `statusCode`, and sets `-1` when it has
 * none.
 */
export const statusOf = (error: unknown): number | undefined => {
  const status =
    typeof error === "object" && error !== null && "statusCode" in error
      ? error.statusCode
      : undefined;
  return typeof status === "number" && status > 0 ? status : undefined;
};

const messageOf = (error: unknown): string =>
  error instanceof Error ? error.message : String(error);

const FORBIDDEN_MESSAGE =
  "Microsoft Graph refused the request. The Microsoft SharePoint (AI) " +
  "connector's managed " +
  "identity needs the Sites.FullControl.All app role to manage site " +
  "permissions, and Application.Read.All to check who receives them. If it " +
  "lost either, run terraform apply again on the configuration you installed " +
  "it with.";

/**
 * Maps a Microsoft Graph failure onto a categorized {@link ConnectorError}.
 *
 * `payload` should carry the IDs the operator needs to find the object. For
 * `object_not_found` the convention is `query`, which is the field P0
 * surfaces.
 */
export const mapGraphError = (
  error: unknown,
  payload: GraphErrorPayload
): ConnectorError => {
  if (error instanceof ConnectorError) return error;

  const status = statusOf(error);
  const type: ConnectorErrorType =
    status === 429
      ? "rate_limited"
      : status === 404
        ? "object_not_found"
        : status === 403 || status === 401
          ? "insufficient_privileges"
          : status !== undefined && status >= 500
            ? "upstream_unavailable"
            : "unknown";

  return new ConnectorError({
    type,
    message:
      type === "insufficient_privileges" ? FORBIDDEN_MESSAGE : messageOf(error),
    payload,
    cause: error,
  });
};

/** Runs a Graph call, mapping any failure onto a categorized error. */
export const callGraph = async <T>(
  fn: () => Promise<T>,
  payload: GraphErrorPayload
): Promise<T> => {
  try {
    return await fn();
  } catch (error) {
    throw mapGraphError(error, payload);
  }
};
