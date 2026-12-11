import {
  ConnectorError,
  type ConnectorErrorOptions,
  createLogger,
} from "@p0security/connector-core";
import { z } from "zod";

const logger = createLogger();

type Failure = Pick<ConnectorErrorOptions, "message" | "type">;

const SIGN_IN_REFUSED: Failure = {
  type: "insufficient_privileges",
  message:
    "PostgreSQL refused the manager's sign-in. Check the username and password in the manager secret, and that the manager may connect to the target's database.",
};

const UNAVAILABLE: Failure = {
  type: "upstream_unavailable",
  message:
    "The connector could not reach PostgreSQL, or PostgreSQL did not answer in time. Check the network path from the connector to the target.",
};

const UNTRUSTED_CERTIFICATE: Failure = {
  type: "upstream_unavailable",
  message:
    "The connector could not verify PostgreSQL's TLS certificate for the target's host. Use the instance's or cluster's own RDS endpoint, which the RDS certificate covers, not a proxy, load balancer or other DNS name.",
};

const INTERNAL: Failure = {
  type: "unknown",
  message:
    "The connector failed with an internal error before PostgreSQL answered. Contact P0 support.",
};

const unmappedSqlState = (sqlState: string): Failure => ({
  type: "unknown",
  message: `PostgreSQL refused the operation with SQLSTATE ${sqlState}, which the connector does not map. Look up the code in the PostgreSQL error codes appendix, or contact P0 support.`,
});

const unmappedCode = (code: string): Failure => ({
  type: "unknown",
  message: `The PostgreSQL driver failed with the code ${code}, which the connector does not map. Contact P0 support.`,
});

/**
 * What each PostgreSQL failure means to P0, by SQLSTATE, or else by SQLSTATE
 * class, which is its first two characters. The messages reach end users, so
 * none quotes the server's message or the statement.
 *
 * https://www.postgresql.org/docs/current/errcodes-appendix.html
 */
const FAILURES: Record<string, Failure> = {
  "28P01": SIGN_IN_REFUSED,
  "28000": SIGN_IN_REFUSED,
  "42501": {
    type: "insufficient_privileges",
    message:
      "PostgreSQL refused the operation because the manager lacks a privilege it needs.",
  },
  "42704": {
    type: "object_not_found",
    message: "A role the operation names does not exist in PostgreSQL.",
  },
  "3D000": {
    type: "object_not_found",
    message: "The target's database does not exist in PostgreSQL.",
  },
  "42710": {
    type: "already_exists",
    message: "A role with this name already exists in PostgreSQL.",
  },
  "2BP01": {
    type: "dependency_violation",
    message:
      "PostgreSQL refused the operation because other objects depend on the role.",
  },
  // Connection exceptions.
  "08": UNAVAILABLE,
  // Out of resources, such as connection slots.
  "53": UNAVAILABLE,
  // A shutdown, or a statement the statement timeout cancelled.
  "57": UNAVAILABLE,
};

/** An error the server answered with: the driver gives it the SQLSTATE as
 * `code`, and a `severity` that no network or TLS error has. */
const serverError = z.object({
  code: z.string().regex(/^[0-9A-Z]{5}$/),
  severity: z.string(),
});

/** A network error's code: the connection was refused, dropped, timed out,
 * or its host did not resolve. */
const NETWORK_CODE =
  /^(ECONN[A-Z]+|ETIMEDOUT|ENOTFOUND|EAI_AGAIN|EPIPE|EHOSTUNREACH|ENETUNREACH)$/;

/** A TLS error's code, such as `SELF_SIGNED_CERT_IN_CHAIN` or
 * `ERR_TLS_CERT_ALTNAME_INVALID`. */
const CERTIFICATE_CODE = /^(ERR_TLS_|CERT_|UNABLE_TO_|DEPTH_ZERO_)|_CERT/;

const codedError = z.object({ code: z.string() });

/** pg's own errors for a connection that dropped or timed out. They carry no
 * code, so only the message tells them apart. knex puts `<sql> - ` before the
 * message of an error during a statement. */
const CONNECTION_LOST =
  /(^| - )(Connection terminated unexpectedly|timeout expired|Query read timeout|Client has encountered a connection error and is not queryable)$/;

/** knex's error when no connection came free in time. */
const poolTimeout = z.object({ name: z.literal("KnexTimeoutError") });

/**
 * Maps what PostgreSQL or its driver threw to the error P0 shows, without its
 * cause. The driver's message quotes the statement, which is not for end
 * users, so only the SQLSTATE or the error's code is kept, in the payload.
 *
 * An error without a SQLSTATE never got an answer from the server. A network
 * or TLS failure, a dropped connection, or a connection that never came
 * free, is unavailable. Any
 * other error, such as a bug, maps to undefined.
 */
const mapPostgresError = (error: unknown): ConnectorError | undefined => {
  if (error instanceof ConnectorError) return error;
  const sqlState = serverError.safeParse(error).data?.code;
  if (sqlState !== undefined) {
    const failure =
      FAILURES[sqlState] ??
      FAILURES[sqlState.slice(0, 2)] ??
      unmappedSqlState(sqlState);
    return new ConnectorError({ ...failure, payload: { sqlState } });
  }
  if (
    poolTimeout.safeParse(error).success ||
    (error instanceof Error && CONNECTION_LOST.test(error.message))
  ) {
    return new ConnectorError({ ...UNAVAILABLE, payload: {} });
  }
  const coded = codedError.safeParse(error);
  if (!coded.success) return undefined;
  const { code } = coded.data;
  const failure = NETWORK_CODE.test(code)
    ? UNAVAILABLE
    : CERTIFICATE_CODE.test(code)
      ? UNTRUSTED_CERTIFICATE
      : unmappedCode(code);
  return new ConnectorError({ ...failure, payload: { code } });
};

/** Like {@link callPostgres}, but types a bug too, as an internal error. */
export const toConnectorError = (error: unknown): ConnectorError =>
  mapPostgresError(error) ?? new ConnectorError({ ...INTERNAL, payload: {} });

/**
 * The error's stack frames, without the header that repeats its name and
 * message: the driver's message can quote the statement, on any of its
 * lines. A stack that does not start with that exact header is not logged.
 */
const stackFrames = (error: unknown) => {
  if (!(error instanceof Error) || error.stack === undefined) return undefined;
  const header = String(error);
  return error.stack.startsWith(header)
    ? error.stack.slice(header.length).replace(/^\n/, "")
    : undefined;
};

/**
 * Runs PostgreSQL calls, mapping any failure through {@link mapPostgresError}.
 * Every error inside it comes from PostgreSQL, so a network failure means
 * PostgreSQL is unreachable.
 */
export const callPostgres = async <T>(fn: () => Promise<T>): Promise<T> => {
  try {
    return await fn();
  } catch (error) {
    const failure = mapPostgresError(error);
    if (failure === undefined) throw error;
    if (failure !== error && failure.data.type === "unknown") {
      // The typed error has no cause, so this is the only trace
      logger.error(
        {
          ...failure.data.payload,
          errorName: error instanceof Error ? error.name : typeof error,
          stack: stackFrames(error),
        },
        "PostgreSQL call failed for a reason the connector does not map"
      );
    }
    throw failure;
  }
};
