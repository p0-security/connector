import {
  type ConnectorContext,
  ConnectorError,
  type ConnectorErrorData,
  type Logger,
} from "@p0security/connector-core";
import type { Knex } from "knex";
import { escapeLiteral } from "pg";

import { getConfig } from "../../clouds/index.ts";
import { newClient } from "../../dbclient.ts";
import {
  deleteGrantSecret,
  generateGrantPassword,
  grantSecretRef,
  hasGrantSecret,
  renderScramVerifier,
  writeGrantSecret,
} from "../../grant-secret.ts";
import { callPostgres } from "../../postgres/errors.ts";
import { ident } from "../../sql/identifier.ts";
import type { PgClientParams, PgRequestContext } from "./definition.ts";

/** Runs SQL. Each call goes through {@link callPostgres}, so a PostgreSQL
 * failure arrives as a typed {@link ConnectorError}. */
export type PgClient = {
  raw: <R = { rows: unknown[] }>(
    sql: string,
    bindings?: readonly Knex.RawBinding[]
  ) => Promise<R>;
};

/** Whether a role with this name already exists in the database. */
export const roleExists = async (
  client: PgClient,
  username: string
): Promise<boolean> => {
  const res = await client.raw(
    "SELECT rolname FROM pg_roles WHERE rolname = ?",
    [username]
  );
  return res.rows.length > 0;
};

/** Whether `GRANT role TO member` holds. False if either role is gone. */
export const isDirectMember = async (
  client: PgClient,
  role: string,
  member: string
): Promise<boolean> => {
  const res = await client.raw<{ rows: unknown[] }>(
    `SELECT 1 FROM pg_auth_members m
      JOIN pg_roles r ON r.oid = m.roleid
      JOIN pg_roles u ON u.oid = m.member
      WHERE r.rolname = ? AND u.rolname = ?`,
    [role, member]
  );
  return res.rows.length > 0;
};

// Utility statements take no bind parameters, so the timestamp is escaped inline
const renderValidUntil = (grantEndsAt: string): string =>
  `VALID UNTIL ${escapeLiteral(new Date(grantEndsAt).toISOString())}`;

// Grant only: revoke must never re-enable a `NOLOGIN` login
const renderLoginUntil = (grantEndsAt: string): string =>
  `WITH LOGIN ${renderValidUntil(grantEndsAt)}`;

const grantSecretManager = async (context: PgRequestContext) => {
  const { cloud, managerSecret } = context.db;
  return await getConfig(cloud).secretManager(managerSecret);
};

const extendLogin = (client: PgClient, username: string, grantEndsAt: string) =>
  client.raw(`ALTER ROLE ${ident(username)} ${renderLoginUntil(grantEndsAt)}`);

const moveLoginEnd = (
  client: PgClient,
  username: string,
  grantEndsAt: string
) =>
  client.raw(`ALTER ROLE ${ident(username)} ${renderValidUntil(grantEndsAt)}`);

/**
 * Returns the names whose permissions the connector's own identity holds:
 * itself (`p0User` and the session user), and any role whose privileges it inherits or can
 * `SET ROLE` to. Granting a role to one of these would widen the connector's
 * own permissions. From PG16 a role's creator is an admin-only member of it,
 * so `MEMBER` is too broad there and only `USAGE` and `SET` count. A superuser
 * already holds every permission, so the membership check is skipped for it.
 */
const connectorRolesSql = `SELECT rolname FROM pg_roles
  WHERE rolname = ANY(?::text[])
    AND (
      rolname IN (current_user, session_user)
      OR (
        NOT (SELECT rolsuper FROM pg_roles WHERE rolname = current_user)
        AND pg_has_role(current_user, oid,
          CASE WHEN current_setting('server_version_num')::int >= 160000
            THEN 'USAGE, SET' ELSE 'MEMBER' END)
      )
    )`;

/**
 * Rejects a grant to or from the connector's own identity, or to a role it
 * inherits. A manager named like `p0_manager` passes the `p0` prefix check,
 * so naming alone does not protect it.
 */
export const assertNotConnectorRole = async (
  client: PgClient,
  context: PgRequestContext,
  names: string[]
): Promise<void> => {
  const res = await client.raw<{ rows: { rolname: string }[] }>(
    connectorRolesSql,
    [names]
  );
  const [reserved] = [
    ...names.filter((name) => name === context.db.p0User),
    ...res.rows.map(({ rolname }) => rolname),
  ];
  if (reserved) {
    throw new ConnectorError({
      type: "validation_error",
      message: "Invalid Postgres role: the connector's own identity",
      payload: { rolename: reserved },
    });
  }
};

/**
 * The roles a `role` policy may grant: roles that cannot log in, are not
 * superuser, are not PostgreSQL's, RDS's or P0's own (`pg_*`, `rds*`, `p0*`),
 * and that the manager can grant. A superuser can grant any of them. Before
 * PostgreSQL 16 so can a manager with `CREATEROLE`, and otherwise the manager
 * needs `ADMIN OPTION` on the role. From 16 it can use only an `ADMIN OPTION`
 * that it, or a role whose privileges it inherits, holds.
 */
const grantableRolesSql = `SELECT r.rolname AS rolname
  FROM pg_roles r,
    (SELECT rolsuper, rolcreaterole FROM pg_roles
      WHERE rolname = current_user) me
  WHERE NOT r.rolcanlogin
    AND NOT r.rolsuper
    AND r.rolname !~ '^(pg_|rds|[pP]0)'
    AND (
      me.rolsuper
      OR CASE WHEN current_setting('server_version_num')::int >= 160000
        THEN EXISTS (
          SELECT 1 FROM pg_auth_members m
          WHERE m.roleid = r.oid AND m.admin_option
            AND pg_has_role(current_user, m.member, 'USAGE'))
        ELSE me.rolcreaterole
          OR pg_has_role(current_user, r.oid, 'MEMBER WITH ADMIN OPTION')
        END
    )`;

/** Lists the roles a `role` policy may grant. */
export const listGrantableRoles = async (client: PgClient, logger: Logger) => {
  const res = await client.raw<{ rows: { rolname: string }[] }>(
    grantableRolesSql
  );
  logger.debug({ count: res.rows.length }, "listed Postgres roles");
  return res.rows.map(({ rolname }) => ({ key: rolname, value: rolname }));
};

/**
 * Rejects a `role` policy whose role `listGrantableRoles` would not offer, so a
 * request cannot grant the connector's role or another P0-managed one.
 */
export const assertGrantableRole = async (
  client: PgClient,
  rolename: string
): Promise<void> => {
  const res = await client.raw<{ rows: unknown[] }>(
    `${grantableRolesSql} AND r.rolname = ?`,
    [rolename]
  );
  if (res.rows.length === 0) {
    throw new ConnectorError({
      type: "validation_error",
      message:
        "Invalid Postgres role: only the roles the connector lists as grantable can be granted",
      payload: { rolename },
    });
  }
};

/** Lists the instance's databases */
export const listDatabases = async (client: PgClient, logger: Logger) => {
  const res = await client.raw<{ rows: { datname: string }[] }>(
    `SELECT datname FROM pg_database WHERE datistemplate = false`
  );
  logger.debug({ count: res.rows.length }, "listed Postgres databases");
  return res.rows.map(({ datname }) => ({ key: datname, value: datname }));
};

/** Where `role` owns objects or holds privileges: databases, and shared objects. */
const dependentDatabases = async (
  client: PgClient,
  role: string
): Promise<{ databases: string[]; onSharedObjects: boolean }> => {
  // A shared object, such as a database, has `dbid` 0 and so no `datname`
  const res = await client.raw<{ rows: { datname: string | null }[] }>(
    `SELECT DISTINCT d.datname FROM pg_shdepend s
      LEFT JOIN pg_database d ON d.oid = s.dbid
      JOIN pg_roles r ON r.oid = s.refobjid
      WHERE s.refclassid = 'pg_authid'::regclass AND r.rolname = ?
      ORDER BY d.datname`,
    [role]
  );
  const databases = res.rows.flatMap(({ datname }) => datname ?? []);
  return { databases, onSharedObjects: databases.length < res.rows.length };
};

/** Drops a login or access role; on 2BP01, tells an admin how to clean up. */
const dropRole = async (
  client: PgClient,
  logger: Logger,
  role: string,
  kind: "role" | "user",
  extra: ConnectorErrorData["payload"] = {}
): Promise<void> => {
  const quoted = ident(role);
  try {
    await client.raw(`DROP ROLE IF EXISTS ${quoted}`);
  } catch (error) {
    if (
      !(error instanceof ConnectorError) ||
      error.data.payload.sqlState !== "2BP01"
    ) {
      throw error;
    }
    // A failed lookup must not hide the 2BP01: the cleanup works without the list
    const { databases, onSharedObjects } = await dependentDatabases(
      client,
      role
    ).catch(() => ({ databases: [], onSharedObjects: false }));
    logger.warn(
      { databases, onSharedObjects },
      "PostgreSQL refused the drop: the role has dependents"
    );
    const where =
      databases.length > 0
        ? ` in these databases: ${databases.join(", ")}. In each of them`
        : ". In each database where it does";
    throw new ConnectorError({
      type: "dependency_violation",
      message: `PostgreSQL could not drop the ${kind} ${quoted}, because it still owns objects or holds privileges${where}, run: REASSIGN OWNED BY ${quoted} TO <new owner>; DROP OWNED BY ${quoted};`,
      payload: {
        [kind === "user" ? "username" : "rolename"]: role,
        databases: databases.join(", "),
        sqlState: "2BP01",
        ...extra,
      },
      cause: error,
    });
  }
};

/**
 * Runs `handler` with a Postgres client and a logger scoped to the request's
 * database and the supplied fields.
 */
export const withMethodContext = async <O>(
  ctx: ConnectorContext,
  context: PgRequestContext,
  logFields: Record<string, unknown>,
  handler: (methodContext: { client: PgClient; logger: Logger }) => Promise<O>
): Promise<O> => {
  const { host, port } = context.db;
  const logger = ctx.logger.child({ host, port, ...logFields });
  try {
    return await withPgClient(context.db, logger, async (client) =>
      handler({ client, logger })
    );
  } catch (error) {
    // The core's log names the route only, not the target
    if (
      error instanceof ConnectorError &&
      (error.data.payload.sqlState !== undefined ||
        error.data.payload.code !== undefined)
    ) {
      logger.warn(error.data.payload, "PostgreSQL refused the operation");
    }
    throw error;
  }
};

/**
 * Runs `handler` against a Postgres client built from `params`, closing the
 * client afterwards. Every statement goes through {@link callPostgres}.
 */
export const withPgClient = async <O>(
  params: PgClientParams,
  logger: Logger,
  handler: (client: PgClient) => Promise<O>
): Promise<O> => {
  const knexClient = await newClient(
    {
      host: params.host,
      port: params.port,
      database: params.database,
      user: params.p0User,
      managerSecret: params.managerSecret,
    },
    params.cloud
  );
  const client: PgClient = {
    raw: <R>(sql: string, bindings?: readonly Knex.RawBinding[]) =>
      callPostgres<R>(async () => {
        // With bindings, knex reads each `?` as a placeholder, so a call
        // without them passes none. Unannotated, knex types the result `any`.
        const pending =
          bindings === undefined
            ? knexClient.raw(sql)
            : knexClient.raw(sql, bindings);
        return await pending;
      }),
  };

  try {
    return await handler(client);
  } finally {
    await knexClient
      .destroy()
      .catch((error) =>
        logger.error({ error }, "failed to close Postgres client")
      );
  }
};

/**
 * The primitives that are identical across every Postgres access type: all of
 * them provision Postgres roles and bind them to each other. An access type
 * supplies only `addPolicyToResource`, `removePolicyFromResource` and `list`.
 */
export const newCommonPgPrimitives = (ctx: ConnectorContext) => ({
  /**
   * Marks users and resources as P0-managed by a `p0` name prefix.
   */
  validation: (_context: PgRequestContext) => {
    const isP0Prefixed = async (name: string): Promise<boolean> =>
      Boolean(name.match(/^[pP]0/));

    const resource = {
      resourceIsNamespacedById: isP0Prefixed,
      resourceIsNamespacedByBody: isP0Prefixed,
    };

    const user = {
      userIsNamespacedById: isP0Prefixed,
      userIsNamespacedByBody: isP0Prefixed,
    };

    return {
      user,
      resource,
    };
  },

  /**
   * Read-only, because revoke calls it too.
   *
   * A login without its secret counts as missing. Nobody can have read its
   * password, so `createUser` can safely set a new one.
   */
  getUser: async (context: PgRequestContext, username: string) =>
    await withMethodContext(
      ctx,
      context,
      { username },
      async ({ client, logger }) => {
        const exists = await roleExists(client, username);
        logger.debug({ exists }, "checked whether Postgres user exists");
        if (!exists) return null;
        const secrets = await grantSecretManager(context);
        if (
          !(await hasGrantSecret(secrets, grantSecretRef(context, username)))
        ) {
          logger.warn("Postgres user has no grant secret");
          return null;
        }
        await assertNotConnectorRole(client, context, [username]);
        return username;
      }
    ),

  /**
   * The secret is written before the password is set, and deleted if either
   * step fails. A secret then always holds its login's current password, and
   * a failed call leaves the login looking missing to `getUser`.
   */
  createUser: async (context: PgRequestContext, username: string) =>
    await withMethodContext(
      ctx,
      context,
      { username },
      async ({ client, logger }) => {
        const { grantEndsAt } = context;
        await assertNotConnectorRole(client, context, [username]);
        const secrets = await grantSecretManager(context);
        const ref = grantSecretRef(context, username);
        const password = generateGrantPassword();
        const options = `${renderLoginUntil(grantEndsAt)} PASSWORD ${escapeLiteral(renderScramVerifier(password))}`;
        try {
          await writeGrantSecret(secrets, ref, password);
          const verb = (await roleExists(client, username))
            ? "ALTER"
            : "CREATE";
          await client.raw(`${verb} ROLE ${ident(username)} ${options}`);
        } catch (error) {
          await deleteGrantSecret(secrets, ref).catch((deleteError: unknown) =>
            logger.error(
              { error: deleteError },
              "failed to delete grant secret after a failed provision"
            )
          );
          throw error;
        }
        logger.info({ grantEndsAt }, "provisioned Postgres user");
        return username;
      }
    ),

  /**
   * `VALID UNTIL` and `REVOKE` act only at the next sign-in or statement, so
   * open sessions are ended before the drop. `NOLOGIN` comes first, so no new
   * session starts in between. Install validation's `signal_backend` step
   * already checks that the manager may end sessions.
   *
   * Refuses the connector's own identity and any role the connector inherits:
   * dropping either would strip the connector's own permissions.
   */
  deleteUser: async (context: PgRequestContext, username: string) =>
    await withMethodContext(
      ctx,
      context,
      { username },
      async ({ client, logger }) => {
        await assertNotConnectorRole(client, context, [username]);
        // A session that survives must not keep the login alive, so the
        // drop goes ahead and the failure is thrown after it.
        let sessionsError: ConnectorError | undefined;
        if (await roleExists(client, username)) {
          await client.raw(`ALTER ROLE ${ident(username)} NOLOGIN`);
          try {
            const res = await client.raw<{
              rows: { pid: number; ended: boolean }[];
            }>(
              "SELECT pid, pg_terminate_backend(pid) AS ended FROM pg_stat_activity WHERE usename = ?",
              [username]
            );
            const unsignaled = res.rows
              .filter((row) => !row.ended)
              .map((row) => row.pid);
            // `pg_terminate_backend` also returns false for a session that
            // exited on its own after the scan, so only one still listed
            // counts. This is a new statement, so it reads a fresh
            // `pg_stat_activity` snapshot.
            const notEnded =
              unsignaled.length === 0
                ? 0
                : (
                    await client.raw<{ rows: { pid: number }[] }>(
                      "SELECT pid FROM pg_stat_activity WHERE pid = ANY(?::int[])",
                      [unsignaled]
                    )
                  ).rows.length;
            if (notEnded > 0) {
              sessionsError = new ConnectorError({
                type: "unknown",
                message:
                  "Dropped the user, but failed to end its open sessions",
                payload: { username, notEnded },
              });
            }
          } catch (error) {
            sessionsError = new ConnectorError({
              type: "unknown",
              message: "Dropped the user, but failed to end its open sessions",
              payload: { username },
              cause: error,
            });
          }
        }
        await dropRole(client, logger, username, "user", {
          sessionsNotEnded: sessionsError !== undefined,
        });
        logger.info("dropped Postgres user");
        const secrets = await grantSecretManager(context);
        await deleteGrantSecret(secrets, grantSecretRef(context, username));
        logger.info("deleted grant secret");
        if (sessionsError) throw sessionsError;
      }
    ),

  /**
   * Creates the access resource's role, if it does not already exist. Unlike a
   * user's role, this one cannot log in; it only carries granted policies.
   */
  createResource: async (context: PgRequestContext, rolename: string) =>
    await withMethodContext(
      ctx,
      context,
      { rolename },
      async ({ client, logger }) => {
        await assertNotConnectorRole(client, context, [rolename]);
        if (!(await roleExists(client, rolename))) {
          await client.raw(`CREATE ROLE ${ident(rolename)}`);
          logger.info("created Postgres role");
        }
        return rolename;
      }
    ),

  /** Drops the access resource's role. */
  deleteResource: async (context: PgRequestContext, rolename: string) =>
    await withMethodContext(
      ctx,
      context,
      { rolename },
      async ({ client, logger }) => {
        await assertNotConnectorRole(client, context, [rolename]);
        await dropRole(client, logger, rolename, "role");
        logger.info("dropped Postgres role");
      }
    ),

  /** Grants the access resource's role to the user, conferring its policies. */
  bindResourceToUser: async (
    context: PgRequestContext,
    rolename: string,
    username: string
  ) =>
    await withMethodContext(
      ctx,
      context,
      { rolename, username },
      async ({ client, logger }) => {
        await assertNotConnectorRole(client, context, [rolename, username]);
        await client.raw(`GRANT ${ident(rolename)} TO ${ident(username)}`);
        await extendLogin(client, username, context.grantEndsAt);
        logger.info(
          { grantEndsAt: context.grantEndsAt },
          "granted Postgres role to user"
        );
      }
    ),

  /** Revokes the access resource's role from the user. */
  unbindResourceFromUser: async (
    context: PgRequestContext,
    rolename: string,
    username: string
  ) =>
    await withMethodContext(
      ctx,
      context,
      { rolename, username },
      async ({ client, logger }) => {
        await assertNotConnectorRole(client, context, [rolename, username]);
        if (await isDirectMember(client, rolename, username)) {
          await client.raw(`REVOKE ${ident(rolename)} FROM ${ident(username)}`);
          logger.info("revoked Postgres role from user");
        } else {
          logger.info("Postgres role already revoked from user");
        }
        // `VALID UNTIL` only, so a retried revoke keeps the login disabled
        if (await roleExists(client, username)) {
          await moveLoginEnd(client, username, context.grantEndsAt);
        }
      }
    ),
});
