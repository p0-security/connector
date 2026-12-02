import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { GRANT_SECRET_PREFIX } from "./fixtures.ts";
import {
  GRANT_ENDS_AT,
  PG_DATABASE,
  PG_HOST,
  PG_PORT,
  PG_USER,
  dropRole,
  newConnClient,
  newPgClient,
  newSqlConnClient,
} from "./setup.ts";

const context = {
  requestId: "test-request-id",
  grantEndsAt: GRANT_ENDS_AT,
  grantSecretPrefix: GRANT_SECRET_PREFIX,
  db: {
    host: PG_HOST,
    database: PG_DATABASE,
    port: PG_PORT,
    p0User: PG_USER,
    managerSecret:
      "p0/install/postgres/vpc-0a1b2c3d4e5f67890/test-target/p0manager",
    cloud: "localhost" as const,
  },
};

const rootClient = newPgClient();

const ownsObjectsIn = (
  payload: { rolename: string } | { username: string }
) => ({
  data: {
    type: "dependency_violation",
    payload: { ...payload, databases: PG_DATABASE },
  },
});

const canLogin = async (role: string) => {
  const { rows } = await rootClient.raw<{ rows: { rolcanlogin: boolean }[] }>(
    "SELECT rolcanlogin FROM pg_roles WHERE rolname = ?",
    [role]
  );
  return rows[0]?.rolcanlogin;
};

describe.skipIf("CI" in process.env)(
  "Postgres revoke retry Integration Test",
  () => {
    describe("role access, after the login's drop failed", () => {
      const SOURCE = "test_retry_source";
      const LOGIN = "p0_retry_login";
      const RESOURCE = "p0_retry_resource";
      const TABLE = "test_retry_owned";
      const policies = [{ type: "role" as const, rolename: SOURCE }];
      const client = newConnClient();

      const revokeSteps = async () => {
        await client.identifyUser({ userBody: LOGIN, context });
        await client.unbindAccessResource({
          userId: LOGIN,
          userBody: LOGIN,
          resourceId: RESOURCE,
          context,
        });
        await client.removePoliciesFromResource({
          resourceId: RESOURCE,
          policies,
          context,
        });
        await client.deleteAccessResource({ resourceId: RESOURCE, context });
      };
      const deleteLogin = () =>
        client.deleteUser({ userId: LOGIN, userBody: LOGIN, context });

      beforeAll(async () => {
        await rootClient.raw(`CREATE ROLE ??`, [SOURCE]).catch(() => {});
        await client.provisionUser({ userBody: LOGIN, context });
        await client.createAccessResource({ resourceBody: RESOURCE, context });
        await client.addPoliciesToResource({
          resourceId: RESOURCE,
          policies,
          context,
        });
        await client.bindAccessResource({
          userId: LOGIN,
          userBody: LOGIN,
          resourceId: RESOURCE,
          context,
        });
        // As if the grantee created a table while signed in as the login
        await rootClient.raw(`CREATE TABLE ?? (id int)`, [TABLE]);
        await rootClient.raw(`ALTER TABLE ?? OWNER TO ??`, [TABLE, LOGIN]);
      });

      afterAll(async () => {
        await rootClient.raw(`DROP TABLE IF EXISTS ??`, [TABLE]);
        await dropRole(RESOURCE);
        await dropRole(LOGIN);
        await dropRole(SOURCE);
      });

      it("fails the first revoke at the login's drop, with the login disabled", async () => {
        await revokeSteps();
        await expect(deleteLogin()).rejects.toMatchObject(
          ownsObjectsIn({ username: LOGIN })
        );
        expect(await canLogin(LOGIN)).toBe(false);
        expect(await canLogin(RESOURCE)).toBeUndefined();
      });

      it("retries every finished step without an error, and keeps the login disabled", async () => {
        await revokeSteps();
        expect(await canLogin(LOGIN)).toBe(false);
        await expect(deleteLogin()).rejects.toMatchObject(
          ownsObjectsIn({ username: LOGIN })
        );
      });

      it("drops the login on the retry after an admin moves its objects", async () => {
        await rootClient.raw(`REASSIGN OWNED BY ?? TO ??`, [LOGIN, PG_USER]);
        await rootClient.raw(`DROP OWNED BY ??`, [LOGIN]);
        await revokeSteps();
        await deleteLogin();
        expect(await canLogin(LOGIN)).toBeUndefined();
      });
    });

    describe("role access, when the access role owns objects", () => {
      const LOGIN = "p0_owner_login";
      const RESOURCE = "p0_owner_resource";
      const TABLE = "test_owner_owned";
      const client = newConnClient();

      beforeAll(async () => {
        await client.provisionUser({ userBody: LOGIN, context });
        await client.createAccessResource({ resourceBody: RESOURCE, context });
        await client.bindAccessResource({
          userId: LOGIN,
          userBody: LOGIN,
          resourceId: RESOURCE,
          context,
        });
        // As if the grantee ran `SET ROLE` before it created a table
        await rootClient.raw(`CREATE TABLE ?? (id int)`, [TABLE]);
        await rootClient.raw(`ALTER TABLE ?? OWNER TO ??`, [TABLE, RESOURCE]);
      });

      afterAll(async () => {
        await rootClient.raw(`DROP TABLE IF EXISTS ??`, [TABLE]);
        await dropRole(RESOURCE);
        await dropRole(LOGIN);
      });

      it("names the access role and its database when its drop fails", async () => {
        await client.unbindAccessResource({
          userId: LOGIN,
          userBody: LOGIN,
          resourceId: RESOURCE,
          context,
        });
        await expect(
          client.deleteAccessResource({ resourceId: RESOURCE, context })
        ).rejects.toMatchObject(ownsObjectsIn({ rolename: RESOURCE }));
      });
    });

    describe("sql access, after its schema or table was dropped", () => {
      const LOGIN = "p0_retry_sql_login";
      const RESOURCE = "p0_retry_sql_resource";
      const SCHEMA = "test_retry_schema";
      const policies = [
        {
          type: "schema-privilege" as const,
          privilege: "USAGE",
          schema: SCHEMA,
        },
        {
          type: "table-privilege" as const,
          privilege: "SELECT",
          table: `${SCHEMA}.invoices`,
        },
      ];
      const client = newSqlConnClient();

      beforeAll(async () => {
        await rootClient.raw(`CREATE SCHEMA ??`, [SCHEMA]);
        await rootClient.raw(`CREATE TABLE ??.invoices (id int)`, [SCHEMA]);
        await client.provisionUser({ userBody: LOGIN, context });
        await client.createAccessResource({ resourceBody: RESOURCE, context });
        await client.addPoliciesToResource({
          resourceId: RESOURCE,
          policies,
          context,
        });
        await client.bindAccessResource({
          userId: LOGIN,
          userBody: LOGIN,
          resourceId: RESOURCE,
          context,
        });
      });

      afterAll(async () => {
        await rootClient.raw(`DROP SCHEMA IF EXISTS ?? CASCADE`, [SCHEMA]);
        await dropRole(RESOURCE);
        await dropRole(LOGIN);
      });

      it("revokes without an error after the schema and table are dropped", async () => {
        await rootClient.raw(`DROP SCHEMA ?? CASCADE`, [SCHEMA]);
        await client.unbindAccessResource({
          userId: LOGIN,
          userBody: LOGIN,
          resourceId: RESOURCE,
          context,
        });
        await client.removePoliciesFromResource({
          resourceId: RESOURCE,
          policies,
          context,
        });
        await client.deleteAccessResource({ resourceId: RESOURCE, context });
        await client.deleteUser({ userId: LOGIN, userBody: LOGIN, context });
        expect(await canLogin(LOGIN)).toBeUndefined();
      });
    });
  }
);
