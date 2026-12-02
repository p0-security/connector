import {
  type AnyConnectorTRPCInstance,
  type ConnectorContext,
  newResourceHierarchyRouter,
  throwAssertNever,
} from "@p0security/connector-core";

import { ident, privilegeKeyword, tableIdent } from "../../sql/identifier.ts";
import {
  assertGrantableRole,
  assertNotConnectorRole,
  isDirectMember,
  listDatabases,
  newCommonPgPrimitives,
  roleExists,
  withMethodContext,
  withPgClient,
} from "../common/handler.ts";
import { SCHEMA_PRIVILEGES, TABLE_PRIVILEGES, spec } from "./definition.ts";

export const router = (t: AnyConnectorTRPCInstance) =>
  newResourceHierarchyRouter(t, spec, (ctx: ConnectorContext) => {
    return {
      ...newCommonPgPrimitives(ctx),

      async addPolicyToResource(context, resourceBody, policy) {
        return await withMethodContext(
          ctx,
          context,
          { resourceBody, policy },
          async ({ client, logger }) => {
            await assertNotConnectorRole(client, context, [resourceBody]);
            const type = policy.type;
            switch (type) {
              case "role": {
                await assertGrantableRole(client, policy.rolename);
                await client.raw(
                  `GRANT ${ident(policy.rolename)} TO ${ident(resourceBody)}`
                );
                break;
              }
              case "schema-privilege": {
                await client.raw(
                  `GRANT ${privilegeKeyword(policy.privilege, SCHEMA_PRIVILEGES)} ON SCHEMA ${ident(policy.schema)} TO ${ident(resourceBody)}`
                );
                break;
              }
              case "table-privilege": {
                await client.raw(
                  `GRANT ${privilegeKeyword(policy.privilege, TABLE_PRIVILEGES)} ON TABLE ${tableIdent(policy.table)} TO ${ident(resourceBody)}`
                );
                break;
              }
              default: {
                throw throwAssertNever(type);
              }
            }
            logger.info("granted policy to Postgres resource");
          }
        );
      },

      async removePolicyFromResource(context, resourceBody, policy) {
        return await withMethodContext(
          ctx,
          context,
          { resourceBody, policy },
          async ({ client, logger }) => {
            await assertNotConnectorRole(client, context, [resourceBody]);
            // A dropped role, schema or table took its privileges with it
            if (!(await roleExists(client, resourceBody))) {
              logger.info("Postgres resource already dropped");
              return;
            }
            let revoked = false;
            const type = policy.type;
            switch (type) {
              case "role": {
                if (
                  await isDirectMember(client, policy.rolename, resourceBody)
                ) {
                  await client.raw(
                    `REVOKE ${ident(policy.rolename)} FROM ${ident(resourceBody)}`
                  );
                  revoked = true;
                }
                break;
              }
              case "schema-privilege": {
                const schema = await client.raw<{ rows: unknown[] }>(
                  "SELECT 1 FROM pg_namespace WHERE nspname = ?",
                  [policy.schema]
                );
                if (schema.rows.length > 0) {
                  await client.raw(
                    `REVOKE ${privilegeKeyword(policy.privilege, SCHEMA_PRIVILEGES)} ON SCHEMA ${ident(policy.schema)} FROM ${ident(resourceBody)}`
                  );
                  revoked = true;
                }
                break;
              }
              case "table-privilege": {
                const table = tableIdent(policy.table);
                const found = await client.raw<{
                  rows: { found: boolean }[];
                }>("SELECT to_regclass(?) IS NOT NULL AS found", [table]);
                if (found.rows[0]?.found) {
                  await client.raw(
                    `REVOKE ${privilegeKeyword(policy.privilege, TABLE_PRIVILEGES)} ON TABLE ${table} FROM ${ident(resourceBody)}`
                  );
                  revoked = true;
                }
                break;
              }
              default: {
                throw throwAssertNever(type);
              }
            }
            logger.info(
              revoked
                ? "revoked policy from Postgres resource"
                : "Postgres resource no longer holds the policy"
            );
          }
        );
      },

      async list({ type, context }) {
        const { host, port } = context;
        const logger = ctx.logger.child({ host, port, type });
        return await withPgClient(context, logger, async (client) => {
          switch (type) {
            case "database":
              return await listDatabases(client, logger);
            default:
              throw throwAssertNever(type);
          }
        });
      },
    };
  });
