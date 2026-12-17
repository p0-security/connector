// modelled on services/p0-connector-google-drive-ai/src/accesses/resource/handler.ts
import type {
  AnyConnectorTRPCInstance,
  ConnectorContext,
  Logger,
  ResourceRootConnectorPrimitives,
  ResourceRootSchemaOf,
} from "@p0security/connector-core";
import {
  ConnectorError,
  newResourceRootRouter,
} from "@p0security/connector-core";

import { isGuid } from "../../ids.ts";
import { spec } from "./definition.ts";

type SiteSchema = ResourceRootSchemaOf<typeof spec>;

/** Refuses a call this connector doesn't serve yet. */
const newUnsupported = (call: string) =>
  new ConnectorError({
    type: "validation_error",
    message: `The Microsoft SharePoint (AI) connector doesn't ${call} yet.`,
    payload: {},
  });

/**
 * The SharePoint grant path.
 *
 * One application permission per grant, on the requested site, for the
 * per-grant agent identity the Microsoft Entra Agent ID (AI) connector made.
 *
 * Exported separately from {@link router} so the primitives can be driven
 * directly in tests.
 */
export const newSitePrimitives = (
  logger: Logger
): ResourceRootConnectorPrimitives<SiteSchema> => {
  return {
    validation: () => {
      // A client ID is a GUID and carries no namespace, so this only checks the
      // shape it must have to be written into a Graph path.
      const isClientId = async (clientId: string) => isGuid(clientId);
      return {
        user: {
          userIsNamespacedById: isClientId,
          userIsNamespacedByBody: isClientId,
        },
      };
    },

    /**
     * Returns its argument unchanged.
     *
     * The grantee is created by the Microsoft Entra Agent ID (AI) connector, not here, so
     * there is nothing to look up. Returning the client ID, never null, is
     * also what makes `createUser` below unreachable.
     */
    getUser: async (_context, clientId) => clientId,

    /**
     * Always throws.
     *
     * The framework's `provisionUser` is get-or-create and `getUser` never
     * returns null, so nothing reaches this. Dead code inside a security
     * perimeter is a liability, so this fails loudly and says why.
     */
    createUser: (context, clientId) => {
      throw new ConnectorError({
        type: "unknown",
        message:
          "The Microsoft SharePoint (AI) connector doesn't create agent identities. P0's Microsoft Entra Agent ID (AI) connector creates the grant's agent identity before the grant runs.",
        payload: { requestId: context.requestId, clientId },
      });
    },

    /**
     * A no-op. The agent identity is the Microsoft Entra Agent ID (AI)
     * connector's to delete. Revocation doesn't come through here either: it
     * is `setPoliciesForUser` with a `null` role.
     */
    deleteUser: async (context, userId) => {
      logger.debug(
        { requestId: context.requestId, userId },
        "deleteUser does nothing here, because the Microsoft Entra Agent ID (AI) connector deletes the agent identity"
      );
    },

    setPoliciesForUser: async () => {
      throw newUnsupported("grant or revoke sites");
    },

    list: async () => {
      throw newUnsupported("list sites");
    },
  };
};

export const router = (t: AnyConnectorTRPCInstance) =>
  newResourceRootRouter<SiteSchema>(t, spec, (ctx: ConnectorContext) =>
    newSitePrimitives(ctx.logger)
  );
