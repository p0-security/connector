/**
 * Per-grant agent identities, as a resource-root connector.
 *
 * Each grant runs as its own Entra agent identity, created from the install's
 * blueprint and sponsored by the person who requested the grant. P0's gateway
 * acts as it on that person's behalf, so a Microsoft API sees both who asked
 * and which agent acted. The "user" of the resource-root contract is the agent
 * identity, by client ID. It holds no policies: the blueprint carries the
 * consent, and each product grants the identity what it may reach.
 *
 * P0 calls `provisionUser` when it stages a grant and `deleteUser` when the
 * grant ends.
 */
import type {
  AnyConnectorTRPCInstance,
  ResourceRootConnectorPrimitives,
  ResourceRootSchemaOf,
} from "@p0security/connector-core";
import {
  ConnectorError,
  newResourceRootRouter,
} from "@p0security/connector-core";

import {
  isAgenticIdentityName,
  isGuid,
  isUserPrincipalName,
} from "../../naming.ts";
import { spec } from "./definition.ts";

type Schema = ResourceRootSchemaOf<typeof spec>;

/** Refuses a call this connector doesn't serve. */
const newUnsupported = (call: string) =>
  new ConnectorError({
    type: "validation_error",
    message: `The Microsoft Entra Agent ID (AI) connector doesn't ${call}.`,
    payload: {},
  });

/**
 * Builds the resource-root primitives for per-grant agent identities.
 *
 * Exported separately from {@link router} so the primitives can be driven
 * directly in tests.
 */
export const newAgenticIdentityPrimitives =
  (): ResourceRootConnectorPrimitives<Schema> => ({
    validation: () => ({
      user: {
        // A client ID is a GUID and carries no namespace. The shape is
        // checked here because the ID is written into Graph paths.
        userIsNamespacedById: async (userId) => isGuid(userId),
        userIsNamespacedByBody: async (body) =>
          isAgenticIdentityName(body.displayName) &&
          isUserPrincipalName(body.sponsorUpn),
      },
    }),

    getUser: async () => {
      throw newUnsupported("look up agent identities yet");
    },

    createUser: async () => {
      throw newUnsupported("create agent identities yet");
    },

    setPoliciesForUser: async () => {
      throw newUnsupported("set policies on agent identities yet");
    },

    deleteUser: async () => {
      throw newUnsupported("delete agent identities yet");
    },

    /** Always throws.
     *
     * `list` is mounted unconditionally by the framework and is the one
     * endpoint its namespacing fold does not guard, so a working implementation
     * here would be an unguarded enumeration primitive inside the perimeter.
     */
    list: async () => {
      throw newUnsupported("list agent identities");
    },
  });

export const router = (t: AnyConnectorTRPCInstance) =>
  newResourceRootRouter<Schema>(t, spec, () => newAgenticIdentityPrimitives());
