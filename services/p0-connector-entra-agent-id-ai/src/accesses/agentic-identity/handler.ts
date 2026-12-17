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
 *
 * The connector signs in as the blueprint, which can manage only the agent
 * identities it created. Before deleting one, the connector also checks it
 * came from this install's blueprint.
 */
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

import type { AgentIdentity, EntraApi } from "../../graph/api.ts";
import { newEntraApi } from "../../graph/api.ts";
import {
  BLUEPRINT_APP_ID_ENV,
  TENANT_ENV,
  newGraphClient,
} from "../../graph/client.ts";
import type { GraphErrorPayload } from "../../graph/errors.ts";
import { callGraph } from "../../graph/errors.ts";
import type { Wait } from "../../graph/replication.ts";
import { untilReplicated, wait } from "../../graph/replication.ts";
import {
  isAgenticIdentityName,
  isGuid,
  isUserPrincipalName,
} from "../../naming.ts";
import { spec } from "./definition.ts";

type Schema = ResourceRootSchemaOf<typeof spec>;
type RequestContext = Schema["RequestContext"];

const newRefusal = (message: string, payload: GraphErrorPayload) =>
  new ConnectorError({ type: "validation_error", message, payload });

/** Refuses a call this connector doesn't serve. */
const newUnsupported = (call: string) =>
  new ConnectorError({
    type: "validation_error",
    message: `The Microsoft Entra Agent ID (AI) connector doesn't ${call}.`,
    payload: {},
  });

/** An environment variable the connector can't work without. Fails closed. */
const getRequiredEnv = (name: string, requestId: string): string => {
  const value = process.env[name]?.trim();
  if (!value) {
    throw newRefusal(
      `The Microsoft Entra Agent ID (AI) connector refuses every request: ${name} isn't set on its Container App. Run terraform apply again on the configuration you installed it with, which sets it.`,
      { requestId }
    );
  }
  return value;
};

/**
 * Refuses a request approved for a tenant other than the one this connector
 * writes to, and answers the install's blueprint.
 */
const getConfig = ({ requestId, directoryId }: RequestContext) => {
  const tenantId = getRequiredEnv(TENANT_ENV, requestId);
  const blueprintAppId = getRequiredEnv(BLUEPRINT_APP_ID_ENV, requestId);
  if (directoryId.toLowerCase() !== tenantId.toLowerCase()) {
    throw newRefusal(
      `Directory '${directoryId}' isn't the directory this Microsoft Entra Agent ID (AI) connector runs in. Check that the directory ID you added in P0 is the directory you applied its Terraform in.`,
      { requestId, directoryId }
    );
  }
  return { blueprintAppId: blueprintAppId.toLowerCase() };
};

const isFrom = (identity: AgentIdentity, blueprintAppId: string) =>
  identity.blueprintAppId?.toLowerCase() === blueprintAppId;

/**
 * Builds the resource-root primitives for per-grant agent identities.
 *
 * Exported separately from {@link router} so the primitives can be driven
 * against an {@link EntraApi} double.
 *
 * @param waitFor how to wait between replication retries. Tests pass a no-op.
 */
export const newAgenticIdentityPrimitives = (
  logger: Logger,
  api: EntraApi,
  waitFor: Wait = wait
): ResourceRootConnectorPrimitives<Schema> => {
  /** This blueprint's live agent identities. */
  const listOwnIdentities = async (
    blueprintAppId: string,
    payload: GraphErrorPayload
  ) =>
    (await callGraph(() => api.listAgentIdentities(), payload)).filter(
      (identity) => isFrom(identity, blueprintAppId)
    );

  return {
    validation: () => ({
      user: {
        // A client ID is a GUID and carries no namespace. The I/O half of the
        // guard, that the identity came from this blueprint, runs before the
        // delete. The shape is checked here because the ID is written into
        // Graph paths.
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

    /**
     * Deletes the agent identity, after checking it came from this install's
     * blueprint. One already gone counts as done. Entra keeps a deleted agent
     * identity for 30 days, disabled.
     *
     * Also deletes any other identity of this blueprint with the grant's name.
     * Entra doesn't keep names unique, so a create retried after a lost
     * response can leave a second one that P0 never learned the ID of. This
     * relies on every grant naming a fresh identity, so no other live grant
     * has the name.
     */
    deleteUser: async (context, userId, body) => {
      const { blueprintAppId } = getConfig(context);
      const { requestId } = context;
      const log = logger.child({ requestId, userId });
      const payload = { requestId, query: userId };

      // An identity created moments ago may not be readable yet, so a miss is
      // read again for a while before it counts as gone.
      const identity = await callGraph(
        () => untilReplicated(() => api.getAgentIdentity(userId), waitFor),
        payload
      );
      if (identity && !isFrom(identity, blueprintAppId)) {
        throw newRefusal(
          `'${userId}' isn't an agent identity from this install's blueprint, so the Microsoft Entra Agent ID (AI) connector won't delete it.`,
          payload
        );
      }
      // The list can show an identity the read by client ID still misses, so
      // with no read it keeps the one P0 asked for as well as the duplicates.
      const isRequested = (own: AgentIdentity) =>
        own.appId.toLowerCase() === userId.toLowerCase();
      const listed = (await listOwnIdentities(blueprintAppId, payload)).filter(
        (own) =>
          (own.displayName === body.displayName || isRequested(own)) &&
          !(identity && isRequested(own))
      );
      const targets = identity ? [identity, ...listed] : listed;
      if (targets.length === 0) {
        log.info(
          "the agent identity is already gone, so there is nothing to delete"
        );
        return;
      }
      for (const target of targets) {
        const result = await callGraph(
          () => api.deleteAgentIdentity(target.id),
          { ...payload, appId: target.appId }
        );
        log.info(
          { appId: target.appId },
          result === "deleted"
            ? "deleted the agent identity"
            : "the agent identity was already gone when the delete ran"
        );
      }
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
  };
};

// Built once per process rather than per call: the client holds the token
// cache, and the connector's identity never varies by request.
let entraApi: EntraApi | undefined;
const getSharedEntraApi = () => (entraApi ??= newEntraApi(newGraphClient()));

export const router = (t: AnyConnectorTRPCInstance) =>
  newResourceRootRouter<Schema>(t, spec, (ctx: ConnectorContext) =>
    newAgenticIdentityPrimitives(ctx.logger, getSharedEntraApi())
  );
