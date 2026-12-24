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
import {
  retryWhileReplicating,
  untilReplicated,
  wait,
} from "../../graph/replication.ts";
import {
  isAgenticIdentityName,
  isGuid,
  isUserPrincipalName,
} from "../../naming.ts";
import { spec } from "./definition.ts";

type Schema = ResourceRootSchemaOf<typeof spec>;
type RequestContext = Schema["RequestContext"];

/** Entra's limit on agent identities per blueprint when a non-Microsoft
 * platform creates them with app-only calls. */
export const MAX_AGENT_IDENTITIES_PER_BLUEPRINT = 250;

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

  /** The directory user who sponsors the agent identity. Refuses a guest,
   * who can't sponsor one, and a name no user has. */
  const findSponsor = async (requestId: string, sponsorUpn: string) => {
    const payload = { requestId, query: sponsorUpn };
    const sponsor = await callGraph(() => api.getUser(sponsorUpn), payload);
    if (!sponsor) {
      throw new ConnectorError({
        type: "object_not_found",
        message: `No user named '${sponsorUpn}' is in this directory, so they can't sponsor the agent identity for this grant. Request access with the account you sign in to Microsoft with.`,
        payload,
      });
    }
    if (sponsor.userType?.toLowerCase() === "guest") {
      throw newRefusal(
        `'${sponsorUpn}' is a guest in this directory, and a guest can't sponsor an agent identity. Request access with an account that is a member of the directory.`,
        payload
      );
    }
    return sponsor;
  };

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

    /** The client ID of this blueprint's agent identity with the body's name,
     * or null when there is none yet. */
    getUser: async (context, body) => {
      const { blueprintAppId } = getConfig(context);
      const own = await listOwnIdentities(blueprintAppId, {
        requestId: context.requestId,
        query: body.displayName,
      });
      return (
        own.find((identity) => identity.displayName === body.displayName)
          ?.appId ?? null
      );
    },

    /**
     * Creates the agent identity, or answers the one this blueprint already
     * has with the body's name, so a retry after a lost response doesn't make
     * a second one.
     *
     * Find then create isn't atomic. What keeps two calls for one name apart
     * is P0's resource-root lock on it, taken around the stage's calls, and
     * every grant names a fresh identity.
     */
    createUser: async (context, body) => {
      const { blueprintAppId } = getConfig(context);
      const { requestId } = context;
      const name = body.displayName;
      const log = logger.child({ requestId, name });
      const payload = { requestId, query: name };

      const own = await listOwnIdentities(blueprintAppId, payload);
      const found = own.find((identity) => identity.displayName === name);
      if (found) {
        log.info({ appId: found.appId }, "the agent identity already exists");
        return found.appId;
      }
      if (own.length >= MAX_AGENT_IDENTITIES_PER_BLUEPRINT) {
        throw new ConnectorError({
          type: "dependency_violation",
          message: `Your agent identity blueprint already has ${own.length} agent identities, and Microsoft Entra allows ${MAX_AGENT_IDENTITIES_PER_BLUEPRINT}. Each active P0 grant holds one. Wait for some grants to end, or revoke ones no longer needed, then request access again.`,
          payload: { requestId, count: own.length },
        });
      }

      const sponsor = await findSponsor(requestId, body.sponsorUpn);
      // Entra can answer 400 "Object with id not found" for a sponsor or
      // blueprint it hasn't replicated yet. No identity exists after a 400,
      // so the create is safe to repeat.
      const created = await callGraph(
        () =>
          retryWhileReplicating(
            () =>
              api.createAgentIdentity({
                displayName: name,
                blueprintAppId,
                sponsorId: sponsor.id,
              }),
            waitFor
          ),
        payload
      );
      log.info({ appId: created.appId }, "created the agent identity");
      return created.appId;
    },

    /**
     * A no-op for the empty policy list, which is all P0 sends. Any policy is
     * refused: an agent identity holds none here.
     */
    setPoliciesForUser: async (context, userId, _user, policies) => {
      getConfig(context);
      if (policies.length > 0) {
        // `unknown`, not `validation_error`: P0 never sends a policy here, so
        // one is a P0 backend bug rather than anything the requestor could
        // correct.
        throw new ConnectorError({
          type: "unknown",
          message: `P0 sent ${policies.length} policies for agent identity '${userId}', which holds none.`,
          payload: { requestId: context.requestId, nPolicies: policies.length },
        });
      }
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
      // Graph just showed each target, so a 404 may come from a replica that
      // hasn't seen it yet, and counts as gone only if it lasts. The deletes
      // run together so that duplicates don't add to the wait: P0's lock on
      // the grant lasts 60 seconds.
      await Promise.all(
        targets.map(async (target) => {
          const result = await callGraph(
            () =>
              untilReplicated(async () => {
                const answer = await api.deleteAgentIdentity(target.id);
                return answer === "absent" ? undefined : answer;
              }, waitFor),
            { ...payload, appId: target.appId }
          );
          log.info(
            { appId: target.appId },
            result === "deleted"
              ? "deleted the agent identity"
              : "the agent identity was already gone when the delete ran"
          );
        })
      );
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
