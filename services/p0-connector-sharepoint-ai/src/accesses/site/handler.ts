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

import type {
  GranteeAgentIdentity,
  SharePointSite,
  SiteApi,
  SitePermission,
  SiteRole,
} from "../../graph/api.ts";
import { SiteRoles, newSiteApi } from "../../graph/api.ts";
import { newGraphClient } from "../../graph/client.ts";
import type { GraphErrorPayload } from "../../graph/errors.ts";
import { callGraph } from "../../graph/errors.ts";
import type { Wait } from "../../graph/replication.ts";
import {
  retryWhileReplicating,
  untilReplicated,
  wait,
} from "../../graph/replication.ts";
import { getSiteKey, isGuid, isPersonalHost } from "../../ids.ts";
import { spec } from "./definition.ts";

type SiteSchema = ResourceRootSchemaOf<typeof spec>;
type RequestContext = SiteSchema["RequestContext"];

/** The client ID of the Microsoft Entra Agent ID (AI) install's agent
 * identity blueprint, which every grantee comes from. The customer's
 * Terraform sets it from that install. Nothing in a call can change it. */
export const BLUEPRINT_APP_ID_ENV = "P0_AGENT_IDENTITY_BLUEPRINT_APP_ID";

/** Only a role this connector can set is one it is willing to find already on
 * a permission it is about to converge. */
const isSettable = (role: string): role is SiteRole =>
  SiteRoles.some((settable) => settable === role);

const newRefusal = (message: string, payload: GraphErrorPayload) =>
  new ConnectorError({ type: "validation_error", message, payload });

/** Graph answers 404 both for a site that doesn't exist and for one this
 * connector can't see. `payload.query` carries the ID, and `object_not_found`
 * is one of the error types whose message reaches the requestor. */
const newSiteNotFound = (requestId: string, siteId: string) =>
  new ConnectorError({
    type: "object_not_found",
    message: `SharePoint site '${siteId}' wasn't found in this directory. Check the site ID.`,
    payload: { requestId, query: siteId },
  });

/** A OneDrive personal site, by Graph's flag, with its host and path as a
 * backstop. */
const isPersonal = (site: SharePointSite, logger: Logger): boolean => {
  if (site.isPersonalSite) return true;
  if (isPersonalHost(site.id.toLowerCase())) return true;
  if (!site.webUrl) return false;
  try {
    const url = new URL(site.webUrl);
    return (
      url.hostname.toLowerCase().endsWith("-my.sharepoint.com") ||
      url.pathname.toLowerCase().startsWith("/personal/")
    );
  } catch (error) {
    logger.warn(
      { siteId: site.id, error: String(error) },
      "the site's webUrl isn't a URL, so it is judged by its flag and ID alone"
    );
    return false;
  }
};

/** Every permission on the site that names the client ID. */
const filterEntries = (
  permissions: SitePermission[],
  clientId: string
): SitePermission[] => {
  const id = clientId.toLowerCase();
  return permissions.filter((permission) =>
    permission.appIds.some((appId) => appId.toLowerCase() === id)
  );
};

/** The role on an entry this connector could have written, which holds one
 * role it can set, for one app, or `undefined` for any other entry. */
const getSettableRole = (permission: SitePermission): SiteRole | undefined => {
  const [role, ...rest] = permission.roles;
  return permission.appIds.length === 1 &&
    role !== undefined &&
    rest.length === 0 &&
    isSettable(role)
    ? role
    : undefined;
};

/**
 * The SharePoint grant path.
 *
 * One application permission per grant, on the requested site, written by the
 * connector's own managed identity, which holds `Sites.FullControl.All`. The
 * grantee is the per-grant agent identity the Microsoft Entra Agent ID (AI)
 * connector made. The requester acts through it with delegated
 * `Sites.Selected`, so this permission is the only site the requester reaches
 * through P0, at this role at most.
 *
 * Exported separately from {@link router} so the primitives can be driven
 * against a {@link SiteApi} double.
 *
 * @param waitFor how to wait between replication retries. Tests pass a no-op.
 */
export const newSitePrimitives = (
  logger: Logger,
  api: SiteApi,
  waitFor: Wait = wait
): ResourceRootConnectorPrimitives<SiteSchema> => {
  /**
   * The grantee guard. `Sites.FullControl.All` can grant any app in the
   * tenant, and a client ID carries no namespace, so before any write this
   * proves the client ID is an agent identity from the install's blueprint.
   *
   * The agent identity is often minutes old, so a lookup that misses is read
   * again for a while before it counts as gone.
   *
   * Answers `undefined`, rather than refusing, only when nothing has this
   * client ID, so that a revoke can tell an agent identity already deleted
   * from a principal it mustn't touch. Every caller that goes on to write
   * refuses that answer.
   */
  const findAgentIdentity = async (
    { requestId }: RequestContext,
    clientId: string
  ): Promise<GranteeAgentIdentity | undefined> => {
    const payload = { requestId, query: clientId };
    const blueprintAppId = process.env[BLUEPRINT_APP_ID_ENV]?.trim();
    if (!blueprintAppId) {
      throw newRefusal(
        `The Microsoft SharePoint (AI) connector refuses every grant and revoke: ${BLUEPRINT_APP_ID_ENV} isn't set on its Container App. Run terraform apply again on the configuration you installed it with, which sets it to the client ID of your Microsoft Entra Agent ID (AI) blueprint.`,
        { requestId }
      );
    }
    const identity = await callGraph(
      () => untilReplicated(() => api.getAgentIdentity(clientId), waitFor),
      payload
    );
    if (!identity) return undefined;
    if (
      identity.blueprintAppId?.toLowerCase() !== blueprintAppId.toLowerCase()
    ) {
      throw newRefusal(
        `'${clientId}' isn't an agent identity from your Microsoft Entra Agent ID (AI) blueprint, so the Microsoft SharePoint (AI) connector won't grant or revoke a site for it. Check that ${BLUEPRINT_APP_ID_ENV} on the Microsoft SharePoint (AI) connector is the client ID of that blueprint.`,
        payload
      );
    }
    return identity;
  };

  /** {@link findAgentIdentity}, refusing a client ID nothing has. */
  const assertAgentIdentity = async (
    context: RequestContext,
    clientId: string
  ): Promise<GranteeAgentIdentity> => {
    const identity = await findAgentIdentity(context, clientId);
    if (!identity) {
      throw newRefusal(
        `Agent identity '${clientId}' doesn't exist in this directory. Request access again so P0 creates a new one.`,
        {
          requestId: context.requestId,
          query: clientId,
        }
      );
    }
    return identity;
  };

  /**
   * Reads the site at grant time and refuses a personal one. Nothing the
   * lister returned is trusted here.
   */
  const assertGrantableSite = async (requestId: string, siteId: string) => {
    const site = await callGraph(() => api.getSite(siteId), {
      requestId,
      query: siteId,
    });
    if (!site) throw newSiteNotFound(requestId, siteId);
    if (isPersonal(site, logger)) {
      throw newRefusal(
        `Site '${siteId}' is a OneDrive personal site, which P0 can't grant. Request a SharePoint site instead.`,
        { requestId, siteId }
      );
    }
  };

  return {
    validation: () => {
      // A client ID is a GUID and carries no namespace, so this only checks the
      // shape it must have to be written into a Graph path. The I/O half of
      // the guard, that it is an agent identity from the install's blueprint,
      // runs before every write.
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

    /**
     * Converges the grantee's one permission on the policy's site to the
     * policy's role, creating, re-roling or deleting it as needed. A `null`
     * role deletes it, which is how revocation is expressed. A revoke whose
     * agent identity is already deleted writes nothing: it succeeds when the
     * site holds no permission for it, and throws when it still does.
     */
    setPoliciesForUser: async (context, userId, _user, policies) => {
      const { requestId } = context;

      if (policies.length !== 1) {
        // `unknown`, not `validation_error`: the control plane always sends
        // one policy, so any other count is a P0 backend bug rather than
        // anything the requestor could correct.
        throw new ConnectorError({
          type: "unknown",
          message: `P0 sent ${policies.length} policies for a SharePoint grant, which takes exactly 1.`,
          payload: { requestId, nPolicies: policies.length },
        });
      }
      const [{ siteId: requested, role }] = policies;

      const siteId = getSiteKey(requested);
      if (!siteId) {
        throw newRefusal(
          `'${requested}' isn't a SharePoint Online site ID. Request the site by its Microsoft Graph ID, in the form <host>.sharepoint.com,<site collection ID>,<web ID>.`,
          { requestId, siteId: requested }
        );
      }
      if (siteId !== getSiteKey(context.siteId)) {
        throw newRefusal(
          `SharePoint site '${requested}' isn't the site this request was approved for. Request access to it separately.`,
          { requestId, siteId: requested }
        );
      }
      const log = logger.child({ requestId, siteId, userId });
      const payload = { requestId, query: siteId };

      // A deleted site holds no permission, so a revoke of a grant on it has
      // nothing left to remove.
      if (!role && !(await callGraph(() => api.getSite(siteId), payload))) {
        log.info("the site is gone, so the revoke has converged");
        return;
      }

      // The Microsoft Entra Agent ID (AI) connector may already have deleted
      // the agent identity. A grant is refused. A revoke can't prove the client
      // ID was ever this blueprint's, so it deletes nothing: it has converged
      // when the site holds no permission for the client ID, and throws when
      // it still does, so that P0 marks the revoke errored for someone to
      // remove it.
      const grantee = role
        ? await assertAgentIdentity(context, userId)
        : await findAgentIdentity(context, userId);
      if (!grantee) {
        const permissions = await callGraph(
          () => api.listSitePermissions(siteId),
          payload
        );
        if (filterEntries(permissions, userId).length > 0) {
          throw new ConnectorError({
            type: "dependency_violation",
            message: `Agent identity '${userId}' no longer exists in this directory, but it still has a permission on SharePoint site '${siteId}'. The Microsoft SharePoint (AI) connector can't confirm it granted that permission, so it won't remove it. Remove it in SharePoint.`,
            payload: { requestId, siteId },
          });
        }
        log.info(
          "the agent identity is gone and the site holds no permission for it, so the revoke has converged"
        );
        return;
      }
      if (role) await assertGrantableSite(requestId, siteId);

      // A convergence read, not a verification one: seeing no entry means
      // none exists, never "the last write failed". Graph may leave roles out of
      // a list, so each entry for the grantee is read on its own.
      const listed = filterEntries(
        await callGraph(() => api.listSitePermissions(siteId), payload),
        userId
      );
      const entries = (
        await Promise.all(
          listed.map((entry) =>
            callGraph(() => api.getSitePermission(siteId, entry.id), payload)
          )
        )
      ).flatMap((entry) => (entry ? [entry] : []));

      const foreign = entries.find((entry) => !getSettableRole(entry));
      if (foreign) {
        // A permission this connector can't have written: `fullcontrol`,
        // several roles at once, or one shared with another app. Refused
        // rather than rewritten or deleted.
        throw new ConnectorError({
          type: "dependency_violation",
          message: `Agent identity '${userId}' already holds a permission on this site that the Microsoft SharePoint (AI) connector didn't grant and won't change (roles: ${foreign.roles.join(", ") || "none"}; apps on it: ${foreign.appIds.length}). Remove that site permission in SharePoint, then try again.`,
          payload: { requestId, siteId, roles: foreign.roles.join(",") },
        });
      }

      if (!role) {
        if (entries.length === 0) {
          log.info("no permission to revoke; already converged");
          return;
        }
        // A create the SDK retried after a lost response can leave more than
        // one entry, so every one of them goes.
        for (const entry of entries) {
          await callGraph(
            () => api.deleteSitePermission(siteId, entry.id),
            payload
          );
        }
        log.info({ count: entries.length }, "revoked the grant");
        return;
      }

      const [existing, ...duplicates] = entries;
      for (const duplicate of duplicates) {
        await callGraph(
          () => api.deleteSitePermission(siteId, duplicate.id),
          payload
        );
        log.info(
          { permissionId: duplicate.id },
          "removed a duplicate permission"
        );
      }
      const existingRole = existing && getSettableRole(existing);

      // Every branch below establishes success from the write's own response
      // and never reads it back.
      if (!existing) {
        // SharePoint may refuse an agent identity created seconds earlier
        // until Entra has replicated it.
        await callGraph(
          () =>
            retryWhileReplicating(
              () =>
                api.createSitePermission(
                  siteId,
                  {
                    appId: userId,
                    displayName: grantee.displayName ?? userId,
                  },
                  role
                ),
              waitFor
            ),
          payload
        );
        log.info({ role }, "granted");
        return;
      }
      if (existingRole !== role) {
        await callGraph(
          () => api.updateSitePermission(siteId, existing.id, role),
          payload
        );
        log.info({ role, from: existingRole }, "changed the granted role");
        return;
      }
      log.info({ role }, "permission already at the requested role");
    },

    /**
     * Lists every site but personal ones, keyed by Graph's composite ID.
     *
     * Nothing listed here is trusted at grant time: `setPoliciesForUser`
     * reads the site again.
     *
     * TODO(INT-1912): the live test shows whether `Sites.FullControl.All`
     * alone is enough for `GET /sites/getAllSites`, which Microsoft documents
     * under `Sites.Read.All`.
     */
    list: async () => {
      const sites = await callGraph(() => api.listSites(), { query: "sites" });
      return sites
        .filter(
          (site) =>
            getSiteKey(site.id) !== undefined && !isPersonal(site, logger)
        )
        .map((site) => ({ key: site.id, value: site.name }));
    },
  };
};

// The Graph client is built once per process rather than per call: it holds
// the token cache, and the connector's identity never varies by request.
let siteApi: SiteApi | undefined;
const getSharedSiteApi = () => (siteApi ??= newSiteApi(newGraphClient()));

export const router = (t: AnyConnectorTRPCInstance) =>
  newResourceRootRouter<SiteSchema>(t, spec, (ctx: ConnectorContext) =>
    newSitePrimitives(ctx.logger, getSharedSiteApi())
  );
