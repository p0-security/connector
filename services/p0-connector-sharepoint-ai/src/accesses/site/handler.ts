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
  GranteeApplication,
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
import {
  isGuid,
  isPerGrantAppName,
  isPersonalHost,
  siteKey,
} from "../../ids.ts";
import { spec } from "./definition.ts";

type SiteSchema = ResourceRootSchemaOf<typeof spec>;
type RequestContext = SiteSchema["RequestContext"];

/** The client ID of the Microsoft Entra ID (AI) connector's managed identity,
 * which owns every per-grant app. The customer's Terraform sets it from the
 * Microsoft Entra ID (AI) install. Nothing in a call can change it. */
export const CONNECTOR_IDENTITY_CLIENT_ID_ENV =
  "P0_CONNECTOR_IDENTITY_CLIENT_ID";

/** Only a role this connector can set is one it is willing to find already on
 * a permission it is about to converge. */
const isSettable = (role: string): role is SiteRole =>
  SiteRoles.some((settable) => settable === role);

const refusal = (message: string, payload: GraphErrorPayload) =>
  new ConnectorError({ type: "validation_error", message, payload });

/** Graph answers 404 both for a site that doesn't exist and for one this
 * connector can't see. `payload.query` carries the ID, and `object_not_found`
 * is one of the error types whose message reaches the requestor. */
const notFound = (requestId: string, siteId: string) =>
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

const entryFor = (
  permissions: SitePermission[],
  clientId: string
): SitePermission | undefined => {
  const id = clientId.toLowerCase();
  return permissions.find((permission) =>
    permission.appIds.some((appId) => appId.toLowerCase() === id)
  );
};

/** The one role on an entry this connector could have written, or
 * `undefined` for any other entry. */
const settableRole = (permission: SitePermission): SiteRole | undefined => {
  const [role, ...rest] = permission.roles;
  return role !== undefined && rest.length === 0 && isSettable(role)
    ? role
    : undefined;
};

/**
 * The SharePoint grant path.
 *
 * One application permission per grant, on the requested site, written by the
 * connector's own managed identity, which holds `Sites.FullControl.All`. The
 * grantee is the per-grant app registration the Microsoft Entra ID (AI) connector
 * made. Its `Sites.Selected` app role is what makes this permission the only
 * site it can reach.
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
   * proves the client ID is an app the Microsoft Entra ID (AI) connector made: a
   * `p0a-` name, and the creator's identity among its owners.
   *
   * The app is often minutes old, so a lookup that misses, or owners that
   * don't list the creator yet, are read again for a while before refusing.
   *
   * Answers `undefined`, rather than refusing, only when no app has this
   * client ID, so that a revoke can tell an app already deleted from one it
   * mustn't touch. Every caller that goes on to write refuses that answer.
   */
  const findPerGrantApp = async (
    { requestId }: RequestContext,
    clientId: string
  ): Promise<GranteeApplication | undefined> => {
    const payload = { requestId, query: clientId };
    const connectorIdentityClientId =
      process.env[CONNECTOR_IDENTITY_CLIENT_ID_ENV]?.trim();
    if (!connectorIdentityClientId) {
      throw refusal(
        `The Microsoft SharePoint (AI) connector refuses every grant and revoke: ${CONNECTOR_IDENTITY_CLIENT_ID_ENV} isn't set on its Container App. Run terraform apply again on the configuration you installed it with, which sets it to the client ID of the Microsoft Entra ID (AI) connector's managed identity.`,
        { requestId }
      );
    }
    const app = await callGraph(
      () => untilReplicated(() => api.getApplicationByAppId(clientId), waitFor),
      payload
    );
    if (!app) return undefined;
    if (!isPerGrantAppName(app.uniqueName)) {
      throw refusal(
        `App registration '${clientId}' isn't a P0 per-grant app, so the Microsoft SharePoint (AI) connector won't grant it a site. It grants only the p0a- apps your Microsoft Entra ID (AI) connector created.`,
        payload
      );
    }
    const connectorIdentity = connectorIdentityClientId.toLowerCase();
    const owned = await callGraph(
      () =>
        untilReplicated(async () => {
          const owners = await api.listOwnerAppIds(app.id);
          return owners.some(
            (owner) => owner.toLowerCase() === connectorIdentity
          )
            ? true
            : undefined;
        }, waitFor),
      payload
    );
    if (!owned) {
      throw refusal(
        `App registration '${clientId}' wasn't created by this directory's Microsoft Entra ID (AI) connector, so the Microsoft SharePoint (AI) connector won't grant it a site. Check that ${CONNECTOR_IDENTITY_CLIENT_ID_ENV} on the Microsoft SharePoint (AI) connector is the client ID of the Microsoft Entra ID (AI) connector's managed identity.`,
        payload
      );
    }
    return app;
  };

  /** {@link findPerGrantApp}, refusing a client ID no app has. */
  const assertPerGrantApp = async (
    context: RequestContext,
    clientId: string
  ): Promise<GranteeApplication> => {
    const app = await findPerGrantApp(context, clientId);
    if (!app) {
      throw refusal(
        `App registration '${clientId}' doesn't exist in this directory. Request access again so P0 creates a new app.`,
        {
          requestId: context.requestId,
          query: clientId,
        }
      );
    }
    return app;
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
    if (!site) throw notFound(requestId, siteId);
    if (isPersonal(site, logger)) {
      throw refusal(
        `Site '${siteId}' is a OneDrive personal site, which P0 can't grant. Request a SharePoint site instead.`,
        { requestId, siteId }
      );
    }
  };

  return {
    validation: () => {
      // A client ID is a GUID and carries no namespace, so this only checks the
      // shape it must have to be written into a Graph path. The I/O half of
      // the guard, that the app is a per-grant one, runs before every write.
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
     * The grantee is created by the Microsoft Entra ID (AI) connector, not here, so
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
          "The Microsoft SharePoint (AI) connector doesn't create app registrations. P0's Microsoft Entra ID (AI) connector creates the grant's app before the grant runs.",
        payload: { requestId: context.requestId, clientId },
      });
    },

    /**
     * A no-op. The per-grant app is the Microsoft Entra ID (AI) connector's to
     * delete. Revocation doesn't come through here either: it is
     * `setPoliciesForUser` with a `null` role.
     */
    deleteUser: async (context, userId) => {
      logger.debug(
        { requestId: context.requestId, userId },
        "deleteUser does nothing here, because the Microsoft Entra ID (AI) connector deletes the per-grant app"
      );
    },

    /**
     * Converges the grantee's one permission on the policy's site to the
     * policy's role, creating, re-roling or deleting it as needed. A `null`
     * role deletes it, which is how revocation is expressed. A revoke whose
     * app is already deleted writes nothing: it succeeds when the site holds
     * no permission for the app, and throws when it still does.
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

      const siteId = siteKey(requested);
      if (!siteId) {
        throw refusal(
          `'${requested}' isn't a SharePoint Online site ID. Request the site by its Microsoft Graph ID, in the form <host>.sharepoint.com,<site collection ID>,<web ID>.`,
          { requestId, siteId: requested }
        );
      }
      if (siteId !== siteKey(context.siteId)) {
        throw refusal(
          `SharePoint site '${requested}' isn't the site this request was approved for. Request access to it separately.`,
          { requestId, siteId: requested }
        );
      }
      const log = logger.child({ requestId, siteId, userId });

      // The Microsoft Entra ID (AI) connector may already have deleted the
      // app. A grant is refused. A revoke can't prove the client ID was ever a
      // per-grant app, so it deletes nothing: it has converged when the site
      // holds no permission for the client ID, and throws when it still does,
      // so that P0 marks the revoke errored for someone to remove it.
      const payload = { requestId, query: siteId };
      const grantee = role
        ? await assertPerGrantApp(context, userId)
        : await findPerGrantApp(context, userId);
      if (!grantee) {
        const permissions = await callGraph(
          () => api.listSitePermissions(siteId),
          payload
        );
        if (entryFor(permissions, userId)) {
          throw new ConnectorError({
            type: "dependency_violation",
            message: `App registration '${userId}' no longer exists in this directory, but it still has a permission on SharePoint site '${siteId}'. The Microsoft SharePoint (AI) connector can't confirm the app was one it granted, so it won't remove the permission. Remove it in SharePoint.`,
            payload: { requestId, siteId },
          });
        }
        log.info(
          "the app registration is gone and the site holds no permission for it, so the revoke has converged"
        );
        return;
      }
      await assertGrantableSite(requestId, siteId);

      // A convergence read, not a verification one: seeing no entry means
      // "create", never "the last write failed".
      const permissions = await callGraph(
        () => api.listSitePermissions(siteId),
        payload
      );
      const existing = entryFor(permissions, userId);
      const existingRole = existing && settableRole(existing);

      if (existing && !existingRole) {
        // A permission this connector can't have written: `fullcontrol`, or
        // several roles at once. Refused rather than rewritten, at grant time
        // and at revoke alike.
        throw new ConnectorError({
          type: "dependency_violation",
          message: `App registration '${userId}' already holds ${existing.roles.join(", ") || "no role"} on this site, which the Microsoft SharePoint (AI) connector didn't grant and won't change. Remove that site permission in SharePoint, then try again.`,
          payload: { requestId, siteId, roles: existing.roles.join(",") },
        });
      }

      if (!role) {
        if (!existing) {
          log.info("no permission to revoke; already converged");
          return;
        }
        await callGraph(
          () => api.deleteSitePermission(siteId, existing.id),
          payload
        );
        log.info("revoked the grant");
        return;
      }

      // Every branch below establishes success from the write's own response
      // and never reads it back.
      if (!existing) {
        // SharePoint may refuse an app created seconds earlier until Entra
        // has replicated it.
        await callGraph(
          () =>
            retryWhileReplicating(
              () =>
                api.createSitePermission(
                  siteId,
                  {
                    appId: userId,
                    displayName: grantee.uniqueName ?? userId,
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
     * TODO(INT-752): INT-796's live test shows whether `Sites.FullControl.All`
     * alone is enough for `GET /sites/getAllSites`, which Microsoft documents
     * under `Sites.Read.All`.
     */
    list: async () => {
      const sites = await callGraph(() => api.listSites(), { query: "sites" });
      return sites
        .filter(
          (site) => siteKey(site.id) !== undefined && !isPersonal(site, logger)
        )
        .map((site) => ({ key: site.id, value: site.name }));
    },
  };
};

// The Graph client is built once per process rather than per call: it holds
// the token cache, and the connector's identity never varies by request.
let siteApi: SiteApi | undefined;
const sharedSiteApi = () => (siteApi ??= newSiteApi(newGraphClient()));

export const router = (t: AnyConnectorTRPCInstance) =>
  newResourceRootRouter<SiteSchema>(t, spec, (ctx: ConnectorContext) =>
    newSitePrimitives(ctx.logger, sharedSiteApi())
  );
