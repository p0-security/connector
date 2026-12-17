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

import type { SharePointSite, SiteApi } from "../../graph/api.ts";
import { newSiteApi } from "../../graph/api.ts";
import { newGraphClient } from "../../graph/client.ts";
import { callGraph } from "../../graph/errors.ts";
import { getSiteKey, isGuid, isPersonalHost } from "../../ids.ts";
import { spec } from "./definition.ts";

type SiteSchema = ResourceRootSchemaOf<typeof spec>;

/** Refuses a call this connector doesn't serve yet. */
const newUnsupported = (call: string) =>
  new ConnectorError({
    type: "validation_error",
    message: `The Microsoft SharePoint (AI) connector doesn't ${call} yet.`,
    payload: {},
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

/**
 * The SharePoint grant path.
 *
 * One application permission per grant, on the requested site, for the
 * per-grant agent identity the Microsoft Entra Agent ID (AI) connector made.
 *
 * Exported separately from {@link router} so the primitives can be driven
 * against a {@link SiteApi} double.
 */
export const newSitePrimitives = (
  logger: Logger,
  api: SiteApi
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

    /**
     * Lists every site but personal ones, keyed by Graph's composite ID.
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
