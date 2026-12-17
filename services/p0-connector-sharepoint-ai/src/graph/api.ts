import type { Client } from "@microsoft/microsoft-graph-client";
import type { Permission, Site } from "@microsoft/microsoft-graph-types";

import { statusOf } from "./errors.ts";

/** The roles this connector is willing to put on a site permission. */
export const SiteRoles = ["read", "write", "owner"] as const;
export type SiteRole = (typeof SiteRoles)[number];

/** A site, reduced to the fields this connector reads. */
export type SharePointSite = {
  id: string;
  name: string;
  webUrl: string | undefined;
  /** Graph's own flag for a OneDrive personal site. */
  isPersonalSite: boolean | undefined;
};

/** One application permission on a site. */
export type SitePermission = {
  id: string;
  /** SharePoint's own role strings, which may be ones this connector can't set. */
  roles: string[];
  /** Client IDs of the apps the permission is granted to. */
  appIds: string[];
};

/** A grantee agent identity, reduced to the fields the grantee check reads. */
export type GranteeAgentIdentity = {
  appId: string;
  displayName: string | undefined;
  /** The client ID of the blueprint it was created from. Unset on any
   * service principal that isn't an agent identity. */
  blueprintAppId: string | undefined;
};

/**
 * The slice of Microsoft Graph this connector uses, as an interface so the
 * perimeter's primitives can be exercised against a double.
 *
 * Reads answer `undefined` on 404, and `deleteSitePermission` answers
 * `"absent"`. Every other failure propagates as the SDK's `GraphError`. Site
 * IDs are interpolated into paths as given. Callers must check an
 * ID's shape before passing it.
 *
 * Every method runs as the connector's own managed identity, as
 * {@link newGraphClient} describes.
 */
export type SiteApi = {
  getSite: (siteId: string) => Promise<SharePointSite | undefined>;
  /** Every application permission on a site, across pages. Graph may leave
   * `roles` out of a list, so read a permission with
   * {@link SiteApi.getSitePermission} before trusting its roles. */
  listSitePermissions: (siteId: string) => Promise<SitePermission[]>;
  /** One application permission on a site, with its roles. */
  getSitePermission: (
    siteId: string,
    permissionId: string
  ) => Promise<SitePermission | undefined>;
  createSitePermission: (
    siteId: string,
    grantee: { appId: string; displayName: string },
    role: SiteRole
  ) => Promise<void>;
  updateSitePermission: (
    siteId: string,
    permissionId: string,
    role: SiteRole
  ) => Promise<void>;
  deleteSitePermission: (
    siteId: string,
    permissionId: string
  ) => Promise<"absent" | "deleted">;
  /** Every site in the tenant, across pages and geographies. */
  listSites: () => Promise<SharePointSite[]>;
  /** The service principal with this client ID. */
  getAgentIdentity: (
    appId: string
  ) => Promise<GranteeAgentIdentity | undefined>;
};

/** Graph's generated types predate agent identities. */
type AgentIdentityData = {
  "@odata.type"?: string;
  appId?: string;
  displayName?: string | null;
  agentIdentityBlueprintId?: string | null;
};

const AGENT_IDENTITY_TYPE = "#microsoft.graph.agentIdentity";

const SITE_FIELDS = ["id", "name", "displayName", "webUrl", "isPersonalSite"];

type Page<T> = { value?: T[]; "@odata.nextLink"?: string };

/** Every item in a Graph collection, following `@odata.nextLink` to the end.
 * A missed page would read as "absent" and the caller would act on that. */
const collect = async <T>(client: Client, url: string): Promise<T[]> => {
  const page: Page<T> = await client.api(url).get();
  const items = page.value ?? [];
  const next = page["@odata.nextLink"];
  return next ? [...items, ...(await collect<T>(client, next))] : items;
};

/** Answers `undefined` on 404 instead of throwing. */
const orAbsent = async <T>(read: () => Promise<T>): Promise<T | undefined> => {
  try {
    return await read();
  } catch (error) {
    if (statusOf(error) === 404) return undefined;
    throw error;
  }
};

/** Graph's generated types make every field optional. A site without an ID
 * isn't one this connector can act on. */
const toSite = (data: Site | undefined): SharePointSite | undefined =>
  data?.id
    ? {
        id: data.id,
        name: data.displayName ?? data.name ?? data.id,
        webUrl: data.webUrl ?? undefined,
        isPersonalSite: data.isPersonalSite ?? undefined,
      }
    : undefined;

/** The apps a permission is granted to. `grantedToIdentities` is deprecated
 * in responses but may still be the only field filled, so both are read: a
 * missed app would read as "no permission" and a revoke would leave it. */
const getGrantedAppIds = (permission: Permission): string[] => {
  const appIds = [
    ...(permission.grantedToIdentitiesV2 ?? []),
    ...(permission.grantedToIdentities ?? []),
  ].flatMap(({ application }) => (application?.id ? [application.id] : []));
  return [...new Set(appIds.map((appId) => appId.toLowerCase()))];
};

/** A permission ID is opaque and may hold `/`, so it's encoded in paths. */
const getPermissionPath = (siteId: string, permissionId: string) =>
  `/sites/${siteId}/permissions/${encodeURIComponent(permissionId)}`;

const toSitePermission = (permission: Permission): SitePermission[] =>
  permission.id
    ? [
        {
          id: permission.id,
          roles: permission.roles ?? [],
          appIds: getGrantedAppIds(permission),
        },
      ]
    : [];

/** Binds {@link SiteApi} to a Microsoft Graph client. */
export const newSiteApi = (client: Client): SiteApi => ({
  getSite: async (siteId) =>
    toSite(
      await orAbsent(() =>
        client.api(`/sites/${siteId}`).select(SITE_FIELDS).get()
      )
    ),

  listSitePermissions: async (siteId) => {
    const permissions = await collect<Permission>(
      client,
      `/sites/${siteId}/permissions`
    );
    return permissions.flatMap(toSitePermission);
  },

  getSitePermission: async (siteId, permissionId) => {
    const permission: Permission | undefined = await orAbsent(() =>
      client.api(getPermissionPath(siteId, permissionId)).get()
    );
    return permission ? toSitePermission(permission)[0] : undefined;
  },

  createSitePermission: async (siteId, { appId, displayName }, role) => {
    // `grantedToIdentities` is the documented request body for a create, even
    // though responses mark it deprecated.
    await client.api(`/sites/${siteId}/permissions`).post({
      roles: [role],
      grantedToIdentities: [{ application: { id: appId, displayName } }],
    });
  },

  updateSitePermission: async (siteId, permissionId, role) => {
    await client
      .api(getPermissionPath(siteId, permissionId))
      .patch({ roles: [role] });
  },

  deleteSitePermission: async (siteId, permissionId) => {
    try {
      await client.api(getPermissionPath(siteId, permissionId)).delete();
      return "deleted";
    } catch (error) {
      if (statusOf(error) === 404) return "absent";
      throw error;
    }
  },

  listSites: async () => {
    const sites = await collect<Site>(
      client,
      `/sites/getAllSites?$select=${SITE_FIELDS.join(",")}`
    );
    return sites.flatMap((site) => {
      const found = toSite(site);
      return found ? [found] : [];
    });
  },

  getAgentIdentity: async (appId) => {
    // Agent identities are a beta type: only the beta endpoint returns their
    // blueprint.
    // TODO(INT-1912): confirm live that Application.Read.All reads an agent
    // identity by client ID with its type and blueprint.
    const data: AgentIdentityData | undefined = await orAbsent(() =>
      client.api(`/servicePrincipals(appId='${appId}')`).version("beta").get()
    );
    if (!data?.appId) return undefined;
    return {
      appId: data.appId,
      displayName: data.displayName ?? undefined,
      // Any other kind of service principal belongs to no blueprint.
      blueprintAppId:
        data["@odata.type"] === AGENT_IDENTITY_TYPE
          ? (data.agentIdentityBlueprintId ?? undefined)
          : undefined,
    };
  },
});
