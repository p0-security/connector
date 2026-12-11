import type { Client } from "@microsoft/microsoft-graph-client";
import type {
  Application,
  DirectoryObject,
  Permission,
  ServicePrincipal,
  Site,
} from "@microsoft/microsoft-graph-types";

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

/** An app registration, reduced to the fields the grantee check reads. */
export type GranteeApplication = {
  /** The object ID, which the owners call takes. */
  id: string;
  appId: string;
  uniqueName: string | undefined;
};

/**
 * The slice of Microsoft Graph v1.0 this connector uses, as an interface so the
 * perimeter's primitives can be exercised against a double.
 *
 * Reads answer `undefined` on 404, and `deleteSitePermission` answers
 * `"absent"`. Every other failure propagates as the SDK's `GraphError`. Site
 * IDs are interpolated into paths as given. The primitives check their shape
 * first.
 *
 * Every method runs as the connector's own managed identity, as
 * {@link newGraphClient} describes.
 */
export type SiteApi = {
  getSite: (siteId: string) => Promise<SharePointSite | undefined>;
  /** Every application permission on a site, across pages. */
  listSitePermissions: (siteId: string) => Promise<SitePermission[]>;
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
  getApplicationByAppId: (
    appId: string
  ) => Promise<GranteeApplication | undefined>;
  /** Client IDs of the service principals among an app's owners. */
  listOwnerAppIds: (objectId: string) => Promise<string[]>;
};

const SITE_FIELDS = ["id", "name", "displayName", "webUrl", "isPersonalSite"];

type Page<T> = { value?: T[]; "@odata.nextLink"?: string };

/** In a collection of mixed types, each item names its own type. */
type ODataTyped = { "@odata.type"?: string };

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
 * in responses, so it's read only when `grantedToIdentitiesV2` is absent. */
const grantedAppIds = (permission: Permission): string[] =>
  (
    permission.grantedToIdentitiesV2 ??
    permission.grantedToIdentities ??
    []
  ).flatMap(({ application }) => (application?.id ? [application.id] : []));

/** A permission ID is opaque and may hold `/`, so it's encoded in paths. */
const permissionPath = (siteId: string, permissionId: string) =>
  `/sites/${siteId}/permissions/${encodeURIComponent(permissionId)}`;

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
    return permissions.flatMap((permission) =>
      permission.id
        ? [
            {
              id: permission.id,
              roles: permission.roles ?? [],
              appIds: grantedAppIds(permission),
            },
          ]
        : []
    );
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
      .api(permissionPath(siteId, permissionId))
      .patch({ roles: [role] });
  },

  deleteSitePermission: async (siteId, permissionId) => {
    try {
      await client.api(permissionPath(siteId, permissionId)).delete();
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

  getApplicationByAppId: async (appId) => {
    const data: Application | undefined = await orAbsent(() =>
      client
        .api(`/applications(appId='${appId}')`)
        .select(["id", "appId", "uniqueName"])
        .get()
    );
    return data?.id && data.appId
      ? {
          id: data.id,
          appId: data.appId,
          uniqueName: data.uniqueName ?? undefined,
        }
      : undefined;
  },

  listOwnerAppIds: async (objectId) => {
    // Owners are users or service principals. Only a service principal has
    // a client ID to match.
    const owners = await collect<
      DirectoryObject & Pick<ServicePrincipal, "appId"> & ODataTyped
    >(client, `/applications/${objectId}/owners`);
    return owners.flatMap((owner) =>
      owner["@odata.type"] === "#microsoft.graph.servicePrincipal" &&
      owner.appId
        ? [owner.appId]
        : []
    );
  },
});
