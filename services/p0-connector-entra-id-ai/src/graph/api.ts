import type { Client } from "@microsoft/microsoft-graph-client";
import type {
  AppRole,
  AppRoleAssignment,
  Application,
  DirectoryObject,
  FederatedIdentityCredential,
  ServicePrincipal,
} from "@microsoft/microsoft-graph-types";

import { statusOf } from "./errors.ts";

/** Microsoft Graph's own client ID, the same in every tenant. */
export const MICROSOFT_GRAPH_APP_ID = "00000003-0000-0000-c000-000000000000";

/** The audience Entra requires on a federated credential. */
const TOKEN_EXCHANGE_AUDIENCE = "api://AzureADTokenExchange";

/** An app registration, reduced to the fields this connector reads. */
export type EntraApplication = {
  /** The object ID, which the delete calls take. */
  id: string;
  /** The client ID. */
  appId: string;
  uniqueName: string | undefined;
};

export type EntraServicePrincipal = { id: string; appId: string };

export type EntraFederatedCredential = {
  name: string;
  issuer: string;
  subject: string;
};

/** An app role a resource defines. */
export type EntraAppRole = {
  id: string;
  value: string | undefined;
  allowedMemberTypes: string[];
  isEnabled: boolean;
};

/** An app role a service principal has been assigned. */
export type EntraAppRoleAssignment = {
  id: string;
  /** The object ID of the resource's service principal. */
  resourceId: string;
  appRoleId: string;
};

/** What `createApplication` writes besides the name. */
export type NewApplication = { description: string; tags: string[] };

export type NewFederatedCredential = EntraFederatedCredential & {
  description: string;
};

/**
 * The slice of Microsoft Graph v1.0 this connector uses, as an interface so
 * the perimeter's primitives can be exercised against a double.
 *
 * Reads answer `undefined` on 404. Deletes answer `"absent"` on 404, which
 * every caller here counts as done. Every other failure propagates as the
 * SDK's `GraphError`.
 *
 * IDs are interpolated into paths as given. The primitives check their shape
 * first.
 */
export type EntraApi = {
  getApplicationByUniqueName: (
    uniqueName: string
  ) => Promise<EntraApplication | undefined>;
  getApplicationByAppId: (
    appId: string
  ) => Promise<EntraApplication | undefined>;
  /** A soft-deleted app with this client ID, still in `deletedItems`. */
  findDeletedApplication: (
    appId: string
  ) => Promise<EntraApplication | undefined>;
  /** Creates a single-tenant app keyed on `uniqueName`, or leaves an existing
   * one as it is. Answers the app when this call created it, and `undefined`
   * when it already existed. */
  createApplication: (
    uniqueName: string,
    app: NewApplication
  ) => Promise<EntraApplication | undefined>;
  /** Client IDs of the service principals among an app's owners. */
  listOwnerAppIds: (objectId: string) => Promise<string[]>;
  getServicePrincipal: (
    appId: string
  ) => Promise<EntraServicePrincipal | undefined>;
  /** Creates the app's service principal, or leaves an existing one. */
  createServicePrincipal: (appId: string, displayName: string) => Promise<void>;
  listFederatedCredentials: (
    objectId: string
  ) => Promise<EntraFederatedCredential[]>;
  createFederatedCredential: (
    objectId: string,
    credential: NewFederatedCredential
  ) => Promise<void>;
  /** Microsoft Graph's service principal in this tenant and the app roles it
   * defines. */
  getGraphServicePrincipal: () => Promise<{
    id: string;
    appRoles: EntraAppRole[];
  }>;
  listAppRoleAssignments: (
    servicePrincipalId: string
  ) => Promise<EntraAppRoleAssignment[]>;
  createAppRoleAssignment: (
    servicePrincipalId: string,
    resourceId: string,
    appRoleId: string
  ) => Promise<void>;
  deleteAppRoleAssignment: (
    servicePrincipalId: string,
    assignmentId: string
  ) => Promise<"absent" | "deleted">;
  /** Soft-deletes an app into `deletedItems`. */
  deleteApplication: (objectId: string) => Promise<"absent" | "deleted">;
  /** Permanently deletes a soft-deleted app. */
  purgeDeletedApplication: (objectId: string) => Promise<"absent" | "deleted">;
};

const APPLICATION_FIELDS = ["id", "appId", "uniqueName"];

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

/** Answers `"absent"` on 404 instead of throwing. */
const deleted = async (remove: () => Promise<unknown>) => {
  try {
    await remove();
    return "deleted" as const;
  } catch (error) {
    if (statusOf(error) === 404) return "absent" as const;
    throw error;
  }
};

/** Graph's generated types make every field optional. An object without the
 * fields this connector keys on isn't one it can act on. */
const toApplication = (
  data: Application | undefined
): EntraApplication | undefined =>
  data?.id && data.appId
    ? {
        id: data.id,
        appId: data.appId,
        uniqueName: data.uniqueName ?? undefined,
      }
    : undefined;

const toAppRole = (role: AppRole): EntraAppRole[] =>
  role.id
    ? [
        {
          id: role.id,
          value: role.value ?? undefined,
          allowedMemberTypes: role.allowedMemberTypes ?? [],
          isEnabled: role.isEnabled ?? false,
        },
      ]
    : [];

/** Binds {@link EntraApi} to a Microsoft Graph client. */
export const newEntraApi = (client: Client): EntraApi => ({
  getApplicationByUniqueName: async (uniqueName) =>
    toApplication(
      await orAbsent(() =>
        client
          .api(`/applications(uniqueName='${uniqueName}')`)
          .select(APPLICATION_FIELDS)
          .get()
      )
    ),

  getApplicationByAppId: async (appId) =>
    toApplication(
      await orAbsent(() =>
        client
          .api(`/applications(appId='${appId}')`)
          .select(APPLICATION_FIELDS)
          .get()
      )
    ),

  findDeletedApplication: async (appId) => {
    const page: Page<Application> = await client
      .api("/directory/deletedItems/microsoft.graph.application")
      .filter(`appId eq '${appId}'`)
      .select(APPLICATION_FIELDS)
      .get();
    return toApplication(page.value?.[0]);
  },

  createApplication: async (uniqueName, { description, tags }) => {
    // An upsert on the alternate key, so two concurrent creates of one name
    // make one app. Answers 201 with the app when it creates one, and 204
    // with no body when the name already existed.
    const created: Application | undefined = await client
      .api(`/applications(uniqueName='${uniqueName}')`)
      .header("Prefer", "create-if-missing")
      .patch({
        displayName: uniqueName,
        signInAudience: "AzureADMyOrg",
        description,
        tags,
      });
    return toApplication(created);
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

  getServicePrincipal: async (appId) => {
    const data: ServicePrincipal | undefined = await orAbsent(() =>
      client
        .api(`/servicePrincipals(appId='${appId}')`)
        .select(["id", "appId"])
        .get()
    );
    return data?.id && data.appId
      ? { id: data.id, appId: data.appId }
      : undefined;
  },

  createServicePrincipal: async (appId, displayName) => {
    await client
      .api(`/servicePrincipals(appId='${appId}')`)
      .header("Prefer", "create-if-missing")
      .patch({ displayName });
  },

  listFederatedCredentials: async (objectId) => {
    const credentials = await collect<FederatedIdentityCredential>(
      client,
      `/applications/${objectId}/federatedIdentityCredentials`
    );
    return credentials.map((credential) => ({
      name: credential.name ?? "",
      issuer: credential.issuer ?? "",
      subject: credential.subject ?? "",
    }));
  },

  createFederatedCredential: async (objectId, credential) => {
    await client
      .api(`/applications/${objectId}/federatedIdentityCredentials`)
      .post({ ...credential, audiences: [TOKEN_EXCHANGE_AUDIENCE] });
  },

  getGraphServicePrincipal: async () => {
    const data: ServicePrincipal = await client
      .api(`/servicePrincipals(appId='${MICROSOFT_GRAPH_APP_ID}')`)
      .select(["id", "appRoles"])
      .get();
    if (!data.id) {
      throw new Error("Microsoft Graph's service principal has no id");
    }
    return { id: data.id, appRoles: (data.appRoles ?? []).flatMap(toAppRole) };
  },

  listAppRoleAssignments: async (servicePrincipalId) => {
    const assignments = await collect<AppRoleAssignment>(
      client,
      `/servicePrincipals/${servicePrincipalId}/appRoleAssignments`
    );
    return assignments.flatMap((assignment) =>
      assignment.id && assignment.resourceId && assignment.appRoleId
        ? [
            {
              id: assignment.id,
              resourceId: assignment.resourceId,
              appRoleId: assignment.appRoleId,
            },
          ]
        : []
    );
  },

  createAppRoleAssignment: async (
    servicePrincipalId,
    resourceId,
    appRoleId
  ) => {
    await client
      .api(`/servicePrincipals/${servicePrincipalId}/appRoleAssignments`)
      .post({ principalId: servicePrincipalId, resourceId, appRoleId });
  },

  deleteAppRoleAssignment: (servicePrincipalId, assignmentId) =>
    deleted(() =>
      client
        .api(
          `/servicePrincipals/${servicePrincipalId}/appRoleAssignments/${assignmentId}`
        )
        .delete()
    ),

  deleteApplication: (objectId) =>
    deleted(() => client.api(`/applications/${objectId}`).delete()),

  purgeDeletedApplication: (objectId) =>
    deleted(() => client.api(`/directory/deletedItems/${objectId}`).delete()),
});
