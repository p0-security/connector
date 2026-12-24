import type { Client } from "@microsoft/microsoft-graph-client";
import type { User } from "@microsoft/microsoft-graph-types";

import { statusOf } from "./errors.ts";

/** Where a sponsor is bound from. Graph takes the user's URL, not its ID. */
const USERS_URL = "https://graph.microsoft.com/v1.0/users";

/** Agent identities are a beta type: the beta endpoint is the only one that
 * creates them and returns their blueprint. */
const AGENT_IDENTITIES = "/servicePrincipals/microsoft.graph.agentIdentity";

const AGENT_IDENTITY_TYPE = "#microsoft.graph.agentIdentity";

const AGENT_IDENTITY_FIELDS = [
  "id",
  "appId",
  "displayName",
  "agentIdentityBlueprintId",
];

/** An agent identity, reduced to the fields this connector reads. */
export type AgentIdentity = {
  /** The object ID, which the delete call takes. */
  id: string;
  /** The client ID, which the grant uses. */
  appId: string;
  displayName: string | undefined;
  /** The client ID of the blueprint it was created from. */
  blueprintAppId: string | undefined;
};

/** A directory user who may sponsor an agent identity. */
export type Sponsor = {
  id: string;
  /** `Member` or `Guest`. */
  userType: string | undefined;
};

export type NewAgentIdentity = {
  displayName: string;
  blueprintAppId: string;
  sponsorId: string;
};

/**
 * The slice of Microsoft Graph this connector uses, as an interface so the
 * perimeter's primitives can be exercised against a double.
 *
 * Reads answer `undefined` on 404. The delete answers `"absent"` on 404, which
 * may only mean that Graph hasn't replicated the identity yet. Every other
 * failure propagates as the SDK's `GraphError`.
 *
 * IDs are interpolated into paths as given. Callers must check an
 * ID's shape before passing it.
 */
export type EntraApi = {
  getUser: (userPrincipalName: string) => Promise<Sponsor | undefined>;
  /** Every live agent identity in the tenant, from every blueprint. Graph
   * documents no filter on the blueprint or the name, so callers filter. */
  listAgentIdentities: () => Promise<AgentIdentity[]>;
  /** The service principal with this client ID. One that isn't an agent
   * identity answers with no `blueprintAppId`. */
  getAgentIdentity: (appId: string) => Promise<AgentIdentity | undefined>;
  createAgentIdentity: (identity: NewAgentIdentity) => Promise<AgentIdentity>;
  /** Soft-deletes an agent identity, which Entra keeps for 30 days. */
  deleteAgentIdentity: (objectId: string) => Promise<"absent" | "deleted">;
};

type Page<T> = { value?: T[]; "@odata.nextLink"?: string };

/** Graph's generated types predate agent identities. */
type AgentIdentityData = {
  "@odata.type"?: string;
  id?: string;
  appId?: string;
  displayName?: string | null;
  agentIdentityBlueprintId?: string | null;
};

/** Every item in a Graph collection, following `@odata.nextLink` to the end.
 * A missed page would undercount the blueprint's identities and miss a name
 * the caller would then create again. */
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

/** An object without the fields this connector keys on isn't one it can act
 * on. */
const toAgentIdentity = (
  data: AgentIdentityData | undefined
): AgentIdentity | undefined =>
  data?.id && data.appId
    ? {
        id: data.id,
        appId: data.appId,
        displayName: data.displayName ?? undefined,
        blueprintAppId: data.agentIdentityBlueprintId ?? undefined,
      }
    : undefined;

/** Binds {@link EntraApi} to a Microsoft Graph client. */
export const newEntraApi = (client: Client): EntraApi => ({
  getUser: async (userPrincipalName) => {
    const data: User | undefined = await orAbsent(() =>
      client
        .api(`/users/${encodeURIComponent(userPrincipalName)}`)
        .select(["id", "userType"])
        .get()
    );
    return data?.id
      ? { id: data.id, userType: data.userType ?? undefined }
      : undefined;
  },

  listAgentIdentities: async () => {
    const identities = await collect<AgentIdentityData>(
      client,
      `https://graph.microsoft.com/beta${AGENT_IDENTITIES}?$select=${AGENT_IDENTITY_FIELDS.join(",")}&$top=100`
    );
    return identities.flatMap((data) => {
      const identity = toAgentIdentity(data);
      return identity ? [identity] : [];
    });
  },

  getAgentIdentity: async (appId) => {
    // TODO(INT-1912): confirm live that a read by client ID through the base
    // collection carries the agent identity's type and blueprint.
    const data: AgentIdentityData | undefined = await orAbsent(() =>
      client.api(`/servicePrincipals(appId='${appId}')`).version("beta").get()
    );
    const identity = toAgentIdentity(data);
    // Any other kind of service principal belongs to no blueprint.
    return identity && data?.["@odata.type"] !== AGENT_IDENTITY_TYPE
      ? { ...identity, blueprintAppId: undefined }
      : identity;
  },

  createAgentIdentity: async ({ displayName, blueprintAppId, sponsorId }) => {
    const data: AgentIdentityData = await client
      .api(AGENT_IDENTITIES)
      .version("beta")
      .post({
        displayName,
        agentIdentityBlueprintId: blueprintAppId,
        "sponsors@odata.bind": [`${USERS_URL}/${sponsorId}`],
      });
    const identity = toAgentIdentity(data);
    if (!identity) {
      throw new Error("Microsoft Graph created an agent identity with no ID");
    }
    return identity;
  },

  deleteAgentIdentity: (objectId) =>
    deleted(() =>
      client
        .api(`/servicePrincipals/${objectId}/microsoft.graph.agentIdentity`)
        .version("beta")
        .delete()
    ),
});
