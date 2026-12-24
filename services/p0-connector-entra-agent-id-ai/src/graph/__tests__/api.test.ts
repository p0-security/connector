import type { Client } from "@microsoft/microsoft-graph-client";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { newEntraApi } from "../api.ts";

const BLUEPRINT_APP_ID = "aaaaaaaa-0000-4000-8000-000000000001";
const SPONSOR_ID = "bbbbbbbb-0000-4000-8000-000000000002";
const APP_ID = "cccccccc-0000-4000-8000-000000000003";
const OBJECT_ID = "dddddddd-0000-4000-8000-000000000004";
const NAME = "p0a-agile-otter-1f2e3d4c";

const AGENT = {
  "@odata.type": "#microsoft.graph.agentIdentity",
  id: OBJECT_ID,
  appId: APP_ID,
  displayName: NAME,
  agentIdentityBlueprintId: BLUEPRINT_APP_ID,
};

const graphError = (statusCode: number) =>
  Object.assign(new Error("refused"), { statusCode });

/** A Graph request builder stubbed down to the calls this connector makes. */
const newRequest = () => {
  const request = {
    select: vi.fn(() => request),
    version: vi.fn(() => request),
    get: vi.fn<() => Promise<unknown>>().mockResolvedValue({ value: [] }),
    post: vi.fn<(body: unknown) => Promise<unknown>>().mockResolvedValue(AGENT),
    delete: vi.fn<() => Promise<unknown>>().mockResolvedValue(undefined),
  };
  return request;
};

let request: ReturnType<typeof newRequest>;
let client: { api: ReturnType<typeof vi.fn<(path: string) => unknown>> };
let api: ReturnType<typeof newEntraApi>;

beforeEach(() => {
  request = newRequest();
  client = { api: vi.fn((_path: string) => request) };
  api = newEntraApi(client as unknown as Client);
});

describe("getUser", () => {
  it("encodes the user principal name into the path", async () => {
    request.get.mockResolvedValue({ id: SPONSOR_ID, userType: "Member" });

    await expect(api.getUser("ada+p0@contoso.com")).resolves.toEqual({
      id: SPONSOR_ID,
      userType: "Member",
    });
    expect(client.api).toHaveBeenCalledWith("/users/ada%2Bp0%40contoso.com");
  });

  it("answers undefined on a 404", async () => {
    request.get.mockRejectedValue(graphError(404));

    await expect(api.getUser("ada@contoso.com")).resolves.toBeUndefined();
  });
});

describe("listAgentIdentities", () => {
  it("follows every page", async () => {
    const next =
      "https://graph.microsoft.com/beta/servicePrincipals/microsoft.graph.agentIdentity?$skiptoken=x";
    request.get
      .mockResolvedValueOnce({ value: [AGENT], "@odata.nextLink": next })
      .mockResolvedValueOnce({
        value: [{ ...AGENT, id: "other", appId: "other-app" }],
      });

    await expect(api.listAgentIdentities()).resolves.toHaveLength(2);
    expect(client.api).toHaveBeenLastCalledWith(next);
  });
});

describe("getAgentIdentity", () => {
  it("answers the identity and its blueprint", async () => {
    request.get.mockResolvedValue(AGENT);

    await expect(api.getAgentIdentity(APP_ID)).resolves.toEqual({
      id: OBJECT_ID,
      appId: APP_ID,
      displayName: NAME,
      blueprintAppId: BLUEPRINT_APP_ID,
    });
    expect(client.api).toHaveBeenCalledWith(
      `/servicePrincipals(appId='${APP_ID}')`
    );
    expect(request.version).toHaveBeenCalledWith("beta");
  });

  // Only an agent identity has a blueprint to match.
  it("answers no blueprint for another kind of service principal", async () => {
    request.get.mockResolvedValue({
      ...AGENT,
      "@odata.type": "#microsoft.graph.servicePrincipal",
    });

    await expect(api.getAgentIdentity(APP_ID)).resolves.toMatchObject({
      blueprintAppId: undefined,
    });
  });

  it("answers undefined on a 404", async () => {
    request.get.mockRejectedValue(graphError(404));

    await expect(api.getAgentIdentity(APP_ID)).resolves.toBeUndefined();
  });
});

describe("createAgentIdentity", () => {
  it("binds the sponsor and the blueprint", async () => {
    await api.createAgentIdentity({
      displayName: NAME,
      blueprintAppId: BLUEPRINT_APP_ID,
      sponsorId: SPONSOR_ID,
    });

    expect(client.api).toHaveBeenCalledWith(
      "/servicePrincipals/microsoft.graph.agentIdentity"
    );
    expect(request.post).toHaveBeenCalledWith({
      displayName: NAME,
      agentIdentityBlueprintId: BLUEPRINT_APP_ID,
      "sponsors@odata.bind": [
        `https://graph.microsoft.com/v1.0/users/${SPONSOR_ID}`,
      ],
    });
  });
});

describe("deleteAgentIdentity", () => {
  it("deletes by object ID", async () => {
    await expect(api.deleteAgentIdentity(OBJECT_ID)).resolves.toBe("deleted");
    expect(client.api).toHaveBeenCalledWith(
      `/servicePrincipals/${OBJECT_ID}/microsoft.graph.agentIdentity`
    );
  });

  it("answers absent on a 404", async () => {
    request.delete.mockRejectedValue(graphError(404));

    await expect(api.deleteAgentIdentity(OBJECT_ID)).resolves.toBe("absent");
  });

  it("lets any other failure propagate", async () => {
    request.delete.mockRejectedValue(graphError(403));

    await expect(api.deleteAgentIdentity(OBJECT_ID)).rejects.toThrow("refused");
  });
});
