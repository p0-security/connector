import type { Client } from "@microsoft/microsoft-graph-client";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { newSiteApi } from "../api.ts";

const SITE_ID =
  "contoso.sharepoint.com,2c712604-1370-44e7-a1f5-426573fda80a,2d2244c3-251a-49ea-93a8-39e1c3a060fe";
const GRANTEE = "bbbbbbbb-0000-4000-8000-000000000002";

const graphError = (statusCode: number) =>
  Object.assign(new Error("refused"), { statusCode });

/** A Graph request builder stubbed down to the calls this connector makes. */
const newRequest = () => {
  const request = {
    select: vi.fn(() => request),
    get: vi.fn<() => Promise<unknown>>().mockResolvedValue({ value: [] }),
    post: vi.fn<(body: unknown) => Promise<unknown>>().mockResolvedValue({}),
    patch: vi
      .fn<(body: unknown) => Promise<unknown>>()
      .mockResolvedValue(undefined),
    delete: vi.fn<() => Promise<unknown>>().mockResolvedValue(undefined),
  };
  return request;
};

let request: ReturnType<typeof newRequest>;
let client: { api: ReturnType<typeof vi.fn<(path: string) => unknown>> };
let api: ReturnType<typeof newSiteApi>;

beforeEach(() => {
  request = newRequest();
  client = { api: vi.fn((_path: string) => request) };
  api = newSiteApi(client as unknown as Client);
});

describe("getSite", () => {
  it("asks for only the fields the perimeter reads", async () => {
    request.get.mockResolvedValue({
      id: SITE_ID,
      name: "marketing",
      displayName: "Marketing",
      webUrl: "https://contoso.sharepoint.com/sites/marketing",
      isPersonalSite: false,
    });

    await expect(api.getSite(SITE_ID)).resolves.toEqual({
      id: SITE_ID,
      name: "Marketing",
      webUrl: "https://contoso.sharepoint.com/sites/marketing",
      isPersonalSite: false,
    });
    expect(client.api).toHaveBeenCalledWith(`/sites/${SITE_ID}`);
    expect(request.select).toHaveBeenCalledWith([
      "id",
      "name",
      "displayName",
      "webUrl",
      "isPersonalSite",
    ]);
  });

  it("answers undefined on a 404 rather than throwing", async () => {
    request.get.mockRejectedValue(graphError(404));

    await expect(api.getSite(SITE_ID)).resolves.toBeUndefined();
  });

  it("lets any other failure propagate", async () => {
    request.get.mockRejectedValue(graphError(403));

    await expect(api.getSite(SITE_ID)).rejects.toThrow("refused");
  });
});

describe("listSitePermissions", () => {
  // A missed page would read as "create", and SharePoint would then hold two
  // permissions for one app.
  it("pages to the end", async () => {
    request.get
      .mockResolvedValueOnce({
        value: [
          {
            id: "p1",
            roles: ["read"],
            grantedToIdentitiesV2: [{ application: { id: GRANTEE } }],
          },
        ],
        "@odata.nextLink": "https://graph.microsoft.com/v1.0/next-page",
      })
      .mockResolvedValueOnce({ value: [{ id: "p2", roles: ["write"] }] });

    await expect(api.listSitePermissions(SITE_ID)).resolves.toEqual([
      { id: "p1", roles: ["read"], appIds: [GRANTEE] },
      { id: "p2", roles: ["write"], appIds: [] },
    ]);
    expect(client.api).toHaveBeenLastCalledWith(
      "https://graph.microsoft.com/v1.0/next-page"
    );
  });

  it("falls back to grantedToIdentities when V2 is absent", async () => {
    request.get.mockResolvedValue({
      value: [
        {
          id: "p1",
          roles: ["read"],
          grantedToIdentities: [{ application: { id: GRANTEE } }],
        },
      ],
    });

    await expect(api.listSitePermissions(SITE_ID)).resolves.toEqual([
      { id: "p1", roles: ["read"], appIds: [GRANTEE] },
    ]);
  });
});

describe("createSitePermission", () => {
  it("writes one application permission in the documented body", async () => {
    await api.createSitePermission(
      SITE_ID,
      { appId: GRANTEE, displayName: "p0a-agile-otter-1f2e3d4c" },
      "write"
    );

    expect(client.api).toHaveBeenCalledWith(`/sites/${SITE_ID}/permissions`);
    expect(request.post).toHaveBeenCalledWith({
      roles: ["write"],
      grantedToIdentities: [
        {
          application: {
            id: GRANTEE,
            displayName: "p0a-agile-otter-1f2e3d4c",
          },
        },
      ],
    });
  });
});

describe("updateSitePermission and deleteSitePermission", () => {
  // Permission IDs are opaque and can carry a /.
  it("encodes the permission ID into the path", async () => {
    await api.updateSitePermission(SITE_ID, "aTow/aS50", "owner");

    expect(client.api).toHaveBeenCalledWith(
      `/sites/${SITE_ID}/permissions/aTow%2FaS50`
    );
    expect(request.patch).toHaveBeenCalledWith({ roles: ["owner"] });
  });

  it("answers absent when the permission is already gone", async () => {
    request.delete.mockRejectedValue(graphError(404));

    await expect(api.deleteSitePermission(SITE_ID, "p1")).resolves.toBe(
      "absent"
    );
  });
});

describe("listSites", () => {
  it("lists every site across pages, named by display name", async () => {
    request.get
      .mockResolvedValueOnce({
        value: [{ id: SITE_ID, name: "marketing", displayName: "Marketing" }],
        "@odata.nextLink": "https://graph.microsoft.com/v1.0/next-page",
      })
      .mockResolvedValueOnce({ value: [{ name: "no id" }] });

    await expect(api.listSites()).resolves.toEqual([
      {
        id: SITE_ID,
        name: "Marketing",
        webUrl: undefined,
        isPersonalSite: undefined,
      },
    ]);
    expect(client.api).toHaveBeenNthCalledWith(
      1,
      "/sites/getAllSites?$select=id,name,displayName,webUrl,isPersonalSite"
    );
  });
});

describe("the grantee lookups", () => {
  it("reads an app by client ID", async () => {
    request.get.mockResolvedValue({
      id: "object-id",
      appId: GRANTEE,
      uniqueName: "p0a-agile-otter-1f2e3d4c",
    });

    await expect(api.getApplicationByAppId(GRANTEE)).resolves.toEqual({
      id: "object-id",
      appId: GRANTEE,
      uniqueName: "p0a-agile-otter-1f2e3d4c",
    });
    expect(client.api).toHaveBeenCalledWith(
      `/applications(appId='${GRANTEE}')`
    );
  });

  it("answers undefined for an unknown client ID", async () => {
    request.get.mockRejectedValue(graphError(404));

    await expect(api.getApplicationByAppId(GRANTEE)).resolves.toBeUndefined();
  });

  it("answers the client IDs of service principal owners only", async () => {
    request.get.mockResolvedValue({
      value: [
        { "@odata.type": "#microsoft.graph.user", id: "user-id" },
        {
          "@odata.type": "#microsoft.graph.servicePrincipal",
          id: "sp-id",
          appId: "connector-identity-client-id",
        },
      ],
    });

    await expect(api.listOwnerAppIds("object-id")).resolves.toEqual([
      "connector-identity-client-id",
    ]);
    expect(client.api).toHaveBeenCalledWith("/applications/object-id/owners");
  });
});
