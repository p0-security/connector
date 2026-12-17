import { ConnectorError, createLogger } from "@p0security/connector-core";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type {
  GranteeAgentIdentity,
  SharePointSite,
  SiteApi,
  SitePermission,
} from "../../../graph/api.ts";
import { newSitePrimitives } from "../handler.ts";

const SITE_ID =
  "contoso.sharepoint.com,2c712604-1370-44e7-a1f5-426573fda80a,2d2244c3-251a-49ea-93a8-39e1c3a060fe";
const BLUEPRINT_APP_ID = "aaaaaaaa-0000-4000-8000-000000000001";
const GRANTEE = "bbbbbbbb-0000-4000-8000-000000000002";
const OTHER_BLUEPRINT_APP_ID = "dddddddd-0000-4000-8000-000000000004";
const OTHER_APP = "eeeeeeee-0000-4000-8000-000000000005";

const CONTEXT = { requestId: "req-1", siteId: SITE_ID };

const SITE: SharePointSite = {
  id: SITE_ID,
  name: "Marketing",
  webUrl: "https://contoso.sharepoint.com/sites/marketing",
  isPersonalSite: false,
};

const AGENT: GranteeAgentIdentity = {
  appId: GRANTEE,
  displayName: "p0a-agile-otter-1f2e3d4c",
  blueprintAppId: BLUEPRINT_APP_ID,
};

const permission = (
  roles: string[],
  appIds: string[] = [GRANTEE]
): SitePermission => ({ id: "perm-1", roles, appIds });

const graphError = (statusCode: number, message = "refused") =>
  Object.assign(new Error(message), { statusCode });

/** Graph's answer for an object it hasn't replicated yet. */
const NOT_REPLICATED = "Object with id 'cccccccc' not found.";

const logger = createLogger();
logger.level = "silent";

const newApi = () => {
  const listSitePermissions = vi
    .fn<SiteApi["listSitePermissions"]>()
    .mockResolvedValue([]);
  return {
    getSite: vi.fn<SiteApi["getSite"]>().mockResolvedValue(SITE),
    listSitePermissions,
    // Reads one permission from whatever the list is set to answer, without
    // counting as a list call.
    getSitePermission: vi.fn<SiteApi["getSitePermission"]>(
      async (siteId, permissionId) =>
        (await listSitePermissions.getMockImplementation()?.(siteId))?.find(
          (entry) => entry.id === permissionId
        )
    ),
    createSitePermission: vi
      .fn<SiteApi["createSitePermission"]>()
      .mockResolvedValue(),
    updateSitePermission: vi
      .fn<SiteApi["updateSitePermission"]>()
      .mockResolvedValue(),
    deleteSitePermission: vi
      .fn<SiteApi["deleteSitePermission"]>()
      .mockResolvedValue("deleted"),
    listSites: vi.fn<SiteApi["listSites"]>().mockResolvedValue([SITE]),
    getAgentIdentity: vi
      .fn<SiteApi["getAgentIdentity"]>()
      .mockResolvedValue(AGENT),
  };
};

type FakeApi = ReturnType<typeof newApi>;

let api: FakeApi;
let perimeter: ReturnType<typeof newSitePrimitives>;

const expectNoWrites = () => {
  expect(api.createSitePermission).not.toHaveBeenCalled();
  expect(api.updateSitePermission).not.toHaveBeenCalled();
  expect(api.deleteSitePermission).not.toHaveBeenCalled();
};

const errorData = async (run: () => Promise<unknown>) => {
  try {
    await run();
  } catch (error) {
    if (error instanceof ConnectorError) return error.data;
    throw error;
  }
  throw new Error("expected the call to throw");
};

beforeEach(() => {
  vi.stubEnv("P0_AGENT_IDENTITY_BLUEPRINT_APP_ID", BLUEPRINT_APP_ID);
  api = newApi();
  perimeter = newSitePrimitives(logger, api, async () => {});
});

afterEach(() => {
  vi.unstubAllEnvs();
});

const converge = (role: "owner" | "read" | "write" | null, siteId = SITE_ID) =>
  perimeter.setPoliciesForUser(CONTEXT, GRANTEE, GRANTEE, [{ siteId, role }]);

describe("setPoliciesForUser", () => {
  it("creates the permission when the grantee has none", async () => {
    await converge("write");

    expect(api.createSitePermission).toHaveBeenCalledWith(
      SITE_ID,
      { appId: GRANTEE, displayName: AGENT.displayName },
      "write"
    );
    expect(api.updateSitePermission).not.toHaveBeenCalled();
    expect(api.deleteSitePermission).not.toHaveBeenCalled();
  });

  it("changes the role when the permission holds a different one", async () => {
    api.listSitePermissions.mockResolvedValue([permission(["read"])]);

    await converge("owner");

    expect(api.updateSitePermission).toHaveBeenCalledWith(
      SITE_ID,
      "perm-1",
      "owner"
    );
    expect(api.createSitePermission).not.toHaveBeenCalled();
  });

  it("writes nothing when the permission is already at the requested role", async () => {
    api.listSitePermissions.mockResolvedValue([permission(["write"])]);

    await converge("write");

    expectNoWrites();
  });

  // Revocation is expressed as a null role, not as a delete endpoint.
  it("deletes the permission when the role is null", async () => {
    api.listSitePermissions.mockResolvedValue([permission(["write"])]);

    await converge(null);

    expect(api.deleteSitePermission).toHaveBeenCalledWith(SITE_ID, "perm-1");
  });

  it("is a no-op when a null role finds no permission", async () => {
    api.listSitePermissions.mockResolvedValue([
      permission(["write"], [OTHER_APP]),
    ]);

    await converge(null);

    expectNoWrites();
  });

  it("never reads back its own write", async () => {
    await converge("write");

    expect(api.listSitePermissions).toHaveBeenCalledTimes(1);
    expect(api.listSitePermissions.mock.invocationCallOrder[0]).toBeLessThan(
      api.createSitePermission.mock.invocationCallOrder[0]
    );
  });

  it("retries the create while the new agent identity replicates", async () => {
    api.createSitePermission
      .mockRejectedValueOnce(graphError(400, NOT_REPLICATED))
      .mockResolvedValueOnce();

    await converge("read");

    expect(api.createSitePermission).toHaveBeenCalledTimes(2);
  });

  it("removes every duplicate of the grantee's permission on a grant", async () => {
    api.listSitePermissions.mockResolvedValue([
      permission(["read"]),
      { ...permission(["read"]), id: "perm-2" },
    ]);

    await converge("read");

    expect(api.deleteSitePermission).toHaveBeenCalledExactlyOnceWith(
      SITE_ID,
      "perm-2"
    );
    expect(api.createSitePermission).not.toHaveBeenCalled();
  });

  it("deletes every permission the grantee holds on a revoke", async () => {
    api.listSitePermissions.mockResolvedValue([
      permission(["read"]),
      { ...permission(["write"]), id: "perm-2" },
    ]);

    await converge(null);

    expect(api.deleteSitePermission.mock.calls).toEqual([
      [SITE_ID, "perm-1"],
      [SITE_ID, "perm-2"],
    ]);
  });

  it("refuses to change a permission shared with another app", async () => {
    api.listSitePermissions.mockResolvedValue([
      permission(["read"], [GRANTEE, OTHER_APP]),
    ]);

    const data = await errorData(() => converge(null));

    expect(data.type).toBe("dependency_violation");
    expectNoWrites();
  });

  it("converges a revoke on a site that no longer exists", async () => {
    api.getSite.mockResolvedValue(undefined);

    await expect(converge(null)).resolves.toBeUndefined();
    expect(api.listSitePermissions).not.toHaveBeenCalled();
    expectNoWrites();
  });

  it.each([
    ["fullcontrol", ["fullcontrol"]],
    ["several roles", ["read", "write"]],
  ])("refuses to change a permission holding %s", async (_, roles) => {
    api.listSitePermissions.mockResolvedValue([permission(roles)]);

    const data = await errorData(() => converge("write"));

    expect(data.type).toBe("dependency_violation");
    expectNoWrites();
  });

  it("refuses to revoke a permission holding fullcontrol", async () => {
    api.listSitePermissions.mockResolvedValue([permission(["fullcontrol"])]);

    const data = await errorData(() => converge(null));

    expect(data.type).toBe("dependency_violation");
    expect(api.deleteSitePermission).not.toHaveBeenCalled();
  });

  // Any other count is a P0 backend bug, not a customer error.
  it.each([
    ["none", []],
    [
      "two",
      [
        { siteId: SITE_ID, role: "read" as const },
        { siteId: SITE_ID, role: "write" as const },
      ],
    ],
  ])("refuses %s policies, as an internal error", async (_, policies) => {
    const data = await errorData(() =>
      perimeter.setPoliciesForUser(CONTEXT, GRANTEE, GRANTEE, policies)
    );

    expect(data.type).toBe("unknown");
    expect(api.getSite).not.toHaveBeenCalled();
    expectNoWrites();
  });

  it("matches the grantee's permission regardless of ID case on a revoke", async () => {
    api.listSitePermissions.mockResolvedValue([
      permission(["read"], [GRANTEE.toUpperCase()]),
    ]);

    await converge(null);

    expect(api.deleteSitePermission).toHaveBeenCalledWith(SITE_ID, "perm-1");
  });

  it("matches a site ID whatever the case of its GUIDs on a revoke", async () => {
    api.listSitePermissions.mockResolvedValue([permission(["read"])]);

    await perimeter.setPoliciesForUser(
      { ...CONTEXT, siteId: SITE_ID.toUpperCase() },
      GRANTEE,
      GRANTEE,
      [{ siteId: SITE_ID.toUpperCase(), role: null }]
    );

    expect(api.getSite).toHaveBeenCalledWith(SITE_ID);
    expect(api.deleteSitePermission).toHaveBeenCalledTimes(1);
  });

  // Graph may leave roles out of a list, so the roles come from a read of
  // the one permission.
  it("reads the roles of each of the grantee's permissions on its own on a revoke", async () => {
    api.listSitePermissions.mockResolvedValue([permission([])]);
    api.getSitePermission.mockResolvedValue(permission(["read"]));

    await converge(null);

    expect(api.getSitePermission).toHaveBeenCalledWith(SITE_ID, "perm-1");
    expect(api.deleteSitePermission).toHaveBeenCalledWith(SITE_ID, "perm-1");
  });
});

describe("setPoliciesForUser site checks", () => {
  it("refuses a site other than the one the request was approved for", async () => {
    const other =
      "contoso.sharepoint.com,3c712604-1370-44e7-a1f5-426573fda80a,2d2244c3-251a-49ea-93a8-39e1c3a060fe";

    const data = await errorData(() => converge(null, other));

    expect(data.type).toBe("validation_error");
    expect(api.getSite).not.toHaveBeenCalled();
    expectNoWrites();
  });

  // A / or ? in the ID would point a Sites.FullControl.All call elsewhere.
  it.each([
    ["a path", "contoso.sharepoint.com/sites/marketing"],
    ["a path suffix", `${SITE_ID}/permissions/perm-1`],
    [
      "a sovereign cloud host",
      "contoso.sharepoint.us,2c712604-1370-44e7-a1f5-426573fda80a,2d2244c3-251a-49ea-93a8-39e1c3a060fe",
    ],
  ])("refuses a site ID that is %s", async (_, siteId) => {
    const data = await errorData(() =>
      perimeter.setPoliciesForUser({ ...CONTEXT, siteId }, GRANTEE, GRANTEE, [
        { siteId, role: null },
      ])
    );

    expect(data.type).toBe("validation_error");
    expect(api.getSite).not.toHaveBeenCalled();
    expectNoWrites();
  });

  it.each([
    ["Graph flags it", { isPersonalSite: true }],
    [
      "its host is a OneDrive host",
      {
        isPersonalSite: undefined,
        webUrl: "https://contoso-my.sharepoint.com/personal/ana_contoso_com",
      },
    ],
    [
      "its path is a personal one",
      {
        isPersonalSite: undefined,
        webUrl: "https://contoso.sharepoint.com/personal/ana_contoso_com",
      },
    ],
  ])("refuses a personal site when %s", async (_, overrides) => {
    api.getSite.mockResolvedValue({ ...SITE, ...overrides });

    const data = await errorData(() => converge("read"));

    expect(data.type).toBe("validation_error");
    expect(api.listSitePermissions).not.toHaveBeenCalled();
    expectNoWrites();
  });

  it("reports a site it can't find", async () => {
    api.getSite.mockResolvedValue(undefined);

    const data = await errorData(() => converge("read"));

    expect(data.type).toBe("object_not_found");
    expect(data.payload.query).toBe(SITE_ID);
    expectNoWrites();
  });
});

describe("the grantee guard", () => {
  it("accepts an agent identity from the install's blueprint", async () => {
    await converge("read");

    expect(api.getAgentIdentity).toHaveBeenCalledWith(GRANTEE);
  });

  it("compares blueprint client IDs in any case on a revoke", async () => {
    api.getAgentIdentity.mockResolvedValue({
      ...AGENT,
      blueprintAppId: BLUEPRINT_APP_ID.toUpperCase(),
    });
    api.listSitePermissions.mockResolvedValue([permission(["read"])]);

    await converge(null);

    expect(api.deleteSitePermission).toHaveBeenCalledTimes(1);
  });

  it("refuses to revoke for a service principal that isn't an agent identity", async () => {
    api.getAgentIdentity.mockResolvedValue({
      ...AGENT,
      blueprintAppId: undefined,
    });
    api.listSitePermissions.mockResolvedValue([permission(["read"])]);

    const data = await errorData(() => converge(null));

    expect(data.type).toBe("validation_error");
    expect(api.listSitePermissions).not.toHaveBeenCalled();
    expectNoWrites();
  });

  it.each([
    [
      "an agent identity from another blueprint",
      () =>
        api.getAgentIdentity.mockResolvedValue({
          ...AGENT,
          blueprintAppId: OTHER_BLUEPRINT_APP_ID,
        }),
    ],
    [
      "a service principal that isn't an agent identity",
      () =>
        api.getAgentIdentity.mockResolvedValue({
          ...AGENT,
          blueprintAppId: undefined,
        }),
    ],
    [
      "a client ID nothing in this tenant has",
      () => api.getAgentIdentity.mockResolvedValue(undefined),
    ],
  ])("refuses %s before any write", async (_, arrange) => {
    arrange();

    const data = await errorData(() => converge("owner"));

    expect(data.type).toBe("validation_error");
    expect(api.listSitePermissions).not.toHaveBeenCalled();
    expectNoWrites();
  });

  // A delete is a write too: it could take a site away from another app.
  it("guards a revoke as well", async () => {
    api.getAgentIdentity.mockResolvedValue({
      ...AGENT,
      blueprintAppId: OTHER_BLUEPRINT_APP_ID,
    });
    api.listSitePermissions.mockResolvedValue([permission(["read"])]);

    const data = await errorData(() => converge(null));

    expect(data.type).toBe("validation_error");
    expect(api.deleteSitePermission).not.toHaveBeenCalled();
  });

  // The Microsoft Entra Agent ID (AI) connector deletes the agent identity
  // after this revoke, so a revoke run again finds none. It must converge, not
  // fail for good.
  it("converges a revoke run again after the agent identity is deleted", async () => {
    api.listSitePermissions.mockResolvedValue([permission(["read"])]);

    await converge(null);
    expect(api.deleteSitePermission).toHaveBeenCalledTimes(1);

    api.getAgentIdentity.mockResolvedValue(undefined);
    api.listSitePermissions.mockReset();
    api.listSitePermissions.mockResolvedValue([]);
    await expect(converge(null)).resolves.toBeUndefined();
    expect(api.deleteSitePermission).toHaveBeenCalledTimes(1);
    expect(api.listSitePermissions).toHaveBeenCalledWith(SITE_ID);
  });

  // An earlier revoke may have failed before the agent identity was deleted,
  // leaving the entry behind. With no agent identity to check, it isn't
  // deleted, and the revoke errors so someone removes it.
  it("fails a revoke whose agent identity is gone but whose permission is still on the site", async () => {
    api.getAgentIdentity.mockResolvedValue(undefined);
    api.listSitePermissions.mockResolvedValue([permission(["read"])]);

    const data = await errorData(() => converge(null));

    expect(data.type).toBe("dependency_violation");
    expectNoWrites();
  });

  it("refuses every grant while the blueprint's client ID is unset", async () => {
    vi.stubEnv("P0_AGENT_IDENTITY_BLUEPRINT_APP_ID", "");

    const data = await errorData(() => converge("read"));

    expect(data.type).toBe("validation_error");
    expect(data.message).toContain("P0_AGENT_IDENTITY_BLUEPRINT_APP_ID");
    expect(api.getAgentIdentity).not.toHaveBeenCalled();
  });

  it("refuses every revoke while the blueprint's client ID is unset", async () => {
    vi.stubEnv("P0_AGENT_IDENTITY_BLUEPRINT_APP_ID", "");

    const data = await errorData(() => converge(null));

    expect(data.type).toBe("validation_error");
    expect(data.message).toContain("P0_AGENT_IDENTITY_BLUEPRINT_APP_ID");
    expect(api.getAgentIdentity).not.toHaveBeenCalled();
  });

  // The Microsoft Entra Agent ID (AI) connector may have made the agent
  // identity seconds before a grant this revoke ends.
  it("looks the agent identity up again while it replicates on a revoke", async () => {
    api.getAgentIdentity
      .mockResolvedValueOnce(undefined)
      .mockResolvedValueOnce(AGENT);
    api.listSitePermissions.mockResolvedValue([permission(["read"])]);

    await converge(null);

    expect(api.getAgentIdentity).toHaveBeenCalledTimes(2);
    expect(api.deleteSitePermission).toHaveBeenCalledTimes(1);
  });
});

describe("list", () => {
  const list = () => perimeter.list({ type: "site" as const });

  it("lists sites by composite ID, with their names", async () => {
    await expect(list()).resolves.toEqual([
      { key: SITE_ID, value: "Marketing" },
    ]);
  });

  it("leaves out personal sites and IDs it couldn't grant", async () => {
    api.listSites.mockResolvedValue([
      { ...SITE, isPersonalSite: true },
      {
        ...SITE,
        id: "contoso-my.sharepoint.com,2c712604-1370-44e7-a1f5-426573fda80a,2d2244c3-251a-49ea-93a8-39e1c3a060fe",
        isPersonalSite: undefined,
      },
      { ...SITE, id: "contoso.sharepoint.us,1,2" },
    ]);

    await expect(list()).resolves.toEqual([]);
  });
});

describe("user primitives", () => {
  it("getUser returns the client ID it was given", async () => {
    await expect(perimeter.getUser(CONTEXT, GRANTEE)).resolves.toBe(GRANTEE);
  });

  // Unreachable behind the framework's get-or-create, and loudly so.
  it("createUser throws", async () => {
    const data = await errorData(() => perimeter.createUser(CONTEXT, GRANTEE));

    expect(data.type).toBe("unknown");
    expect(data.message).toContain("doesn't create agent identities");
  });

  it("deleteUser touches nothing", async () => {
    await expect(
      perimeter.deleteUser(CONTEXT, GRANTEE, GRANTEE)
    ).resolves.toBeUndefined();

    expectNoWrites();
    expect(api.getAgentIdentity).not.toHaveBeenCalled();
  });
});

describe("namespacing", () => {
  const guards = () => {
    const { user } = perimeter.validation(CONTEXT);
    if (!user) throw new Error("expected a user namespace guard");
    return user;
  };

  it("accepts a client ID on both guards", async () => {
    await expect(guards().userIsNamespacedById(GRANTEE)).resolves.toBe(true);
    await expect(guards().userIsNamespacedByBody(GRANTEE)).resolves.toBe(true);
  });

  // The client ID is later written into Graph paths.
  it("refuses anything but a GUID on both guards", async () => {
    const injected = `${GRANTEE}')/owners`;

    await expect(guards().userIsNamespacedById(injected)).resolves.toBe(false);
    await expect(
      guards().userIsNamespacedByBody("ana@contoso.com")
    ).resolves.toBe(false);
  });
});
