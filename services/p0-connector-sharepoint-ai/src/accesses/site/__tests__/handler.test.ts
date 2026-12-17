import { ConnectorError, createLogger } from "@p0security/connector-core";
import { beforeEach, describe, expect, it, vi } from "vitest";

import type {
  GranteeAgentIdentity,
  SharePointSite,
  SiteApi,
} from "../../../graph/api.ts";
import { newSitePrimitives } from "../handler.ts";

const SITE_ID =
  "contoso.sharepoint.com,2c712604-1370-44e7-a1f5-426573fda80a,2d2244c3-251a-49ea-93a8-39e1c3a060fe";
const BLUEPRINT_APP_ID = "aaaaaaaa-0000-4000-8000-000000000001";
const GRANTEE = "bbbbbbbb-0000-4000-8000-000000000002";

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

const logger = createLogger();
logger.level = "silent";

const newApi = () => {
  const listSitePermissions = vi
    .fn<SiteApi["listSitePermissions"]>()
    .mockResolvedValue([]);
  return {
    getSite: vi.fn<SiteApi["getSite"]>().mockResolvedValue(SITE),
    listSitePermissions,
    getSitePermission: vi
      .fn<SiteApi["getSitePermission"]>()
      .mockResolvedValue(undefined),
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
  api = newApi();
  perimeter = newSitePrimitives(logger, api);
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

describe("grants and revokes", () => {
  it("are refused", async () => {
    const data = await errorData(() =>
      perimeter.setPoliciesForUser(CONTEXT, GRANTEE, GRANTEE, [
        { siteId: SITE_ID, role: "read" },
      ])
    );

    expect(data.type).toBe("validation_error");
    expectNoWrites();
  });
});
