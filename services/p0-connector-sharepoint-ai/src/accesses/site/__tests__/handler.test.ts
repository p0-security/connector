import { ConnectorError, createLogger } from "@p0security/connector-core";
import { describe, expect, it } from "vitest";

import { newSitePrimitives } from "../handler.ts";

const SITE_ID =
  "contoso.sharepoint.com,2c712604-1370-44e7-a1f5-426573fda80a,2d2244c3-251a-49ea-93a8-39e1c3a060fe";
const GRANTEE = "bbbbbbbb-0000-4000-8000-000000000002";

const CONTEXT = { requestId: "req-1", siteId: SITE_ID };

const logger = createLogger();
logger.level = "silent";

const perimeter = newSitePrimitives(logger);

const errorData = async (run: () => Promise<unknown>) => {
  try {
    await run();
  } catch (error) {
    if (error instanceof ConnectorError) return error.data;
    throw error;
  }
  throw new Error("expected the call to throw");
};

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

describe("grants, revokes and listing", () => {
  it.each([
    [
      "setPoliciesForUser",
      () =>
        perimeter.setPoliciesForUser(CONTEXT, GRANTEE, GRANTEE, [
          { siteId: SITE_ID, role: "read" },
        ]),
    ],
    ["list", () => perimeter.list({ type: "site" })],
  ])("refuse %s", async (_, call) => {
    const data = await errorData(call);

    expect(data.type).toBe("validation_error");
  });
});
