import { ConnectorError } from "@p0security/connector-core";
import { describe, expect, it } from "vitest";

import { newAgenticIdentityPrimitives } from "../handler.ts";

const TENANT_ID = "11111111-2222-3333-4444-555555555555";
const NAME = "p0a-agile-otter-1f2e3d4c";
const SPONSOR_UPN = "ada@contoso.com";
const APP_ID = "cccccccc-0000-4000-8000-000000000003";

const CONTEXT = { requestId: "req-1", directoryId: TENANT_ID };
const BODY = { displayName: NAME, sponsorUpn: SPONSOR_UPN };

const perimeter = newAgenticIdentityPrimitives();

const errorData = async (run: () => Promise<unknown>) => {
  try {
    await run();
  } catch (error) {
    if (error instanceof ConnectorError) return error.data;
    throw error;
  }
  throw new Error("expected the call to throw");
};

describe("namespacing", () => {
  const guards = () => {
    const { user } = perimeter.validation(CONTEXT);
    if (!user) throw new Error("expected a user namespace guard");
    return user;
  };

  it("accepts the name and sponsor P0 sends", async () => {
    await expect(guards().userIsNamespacedByBody(BODY)).resolves.toBe(true);
  });

  it.each([
    ["a name without the p0a- prefix", { ...BODY, displayName: "admin-app" }],
    ["a sponsor that isn't a UPN", { ...BODY, sponsorUpn: "ada" }],
  ])("refuses %s", async (_, body) => {
    await expect(guards().userIsNamespacedByBody(body)).resolves.toBe(false);
  });

  // The client ID is written into Graph paths.
  it("accepts only a GUID as a client ID", async () => {
    await expect(guards().userIsNamespacedById(APP_ID)).resolves.toBe(true);
    await expect(
      guards().userIsNamespacedById(`${APP_ID}')/owners`)
    ).resolves.toBe(false);
  });
});

describe("every other call", () => {
  it.each([
    ["getUser", () => perimeter.getUser(CONTEXT, BODY)],
    ["createUser", () => perimeter.createUser(CONTEXT, BODY)],
    [
      "setPoliciesForUser",
      () => perimeter.setPoliciesForUser(CONTEXT, APP_ID, BODY, []),
    ],
    ["deleteUser", () => perimeter.deleteUser(CONTEXT, APP_ID, BODY)],
    ["list", () => perimeter.list({ type: "unsupported" })],
  ])("refuses %s", async (_, call) => {
    const data = await errorData(call);

    expect(data.type).toBe("validation_error");
  });
});
