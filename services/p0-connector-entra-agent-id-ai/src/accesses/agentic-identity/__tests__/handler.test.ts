import { ConnectorError, createLogger } from "@p0security/connector-core";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { AgentIdentity, EntraApi } from "../../../graph/api.ts";
import { newAgenticIdentityPrimitives } from "../handler.ts";

const TENANT_ID = "11111111-2222-3333-4444-555555555555";
const BLUEPRINT_APP_ID = "aaaaaaaa-0000-4000-8000-000000000001";
const OTHER_BLUEPRINT_APP_ID = "aaaaaaaa-0000-4000-8000-000000000009";
const NAME = "p0a-agile-otter-1f2e3d4c";
const SPONSOR_UPN = "ada@contoso.com";
const SPONSOR_ID = "bbbbbbbb-0000-4000-8000-000000000002";
const APP_ID = "cccccccc-0000-4000-8000-000000000003";
const OBJECT_ID = "dddddddd-0000-4000-8000-000000000004";

const CONTEXT = { requestId: "req-1", directoryId: TENANT_ID };
const BODY = { displayName: NAME, sponsorUpn: SPONSOR_UPN };

const IDENTITY: AgentIdentity = {
  id: OBJECT_ID,
  appId: APP_ID,
  displayName: NAME,
  blueprintAppId: BLUEPRINT_APP_ID,
};

/** `count` identities from `blueprintAppId`, none named {@link NAME}. */
const identities = (count: number, blueprintAppId = BLUEPRINT_APP_ID) =>
  Array.from({ length: count }, (_, index): AgentIdentity => ({
    id: `object-${index}`,
    appId: `app-${index}`,
    displayName: `p0a-other-agent-${index.toString(16).padStart(8, "0")}`,
    blueprintAppId,
  }));

const logger = createLogger();
logger.level = "silent";

/** A tenant with the sponsor and no agent identities yet. */
const newApi = () => ({
  getUser: vi
    .fn<EntraApi["getUser"]>()
    .mockResolvedValue({ id: SPONSOR_ID, userType: "Member" }),
  listAgentIdentities: vi
    .fn<EntraApi["listAgentIdentities"]>()
    .mockResolvedValue([]),
  getAgentIdentity: vi
    .fn<EntraApi["getAgentIdentity"]>()
    .mockResolvedValue(IDENTITY),
  createAgentIdentity: vi
    .fn<EntraApi["createAgentIdentity"]>()
    .mockResolvedValue(IDENTITY),
  deleteAgentIdentity: vi
    .fn<EntraApi["deleteAgentIdentity"]>()
    .mockResolvedValue("deleted"),
});

type FakeApi = ReturnType<typeof newApi>;

let api: FakeApi;
let waitFor: ReturnType<typeof vi.fn<(ms: number) => Promise<void>>>;
let perimeter: ReturnType<typeof newAgenticIdentityPrimitives>;

const expectNoWrites = () => {
  expect(api.createAgentIdentity).not.toHaveBeenCalled();
  expect(api.deleteAgentIdentity).not.toHaveBeenCalled();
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
  vi.stubEnv("P0_INVOKER_TENANT_ID", TENANT_ID);
  vi.stubEnv("P0_AGENT_IDENTITY_BLUEPRINT_APP_ID", BLUEPRINT_APP_ID);
  api = newApi();
  waitFor = vi.fn<(ms: number) => Promise<void>>().mockResolvedValue();
  perimeter = newAgenticIdentityPrimitives(logger, api, waitFor);
});

afterEach(() => {
  vi.unstubAllEnvs();
});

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

describe("the install's settings", () => {
  it.each(["P0_INVOKER_TENANT_ID", "P0_AGENT_IDENTITY_BLUEPRINT_APP_ID"])(
    "refuses every request when %s is unset",
    async (name) => {
      vi.stubEnv(name, "");

      const data = await errorData(() =>
        perimeter.deleteUser(CONTEXT, APP_ID, BODY)
      );

      expect(data.type).toBe("validation_error");
      expect(data.message).toContain(name);
      expect(api.listAgentIdentities).not.toHaveBeenCalled();
    }
  );

  it("refuses a request approved for another directory", async () => {
    const data = await errorData(() =>
      perimeter.deleteUser(
        { ...CONTEXT, directoryId: "99999999-2222-3333-4444-555555555555" },
        APP_ID,
        BODY
      )
    );

    expect(data.type).toBe("validation_error");
    expectNoWrites();
  });
});

describe("deleteUser", () => {
  it("deletes this blueprint's identity by its object ID", async () => {
    await perimeter.deleteUser(CONTEXT, APP_ID, BODY);

    expect(api.getAgentIdentity).toHaveBeenCalledWith(APP_ID);
    expect(api.deleteAgentIdentity).toHaveBeenCalledWith(OBJECT_ID);
  });

  it("succeeds when the identity is already gone", async () => {
    api.getAgentIdentity.mockResolvedValue(undefined);

    await perimeter.deleteUser(CONTEXT, APP_ID, BODY);

    expectNoWrites();
  });

  it("reads again an identity Entra hasn't replicated yet", async () => {
    api.getAgentIdentity
      .mockResolvedValueOnce(undefined)
      .mockResolvedValue(IDENTITY);

    await perimeter.deleteUser(CONTEXT, APP_ID, BODY);

    expect(waitFor).toHaveBeenCalledTimes(1);
    expect(api.deleteAgentIdentity).toHaveBeenCalledWith(OBJECT_ID);
  });

  it("also deletes this blueprint's other identities with the grant's name", async () => {
    const duplicate = { ...IDENTITY, id: "object-dup", appId: "app-dup" };
    const unrelated = identities(1)[0];
    api.listAgentIdentities.mockResolvedValue([
      IDENTITY,
      duplicate,
      unrelated,
      { ...duplicate, id: "object-x", blueprintAppId: OTHER_BLUEPRINT_APP_ID },
    ]);

    await perimeter.deleteUser(CONTEXT, APP_ID, BODY);

    expect(api.deleteAgentIdentity.mock.calls).toEqual([
      [OBJECT_ID],
      ["object-dup"],
    ]);
  });

  it("deletes the identity the list shows when the read by client ID still misses it", async () => {
    api.getAgentIdentity.mockResolvedValue(undefined);
    api.listAgentIdentities.mockResolvedValue([IDENTITY]);

    await perimeter.deleteUser(CONTEXT, APP_ID, BODY);

    expect(api.deleteAgentIdentity).toHaveBeenCalledExactlyOnceWith(OBJECT_ID);
  });

  it("deletes a duplicate even when the identity P0 knows is gone", async () => {
    api.getAgentIdentity.mockResolvedValue(undefined);
    api.listAgentIdentities.mockResolvedValue([
      { ...IDENTITY, id: "object-dup", appId: "app-dup" },
    ]);

    await perimeter.deleteUser(CONTEXT, APP_ID, BODY);

    expect(api.deleteAgentIdentity).toHaveBeenCalledExactlyOnceWith(
      "object-dup"
    );
  });

  it("succeeds when the identity goes between the read and the delete", async () => {
    api.deleteAgentIdentity.mockResolvedValue("absent");

    await expect(
      perimeter.deleteUser(CONTEXT, APP_ID, BODY)
    ).resolves.toBeUndefined();
  });

  it.each([
    ["another blueprint's identity", OTHER_BLUEPRINT_APP_ID],
    ["a service principal that isn't an agent identity", undefined],
  ])("refuses to delete %s", async (_, blueprintAppId) => {
    api.getAgentIdentity.mockResolvedValue({ ...IDENTITY, blueprintAppId });

    const data = await errorData(() =>
      perimeter.deleteUser(CONTEXT, APP_ID, BODY)
    );

    expect(data.type).toBe("validation_error");
    expectNoWrites();
  });

  it("compares blueprint client IDs in any case", async () => {
    api.getAgentIdentity.mockResolvedValue({
      ...IDENTITY,
      blueprintAppId: BLUEPRINT_APP_ID.toUpperCase(),
    });

    await perimeter.deleteUser(CONTEXT, APP_ID, BODY);

    expect(api.deleteAgentIdentity).toHaveBeenCalledWith(OBJECT_ID);
  });
});

describe("the grant's calls", () => {
  it.each([
    ["getUser", () => perimeter.getUser(CONTEXT, BODY)],
    ["createUser", () => perimeter.createUser(CONTEXT, BODY)],
    [
      "setPoliciesForUser",
      () => perimeter.setPoliciesForUser(CONTEXT, APP_ID, BODY, []),
    ],
  ])("refuse %s", async (_, call) => {
    const data = await errorData(call);

    expect(data.type).toBe("validation_error");
    expectNoWrites();
  });
});

describe("list", () => {
  it("is refused", async () => {
    const data = await errorData(() => perimeter.list({ type: "unsupported" }));

    expect(data.type).toBe("validation_error");
  });
});
