import {
  ConnectorError,
  buildResourceRootSecurityPerimeter,
  createLogger,
} from "@p0security/connector-core";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { AgentIdentity, EntraApi } from "../../../graph/api.ts";
import { REPLICATION_DELAYS_MS } from "../../../graph/replication.ts";
import {
  MAX_AGENT_IDENTITIES_PER_BLUEPRINT,
  newAgenticIdentityPrimitives,
} from "../handler.ts";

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

const graphError = (statusCode: number, message = "refused") =>
  Object.assign(new Error(message), { statusCode });

/** Entra's answer for an object it hasn't replicated yet. */
const NOT_REPLICATED = "Object with id 'bbbbbbbb' not found.";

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
  it.each([
    ["P0_INVOKER_TENANT_ID", "createUser"],
    ["P0_INVOKER_TENANT_ID", "deleteUser"],
    ["P0_AGENT_IDENTITY_BLUEPRINT_APP_ID", "createUser"],
    ["P0_AGENT_IDENTITY_BLUEPRINT_APP_ID", "deleteUser"],
  ] as const)(
    "refuses every request when %s is unset (%s)",
    async (name, call) => {
      vi.stubEnv(name, "");

      const data = await errorData(() =>
        call === "createUser"
          ? perimeter.createUser(CONTEXT, BODY)
          : perimeter.deleteUser(CONTEXT, APP_ID, BODY)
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

describe("getUser", () => {
  it("answers the client ID of this blueprint's identity with the name", async () => {
    api.listAgentIdentities.mockResolvedValue([...identities(2), IDENTITY]);

    await expect(perimeter.getUser(CONTEXT, BODY)).resolves.toBe(APP_ID);
  });

  it("answers null when there is none", async () => {
    await expect(perimeter.getUser(CONTEXT, BODY)).resolves.toBeNull();
  });

  it("ignores an identity with the name from another blueprint", async () => {
    api.listAgentIdentities.mockResolvedValue([
      { ...IDENTITY, blueprintAppId: OTHER_BLUEPRINT_APP_ID },
    ]);

    await expect(perimeter.getUser(CONTEXT, BODY)).resolves.toBeNull();
  });
});

describe("createUser", () => {
  it("creates the identity from the blueprint, sponsored by the requester", async () => {
    await expect(perimeter.createUser(CONTEXT, BODY)).resolves.toBe(APP_ID);

    expect(api.getUser).toHaveBeenCalledWith(SPONSOR_UPN);
    expect(api.createAgentIdentity).toHaveBeenCalledWith({
      displayName: NAME,
      blueprintAppId: BLUEPRINT_APP_ID,
      sponsorId: SPONSOR_ID,
    });
  });

  it("answers the existing identity and writes nothing on a repeat create", async () => {
    api.listAgentIdentities.mockResolvedValue([IDENTITY]);

    await expect(perimeter.createUser(CONTEXT, BODY)).resolves.toBe(APP_ID);
    expect(api.getUser).not.toHaveBeenCalled();
    expectNoWrites();
  });

  it(`refuses once the blueprint holds ${MAX_AGENT_IDENTITIES_PER_BLUEPRINT} identities`, async () => {
    api.listAgentIdentities.mockResolvedValue(
      identities(MAX_AGENT_IDENTITIES_PER_BLUEPRINT)
    );

    const data = await errorData(() => perimeter.createUser(CONTEXT, BODY));

    expect(data.type).toBe("dependency_violation");
    expect(data.message).toContain("250");
    expectNoWrites();
  });

  it("counts only this blueprint's identities toward the limit", async () => {
    api.listAgentIdentities.mockResolvedValue([
      ...identities(MAX_AGENT_IDENTITIES_PER_BLUEPRINT, OTHER_BLUEPRINT_APP_ID),
      ...identities(MAX_AGENT_IDENTITIES_PER_BLUEPRINT - 1),
    ]);

    await expect(perimeter.createUser(CONTEXT, BODY)).resolves.toBe(APP_ID);
  });

  it("refuses a sponsor who isn't in the directory", async () => {
    api.getUser.mockResolvedValue(undefined);

    const data = await errorData(() => perimeter.createUser(CONTEXT, BODY));

    expect(data.type).toBe("object_not_found");
    expect(data.payload.query).toBe(SPONSOR_UPN);
    expectNoWrites();
  });

  it("refuses a guest sponsor", async () => {
    api.getUser.mockResolvedValue({ id: SPONSOR_ID, userType: "Guest" });

    const data = await errorData(() => perimeter.createUser(CONTEXT, BODY));

    expect(data.type).toBe("validation_error");
    expect(data.message).toContain("guest");
    expectNoWrites();
  });

  it("retries a create Entra refuses while it replicates", async () => {
    api.createAgentIdentity
      .mockRejectedValueOnce(graphError(400, NOT_REPLICATED))
      .mockResolvedValue(IDENTITY);

    await expect(perimeter.createUser(CONTEXT, BODY)).resolves.toBe(APP_ID);
    expect(api.createAgentIdentity).toHaveBeenCalledTimes(2);
    expect(waitFor).toHaveBeenCalledTimes(1);
  });
});

describe("provisionUser through the perimeter", () => {
  const provision = () =>
    buildResourceRootSecurityPerimeter(perimeter).provisionUser({
      userBody: BODY,
      context: CONTEXT,
    });

  it("creates the identity on the first call", async () => {
    await expect(provision()).resolves.toBe(APP_ID);
    expect(api.createAgentIdentity).toHaveBeenCalledTimes(1);
  });

  // The app's stage calls this, and a repeated stage must be a no-op.
  it("answers the same client ID and writes nothing on a repeat", async () => {
    api.listAgentIdentities.mockResolvedValue([IDENTITY]);

    await expect(provision()).resolves.toBe(APP_ID);
    expectNoWrites();
  });
});

describe("setPoliciesForUser", () => {
  it("does nothing for no policies", async () => {
    await perimeter.setPoliciesForUser(CONTEXT, APP_ID, BODY, []);

    expectNoWrites();
  });

  it("refuses any policy", async () => {
    const data = await errorData(() =>
      perimeter.setPoliciesForUser(CONTEXT, APP_ID, BODY, [{}])
    );

    expect(data.type).toBe("unknown");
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

  it("deletes again when Graph first answers that an identity it just showed is absent", async () => {
    api.deleteAgentIdentity
      .mockResolvedValueOnce("absent")
      .mockResolvedValue("deleted");

    await perimeter.deleteUser(CONTEXT, APP_ID, BODY);

    expect(api.deleteAgentIdentity.mock.calls).toEqual([
      [OBJECT_ID],
      [OBJECT_ID],
    ]);
    expect(waitFor).toHaveBeenCalledTimes(1);
  });

  it("counts the identity as gone only when every delete answers absent", async () => {
    api.deleteAgentIdentity.mockResolvedValue("absent");

    await expect(
      perimeter.deleteUser(CONTEXT, APP_ID, BODY)
    ).resolves.toBeUndefined();

    expect(waitFor.mock.calls.flat()).toEqual(REPLICATION_DELAYS_MS);
    expect(api.deleteAgentIdentity).toHaveBeenCalledTimes(
      REPLICATION_DELAYS_MS.length + 1
    );
  });

  it("throws when a retried delete fails", async () => {
    api.deleteAgentIdentity
      .mockResolvedValueOnce("absent")
      .mockRejectedValue(graphError(403));

    const data = await errorData(() =>
      perimeter.deleteUser(CONTEXT, APP_ID, BODY)
    );

    expect(data.type).toBe("insufficient_privileges");
    expect(api.deleteAgentIdentity).toHaveBeenCalledTimes(2);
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

describe("list", () => {
  it("is refused", async () => {
    const data = await errorData(() => perimeter.list({ type: "unsupported" }));

    expect(data.type).toBe("validation_error");
  });
});
