import {
  ConnectorError,
  buildResourceRootSecurityPerimeter,
  createLogger,
} from "@p0security/connector-core";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type {
  EntraApi,
  EntraAppRoleAssignment,
  EntraApplication,
} from "../../../graph/api.ts";
import { newAgenticIdentityPrimitives } from "../handler.ts";

const TENANT_ID = "11111111-2222-3333-4444-555555555555";
const OWN_CLIENT_ID = "aaaaaaaa-0000-4000-8000-000000000001";
const ISSUER = "https://gateway.example.p0.app/oauth";
const NAME = "p0a-agile-otter-1f2e3d4c";
const SUBJECT = "mcps/sharepoint/0123456789abcdef";
const APP_ID = "bbbbbbbb-0000-4000-8000-000000000002";
const OBJECT_ID = "cccccccc-0000-4000-8000-000000000003";
const SP_ID = "dddddddd-0000-4000-8000-000000000004";
const GRAPH_SP_ID = "eeeeeeee-0000-4000-8000-000000000005";

const CONTEXT = { requestId: "req-1", directoryId: TENANT_ID };
const BODY = { displayName: NAME, issuer: ISSUER, subject: SUBJECT };

const APP: EntraApplication = {
  id: OBJECT_ID,
  appId: APP_ID,
  uniqueName: NAME,
};
const CREDENTIAL = {
  name: "p0-0123456789abcdef",
  issuer: ISSUER,
  subject: SUBJECT,
};

const NEW_ISSUER = "https://other-gateway.example.p0.app/oauth";
const FOREIGN_CREDENTIAL = {
  name: "added-by-an-admin",
  issuer: "https://token.actions.githubusercontent.com",
  subject: "repo:contoso/app:ref:refs/heads/main",
};

const READ_USERS = {
  id: "role-users",
  value: "User.Read.All",
  allowedMemberTypes: ["Application"],
  isEnabled: true,
};
const READ_GROUPS = {
  id: "role-groups",
  value: "Group.Read.All",
  allowedMemberTypes: ["Application"],
  isEnabled: true,
};
const DELEGATED_ONLY = {
  id: "role-delegated",
  value: "Mail.Send",
  allowedMemberTypes: ["User"],
  isEnabled: true,
};

const assignment = (id: string, appRoleId: string): EntraAppRoleAssignment => ({
  id,
  resourceId: GRAPH_SP_ID,
  appRoleId,
});

const graphError = (statusCode: number) =>
  Object.assign(new Error("refused"), { statusCode });

const logger = createLogger();
logger.level = "silent";

/** A tenant where the app, its service principal and its credential exist. */
const newApi = () => ({
  getApplicationByUniqueName: vi
    .fn<EntraApi["getApplicationByUniqueName"]>()
    .mockResolvedValue(APP),
  getApplicationByAppId: vi
    .fn<EntraApi["getApplicationByAppId"]>()
    .mockResolvedValue(APP),
  findDeletedApplication: vi
    .fn<EntraApi["findDeletedApplication"]>()
    .mockResolvedValue(undefined),
  createApplication: vi
    .fn<EntraApi["createApplication"]>()
    .mockResolvedValue(APP),
  listOwnerAppIds: vi
    .fn<EntraApi["listOwnerAppIds"]>()
    .mockResolvedValue([OWN_CLIENT_ID]),
  getServicePrincipal: vi
    .fn<EntraApi["getServicePrincipal"]>()
    .mockResolvedValue({ id: SP_ID, appId: APP_ID }),
  createServicePrincipal: vi
    .fn<EntraApi["createServicePrincipal"]>()
    .mockResolvedValue(),
  listFederatedCredentials: vi
    .fn<EntraApi["listFederatedCredentials"]>()
    .mockResolvedValue([CREDENTIAL]),
  createFederatedCredential: vi
    .fn<EntraApi["createFederatedCredential"]>()
    .mockResolvedValue(),
  getGraphServicePrincipal: vi
    .fn<EntraApi["getGraphServicePrincipal"]>()
    .mockResolvedValue({
      id: GRAPH_SP_ID,
      appRoles: [READ_USERS, READ_GROUPS, DELEGATED_ONLY],
    }),
  listAppRoleAssignments: vi
    .fn<EntraApi["listAppRoleAssignments"]>()
    .mockResolvedValue([]),
  createAppRoleAssignment: vi
    .fn<EntraApi["createAppRoleAssignment"]>()
    .mockResolvedValue(),
  deleteAppRoleAssignment: vi
    .fn<EntraApi["deleteAppRoleAssignment"]>()
    .mockResolvedValue("deleted"),
  deleteApplication: vi
    .fn<EntraApi["deleteApplication"]>()
    .mockResolvedValue("deleted"),
  purgeDeletedApplication: vi
    .fn<EntraApi["purgeDeletedApplication"]>()
    .mockResolvedValue("deleted"),
});

type FakeApi = ReturnType<typeof newApi>;

let api: FakeApi;
let waitFor: ReturnType<typeof vi.fn<(ms: number) => Promise<void>>>;
let perimeter: ReturnType<typeof newAgenticIdentityPrimitives>;

/** Nothing exists yet: the state a first create starts from. */
const emptyTenant = () => {
  api.getApplicationByUniqueName.mockResolvedValue(undefined);
  api.getServicePrincipal.mockResolvedValue(undefined);
  api.listFederatedCredentials.mockResolvedValue([]);
};

const writes = () => [
  api.createApplication,
  api.createServicePrincipal,
  api.createFederatedCredential,
  api.createAppRoleAssignment,
  api.deleteAppRoleAssignment,
  api.deleteApplication,
  api.purgeDeletedApplication,
];

const expectNoWrites = () => {
  for (const write of writes()) expect(write).not.toHaveBeenCalled();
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
  vi.stubEnv("AZURE_CLIENT_ID", OWN_CLIENT_ID);
  vi.stubEnv("P0_AGENTIC_ISSUER", ISSUER);
  vi.stubEnv("P0_APP_ROLE_ALLOWLIST", "User.Read.All, Group.Read.All");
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

  it("accepts the name and subject this connector creates", async () => {
    await expect(guards().userIsNamespacedByBody(BODY)).resolves.toBe(true);
    await expect(
      guards().userIsNamespacedByBody({
        ...BODY,
        subject: "mcps/share_point.v-2/0123456789abcdef",
      })
    ).resolves.toBe(true);
  });

  it.each([
    ["a name without the p0a- prefix", { ...BODY, displayName: "admin-app" }],
    [
      "a name with a quote in it",
      { ...BODY, displayName: "p0a-agile-otter-1f2e3d4c')" },
    ],
    [
      "the old agentic-identity subject",
      { ...BODY, subject: "agentic-identity/0123456789abcdef" },
    ],
    [
      "a subject in another namespace",
      { ...BODY, subject: "a2a/sharepoint/0123456789abcdef" },
    ],
    [
      "a prefixed subject",
      { ...BODY, subject: "x/mcps/sharepoint/0123456789abcdef" },
    ],
    [
      "a URL-prefixed subject",
      {
        ...BODY,
        subject: "https://gateway.test/mcps/sharepoint/0123456789abcdef",
      },
    ],
    [
      "a subject with extra segments",
      { ...BODY, subject: "mcps/a/b/0123456789abcdef" },
    ],
    [
      "a subject with no backend",
      { ...BODY, subject: "mcps//0123456789abcdef" },
    ],
    [
      "a subject with a short hash",
      { ...BODY, subject: "mcps/sharepoint/0123456789abcde" },
    ],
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

describe("getUser", () => {
  it("answers the client ID when every creation step exists", async () => {
    await expect(perimeter.getUser(CONTEXT, BODY)).resolves.toBe(APP_ID);
    expect(api.getApplicationByUniqueName).toHaveBeenCalledWith(NAME);
  });

  it("answers null when the app doesn't exist", async () => {
    api.getApplicationByUniqueName.mockResolvedValue(undefined);

    await expect(perimeter.getUser(CONTEXT, BODY)).resolves.toBeNull();
  });

  // provisionUser is get-or-create: answering early would leave a create that
  // failed halfway never finished.
  it.each([
    [
      "service principal",
      () => api.getServicePrincipal.mockResolvedValue(undefined),
    ],
    [
      "federated credential",
      () => api.listFederatedCredentials.mockResolvedValue([]),
    ],
  ])("answers null while the %s is missing", async (_, arrange) => {
    arrange();

    await expect(perimeter.getUser(CONTEXT, BODY)).resolves.toBeNull();
  });

  // Revoke finds the app through getUser, so neither the issuer pinned now nor
  // the app's credentials may hide it.
  it.each([
    [
      "a credential for an issuer the install no longer pins",
      () => vi.stubEnv("P0_AGENTIC_ISSUER", NEW_ISSUER),
    ],
    [
      "a second federated credential",
      () =>
        api.listFederatedCredentials.mockResolvedValue([
          CREDENTIAL,
          FOREIGN_CREDENTIAL,
        ]),
    ],
  ])("answers the client ID for an app with %s", async (_, arrange) => {
    arrange();

    await expect(perimeter.getUser(CONTEXT, BODY)).resolves.toBe(APP_ID);
  });

  it("answers the client ID for an app with roles but no credential", async () => {
    api.listFederatedCredentials.mockResolvedValue([]);
    api.listAppRoleAssignments.mockResolvedValue([
      assignment("held-users", READ_USERS.id),
    ]);

    await expect(perimeter.getUser(CONTEXT, BODY)).resolves.toBe(APP_ID);
  });

  // A grant straight after its stage can read a replica that doesn't list
  // the new credential yet.
  it("reads the credentials again before answering null", async () => {
    api.listFederatedCredentials
      .mockResolvedValueOnce([])
      .mockResolvedValueOnce([CREDENTIAL]);

    await expect(perimeter.getUser(CONTEXT, BODY)).resolves.toBe(APP_ID);
    expect(api.listFederatedCredentials).toHaveBeenCalledTimes(2);
    expect(waitFor).toHaveBeenCalledWith(1_000);
  });

  it("refuses an app this connector doesn't own", async () => {
    api.listOwnerAppIds.mockResolvedValue([
      "ffffffff-0000-4000-8000-000000000009",
    ]);

    const data = await errorData(() => perimeter.getUser(CONTEXT, BODY));

    expect(data.type).toBe("validation_error");
  });
});

describe("createUser", () => {
  it("creates the app, its service principal and its federated credential", async () => {
    emptyTenant();

    await expect(perimeter.createUser(CONTEXT, BODY)).resolves.toBe(APP_ID);

    expect(api.createApplication).toHaveBeenCalledWith(NAME, {
      description: expect.stringContaining("req-1"),
      tags: ["p0-agentic-identity", "p0-request:req-1"],
    });
    expect(api.createServicePrincipal).toHaveBeenCalledWith(APP_ID, NAME);
    expect(api.createFederatedCredential).toHaveBeenCalledWith(OBJECT_ID, {
      ...CREDENTIAL,
      description: expect.stringContaining("req-1"),
    });
    // Roles come with the grant, not with the app.
    expect(api.createAppRoleAssignment).not.toHaveBeenCalled();
  });

  it("finishes a create that stopped after the app", async () => {
    api.getServicePrincipal.mockResolvedValue(undefined);
    api.listFederatedCredentials.mockResolvedValue([]);

    await expect(perimeter.createUser(CONTEXT, BODY)).resolves.toBe(APP_ID);

    expect(api.createApplication).not.toHaveBeenCalled();
    expect(api.createServicePrincipal).toHaveBeenCalledTimes(1);
    expect(api.createFederatedCredential).toHaveBeenCalledTimes(1);
  });

  it("retries the service principal while the new app replicates", async () => {
    emptyTenant();
    api.createServicePrincipal
      .mockRejectedValueOnce(graphError(400))
      .mockResolvedValueOnce();

    await expect(perimeter.createUser(CONTEXT, BODY)).resolves.toBe(APP_ID);

    expect(api.createServicePrincipal).toHaveBeenCalledTimes(2);
    expect(waitFor).toHaveBeenCalledWith(1_000);
  });

  it("stops retrying after about 15 seconds", async () => {
    emptyTenant();
    api.createServicePrincipal.mockRejectedValue(graphError(404));

    const data = await errorData(() => perimeter.createUser(CONTEXT, BODY));

    expect(data.type).toBe("object_not_found");
    expect(api.createServicePrincipal).toHaveBeenCalledTimes(5);
    expect(api.createFederatedCredential).not.toHaveBeenCalled();
  });

  // Two creates of one name make one app, and the loser checks the winner's.
  it("reads back and checks an app a concurrent create made", async () => {
    emptyTenant();
    api.getApplicationByUniqueName
      .mockResolvedValueOnce(undefined)
      .mockResolvedValueOnce(APP);
    api.createApplication.mockResolvedValue(undefined);

    await expect(perimeter.createUser(CONTEXT, BODY)).resolves.toBe(APP_ID);

    expect(api.listOwnerAppIds).toHaveBeenCalledWith(OBJECT_ID);
  });

  it("reads the credentials of an app found by name again before adding one", async () => {
    api.listFederatedCredentials
      .mockResolvedValueOnce([])
      .mockResolvedValueOnce([CREDENTIAL]);

    await expect(perimeter.createUser(CONTEXT, BODY)).resolves.toBe(APP_ID);

    expect(api.listFederatedCredentials).toHaveBeenCalledTimes(2);
    expectNoWrites();
  });

  it("doesn't wait for credentials on an app it just created", async () => {
    emptyTenant();

    await expect(perimeter.createUser(CONTEXT, BODY)).resolves.toBe(APP_ID);

    expect(api.listFederatedCredentials).toHaveBeenCalledTimes(1);
    expect(waitFor).not.toHaveBeenCalled();
  });

  it("refuses an app that already trusts another identity", async () => {
    api.listFederatedCredentials.mockResolvedValue([
      { ...CREDENTIAL, issuer: "https://attacker.example" },
    ]);

    const data = await errorData(() => perimeter.createUser(CONTEXT, BODY));

    expect(data.type).toBe("validation_error");
    expect(api.createFederatedCredential).not.toHaveBeenCalled();
  });

  it("refuses an existing app this connector doesn't own", async () => {
    api.listOwnerAppIds.mockResolvedValue([]);

    const data = await errorData(() => perimeter.createUser(CONTEXT, BODY));

    expect(data.type).toBe("validation_error");
    expect(data.message).toContain("wasn't created by this");
    expectNoWrites();
  });

  // With a free issuer, a compromised control plane could bind an allowlisted
  // role to tokens it mints itself.
  it("refuses an issuer other than the install's before calling Graph", async () => {
    emptyTenant();

    const data = await errorData(() =>
      perimeter.createUser(CONTEXT, {
        ...BODY,
        issuer: "https://attacker.example",
      })
    );

    expect(data.type).toBe("validation_error");
    expect(api.getApplicationByUniqueName).not.toHaveBeenCalled();
    expectNoWrites();
  });

  it("refuses every create while the issuer pin is unset", async () => {
    vi.stubEnv("P0_AGENTIC_ISSUER", "");

    const data = await errorData(() => perimeter.createUser(CONTEXT, BODY));

    expect(data.type).toBe("validation_error");
    expect(data.message).toContain("P0_AGENTIC_ISSUER");
  });

  it("refuses a directory other than its own", async () => {
    const data = await errorData(() =>
      perimeter.createUser(
        { ...CONTEXT, directoryId: "99999999-0000-4000-8000-000000000000" },
        BODY
      )
    );

    expect(data.type).toBe("validation_error");
    expectNoWrites();
  });
});

describe("provisionUser", () => {
  const provision = () =>
    buildResourceRootSecurityPerimeter(perimeter).provisionUser({
      userBody: BODY,
      context: CONTEXT,
    });

  it("creates the app on the first call", async () => {
    emptyTenant();

    await expect(provision()).resolves.toBe(APP_ID);
    expect(api.createApplication).toHaveBeenCalledTimes(1);
  });

  // The grant's provisionUser runs straight after the stage that made the
  // app, and can read a replica that doesn't list the credential yet.
  it("adds no second credential when the first hasn't replicated yet", async () => {
    api.listFederatedCredentials
      .mockResolvedValueOnce([])
      .mockResolvedValueOnce([])
      .mockResolvedValue([CREDENTIAL]);

    await expect(provision()).resolves.toBe(APP_ID);
    expect(api.createFederatedCredential).not.toHaveBeenCalled();
    expectNoWrites();
  });

  // The app's stage calls this, and a repeated stage must be a no-op.
  it("answers the same client ID and writes nothing on a repeat create", async () => {
    await expect(provision()).resolves.toBe(APP_ID);
    expectNoWrites();
  });
});

describe("setPoliciesForUser", () => {
  const converge = (...appRoles: string[][]) =>
    perimeter.setPoliciesForUser(
      CONTEXT,
      APP_ID,
      BODY,
      appRoles.map((roles) => ({ appRoles: roles }))
    );

  it("assigns each allowlisted role on Microsoft Graph", async () => {
    await converge(["User.Read.All", "Group.Read.All"]);

    expect(api.createAppRoleAssignment).toHaveBeenCalledWith(
      SP_ID,
      GRAPH_SP_ID,
      READ_USERS.id
    );
    expect(api.createAppRoleAssignment).toHaveBeenCalledWith(
      SP_ID,
      GRAPH_SP_ID,
      READ_GROUPS.id
    );
  });

  it("assigns the union of several policies once", async () => {
    await converge(["User.Read.All"], ["User.Read.All"]);

    expect(api.createAppRoleAssignment).toHaveBeenCalledTimes(1);
  });

  it("refuses a role off the allowlist before reading anything", async () => {
    const data = await errorData(() =>
      converge(["User.Read.All", "Directory.ReadWrite.All"])
    );

    expect(data.type).toBe("validation_error");
    expect(data.message).toContain("Directory.ReadWrite.All");
    expect(api.getApplicationByAppId).not.toHaveBeenCalled();
    expectNoWrites();
  });

  it("refuses every role while the allowlist is unset", async () => {
    vi.stubEnv("P0_APP_ROLE_ALLOWLIST", "");

    const data = await errorData(() => converge(["User.Read.All"]));

    expect(data.type).toBe("validation_error");
    expect(data.message).toContain("P0_APP_ROLE_ALLOWLIST");
    expectNoWrites();
  });

  // Matching is exact: an entry is never a pattern or a prefix.
  it("matches allowlist entries exactly", async () => {
    vi.stubEnv("P0_APP_ROLE_ALLOWLIST", "User.Read");

    const data = await errorData(() => converge(["User.Read.All"]));

    expect(data.type).toBe("validation_error");
  });

  it.each([
    ["Graph doesn't define", "Unknown.Role", "Unknown.Role"],
    ["only a user can hold", "Mail.Send", "Mail.Send"],
  ])("refuses a role %s", async (_, role, allowlist) => {
    vi.stubEnv("P0_APP_ROLE_ALLOWLIST", allowlist);

    const data = await errorData(() => converge([role]));

    expect(data.type).toBe("validation_error");
    expectNoWrites();
  });

  it("removes assignments outside the policy and keeps the rest", async () => {
    api.listAppRoleAssignments.mockResolvedValue([
      assignment("held-users", READ_USERS.id),
      assignment("held-groups", READ_GROUPS.id),
    ]);

    await converge(["User.Read.All"]);

    expect(api.deleteAppRoleAssignment).toHaveBeenCalledTimes(1);
    expect(api.deleteAppRoleAssignment).toHaveBeenCalledWith(
      SP_ID,
      "held-groups"
    );
    expect(api.createAppRoleAssignment).not.toHaveBeenCalled();
  });

  // A revoke must not depend on the allowlist still listing the role.
  it("removes every assignment for an empty policy, allowlist or not", async () => {
    vi.stubEnv("P0_APP_ROLE_ALLOWLIST", "");
    api.listAppRoleAssignments.mockResolvedValue([
      assignment("held-users", READ_USERS.id),
    ]);

    await converge([]);

    expect(api.deleteAppRoleAssignment).toHaveBeenCalledWith(
      SP_ID,
      "held-users"
    );
    expect(api.getGraphServicePrincipal).not.toHaveBeenCalled();
  });

  it("treats an empty policy for an app already gone as converged", async () => {
    api.getApplicationByAppId.mockResolvedValue(undefined);

    await expect(converge([])).resolves.toBeUndefined();
    expectNoWrites();
  });

  it("reports a missing app when roles are asked for", async () => {
    api.getApplicationByAppId.mockResolvedValue(undefined);

    const data = await errorData(() => converge(["User.Read.All"]));

    expect(data.type).toBe("object_not_found");
  });

  // AppRoleAssignment.ReadWrite.All reaches every service principal in the
  // tenant. Only this check keeps it on the apps this connector made.
  it.each([
    [
      "isn't a per-grant app",
      () =>
        api.getApplicationByAppId.mockResolvedValue({
          ...APP,
          uniqueName: "payroll",
        }),
    ],
    [
      "this connector doesn't own",
      () => api.listOwnerAppIds.mockResolvedValue([]),
    ],
  ])("refuses an app that %s", async (_, arrange) => {
    arrange();

    const data = await errorData(() => converge(["User.Read.All"]));

    expect(data.type).toBe("validation_error");
    expectNoWrites();
  });

  it.each([
    [
      "trusts an issuer the install no longer pins",
      () => vi.stubEnv("P0_AGENTIC_ISSUER", NEW_ISSUER),
    ],
    [
      "carries a second federated credential",
      () =>
        api.listFederatedCredentials.mockResolvedValue([
          CREDENTIAL,
          FOREIGN_CREDENTIAL,
        ]),
    ],
    [
      "has no federated credential",
      () => api.listFederatedCredentials.mockResolvedValue([]),
    ],
  ])("adds no role to an app that %s", async (_, arrange) => {
    arrange();

    const data = await errorData(() => converge(["User.Read.All"]));

    expect(data.type).toBe("validation_error");
    expectNoWrites();
  });

  it("removes every assignment for an empty policy whatever the app trusts", async () => {
    vi.stubEnv("P0_AGENTIC_ISSUER", NEW_ISSUER);
    api.listFederatedCredentials.mockResolvedValue([
      CREDENTIAL,
      FOREIGN_CREDENTIAL,
    ]);
    api.listAppRoleAssignments.mockResolvedValue([
      assignment("held-users", READ_USERS.id),
    ]);

    await converge([]);

    expect(api.deleteAppRoleAssignment).toHaveBeenCalledWith(
      SP_ID,
      "held-users"
    );
  });

  it("retries an assignment while the service principal replicates", async () => {
    api.createAppRoleAssignment
      .mockRejectedValueOnce(graphError(404))
      .mockResolvedValueOnce();

    await converge(["User.Read.All"]);

    expect(api.createAppRoleAssignment).toHaveBeenCalledTimes(2);
  });
});

describe("deleteUser", () => {
  it("removes the role assignments, deletes the app, then purges it", async () => {
    api.listAppRoleAssignments.mockResolvedValue([
      assignment("held-users", READ_USERS.id),
    ]);

    await perimeter.deleteUser(CONTEXT, APP_ID, BODY);

    expect(api.deleteAppRoleAssignment).toHaveBeenCalledWith(
      SP_ID,
      "held-users"
    );
    expect(api.deleteApplication).toHaveBeenCalledWith(OBJECT_ID);
    expect(api.purgeDeletedApplication).toHaveBeenCalledWith(OBJECT_ID);
    const [removed] = api.deleteAppRoleAssignment.mock.invocationCallOrder;
    const [deleted] = api.deleteApplication.mock.invocationCallOrder;
    const [purged] = api.purgeDeletedApplication.mock.invocationCallOrder;
    expect(removed).toBeLessThan(deleted);
    expect(deleted).toBeLessThan(purged);
  });

  it("purges an app a previous delete left in deletedItems", async () => {
    api.getApplicationByAppId.mockResolvedValue(undefined);
    api.findDeletedApplication.mockResolvedValue(APP);

    await perimeter.deleteUser(CONTEXT, APP_ID, BODY);

    expect(api.deleteApplication).not.toHaveBeenCalled();
    expect(api.purgeDeletedApplication).toHaveBeenCalledWith(OBJECT_ID);
  });

  it("counts an app already gone as deleted", async () => {
    api.getApplicationByAppId.mockResolvedValue(undefined);

    await expect(
      perimeter.deleteUser(CONTEXT, APP_ID, BODY)
    ).resolves.toBeUndefined();
    expectNoWrites();
  });

  it("retries the purge until deletedItems lists the app", async () => {
    api.purgeDeletedApplication
      .mockResolvedValueOnce("absent")
      .mockResolvedValueOnce("deleted");

    await perimeter.deleteUser(CONTEXT, APP_ID, BODY);

    expect(api.purgeDeletedApplication).toHaveBeenCalledTimes(2);
  });

  it("refuses an app this connector doesn't own", async () => {
    api.listOwnerAppIds.mockResolvedValue([]);

    const data = await errorData(() =>
      perimeter.deleteUser(CONTEXT, APP_ID, BODY)
    );

    expect(data.type).toBe("validation_error");
    expectNoWrites();
  });

  it("refuses to purge a deleted app that isn't a per-grant app", async () => {
    api.getApplicationByAppId.mockResolvedValue(undefined);
    api.findDeletedApplication.mockResolvedValue({
      ...APP,
      uniqueName: undefined,
    });

    const data = await errorData(() =>
      perimeter.deleteUser(CONTEXT, APP_ID, BODY)
    );

    expect(data.type).toBe("validation_error");
    expectNoWrites();
  });
});

// The framework's revoke: identify the app, remove its roles, identify it
// again and delete it.
describe("revoke", () => {
  const revoke = async (body = BODY) => {
    const root = buildResourceRootSecurityPerimeter(perimeter);
    const identify = () =>
      root.identifyUser({ userBody: body, context: CONTEXT });
    const forPolicies = await identify();
    if (forPolicies) {
      await root.setPoliciesForUser({
        userId: forPolicies,
        userBody: body,
        policies: [],
        context: CONTEXT,
      });
    }
    const forDelete = await identify();
    if (forDelete)
      await root.deleteUser({
        userId: forDelete,
        userBody: body,
        context: CONTEXT,
      });
  };

  beforeEach(() => {
    api.listAppRoleAssignments.mockResolvedValue([
      assignment("held-users", READ_USERS.id),
    ]);
  });

  const expectRemovedAndDeleted = () => {
    expect(api.deleteAppRoleAssignment).toHaveBeenCalledWith(
      SP_ID,
      "held-users"
    );
    expect(api.deleteApplication).toHaveBeenCalledWith(OBJECT_ID);
    expect(api.purgeDeletedApplication).toHaveBeenCalledWith(OBJECT_ID);
  };

  // The admin re-pointed the connector at another gateway after the grant.
  it("removes the roles and deletes the app after the issuer changes", async () => {
    vi.stubEnv("P0_AGENTIC_ISSUER", NEW_ISSUER);

    await revoke({ ...BODY, issuer: NEW_ISSUER });

    expectRemovedAndDeleted();
  });

  it("removes the roles and deletes an app with an extra credential", async () => {
    api.listFederatedCredentials.mockResolvedValue([
      CREDENTIAL,
      FOREIGN_CREDENTIAL,
    ]);

    await revoke();

    expectRemovedAndDeleted();
  });
});

describe("list", () => {
  it("is refused", async () => {
    const data = await errorData(() => perimeter.list({ type: "unsupported" }));

    expect(data.type).toBe("validation_error");
  });
});
