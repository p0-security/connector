import { ConnectorError, createLogger } from "@p0security/connector-core";
import {
  SecretAlreadyExistsError,
  SecretNotFoundError,
  type SecretRef,
  UnauthorizedError,
  type VersionMetadata,
} from "@p0security/connector-secret-manager-client";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { router } from "../accesses/role/handler.ts";
import { localSecretManager } from "../clouds/localdev.ts";
import { t } from "../router.ts";
import { GRANT_SECRET_PREFIX } from "./fixtures.ts";

const P0_USER = "p0_iam_manager";

const raw = vi.fn(
  async (
    _sql: string,
    _bindings?: unknown[]
  ): Promise<{ rows: unknown[] }> => ({ rows: [] })
);

const ALICE_SECRET = `${GRANT_SECRET_PREFIX}/p0_alice`;

const secretValues = new Map<string, string | undefined>();

const secrets = {
  ...localSecretManager,
  getSecret: vi.fn(async ({ ref }: { ref: string }) => {
    if (!secretValues.has(ref)) throw new SecretNotFoundError(ref as SecretRef);
    return { ref: ref as SecretRef, name: ref, createTime: new Date() };
  }),
  createSecret: vi.fn(async ({ name }: { name: string }) => {
    if (secretValues.has(name)) throw new SecretAlreadyExistsError(name);
    secretValues.set(name, undefined);
    return { ref: name as SecretRef, name, createTime: new Date() };
  }),
  createSecretVersion: vi.fn(
    async (params: { ref: SecretRef; value?: Buffer }) => {
      secretValues.set(params.ref, params.value?.toString());
      return {} as VersionMetadata;
    }
  ),
  deleteSecret: vi.fn(async ({ ref }: { ref: string }) => {
    if (!secretValues.delete(ref)) {
      throw new SecretNotFoundError(ref as SecretRef);
    }
  }),
};

vi.mock("../clouds/index.ts", () => ({
  getConfig: () => ({ secretManager: async () => secrets }),
}));

type FakeDbArgs = {
  connectorHeldRoles?: string[];
  existingRoles?: string[];
  existingSecrets?: string[];
  // [role, member] pairs
  memberships?: [string, string][];
  openSessions?: Record<string, boolean[]>;
  // pids whose sessions exited on their own before the re-check
  exitedPids?: number[];
  terminateFails?: boolean;
  roleWriteFails?: boolean;
  // roles whose drop fails with 2BP01, and the databases they still own objects in
  ownedIn?: Record<string, string[]>;
  // a SQLSTATE every `DROP ROLE` fails with
  dropFailsWith?: string;
  shdependFails?: boolean;
};

const serverError = (code: string) =>
  Object.assign(new Error("server refused"), { code, severity: "ERROR" });

const fakeDb = (args: FakeDbArgs = {}) => {
  const {
    connectorHeldRoles = [],
    existingRoles = [],
    existingSecrets = [],
    memberships = [],
    openSessions = {},
    exitedPids = [],
    terminateFails = false,
    roleWriteFails = false,
    ownedIn = {},
    dropFailsWith,
    shdependFails = false,
  } = args;
  secretValues.clear();
  for (const name of existingSecrets) secretValues.set(name, "old-password");
  return raw.mockImplementation(async (sql: string, bindings?: unknown[]) => {
    if (roleWriteFails && /^(CREATE|ALTER) ROLE/.test(sql)) {
      throw new Error("role write failed");
    }
    if (sql.startsWith("DROP ROLE")) {
      if (dropFailsWith) throw serverError(dropFailsWith);
      if (Object.keys(ownedIn).some((role) => sql.includes(`"${role}"`))) {
        throw serverError("2BP01");
      }
    }
    if (sql.includes("pg_shdepend")) {
      if (shdependFails) throw serverError("57014");
      const [role] = (bindings ?? []) as [string];
      return { rows: (ownedIn[role] ?? []).map((datname) => ({ datname })) };
    }
    if (sql === "SELECT rolname FROM pg_roles WHERE rolname = ?") {
      const [name] = (bindings ?? []) as [string];
      return { rows: existingRoles.includes(name) ? [{ rolname: name }] : [] };
    }
    if (sql.includes("JOIN pg_roles u")) {
      const [role, member] = (bindings ?? []) as [string, string];
      const found = memberships.some(([r, m]) => r === role && m === member);
      return { rows: found ? [{}] : [] };
    }
    if (sql.includes("FROM pg_roles")) {
      const [names] = (bindings ?? []) as [string[]];
      return {
        rows: names
          .filter((name) => connectorHeldRoles.includes(name))
          .map((rolname) => ({ rolname })),
      };
    }
    if (sql.includes("pg_terminate_backend")) {
      if (terminateFails) throw new Error("permission denied");
      const [name] = (bindings ?? []) as [string];
      return {
        rows: (openSessions[name] ?? []).map((ended, pid) => ({
          pid,
          ended,
        })),
      };
    }
    if (sql.includes("WHERE pid = ANY")) {
      const [pids] = (bindings ?? []) as [number[]];
      return {
        rows: pids
          .filter((pid) => !exitedPids.includes(pid))
          .map((pid) => ({ pid })),
      };
    }
    return { rows: [] };
  });
};

vi.mock("../dbclient.ts", () => ({
  newClient: vi.fn(async () => ({ raw, destroy: async () => {} })),
}));

const client = router(t).createCaller({ logger: createLogger() });

const GRANT_ENDS_AT = "2026-12-01T17:30:00-05:00";
const VALID_UNTIL = "VALID UNTIL '2026-12-01T22:30:00.000Z'";
const LOGIN_UNTIL = `WITH LOGIN ${VALID_UNTIL}`;

const context = {
  requestId: "test-request-id",
  grantEndsAt: GRANT_ENDS_AT,
  grantSecretPrefix: GRANT_SECRET_PREFIX,
  db: {
    host: "localhost",
    port: 5432,
    p0User: P0_USER,
    managerSecret:
      "p0/install/postgres/vpc-0a1b2c3d4e5f67890/test-target/p0manager",
    database: "postgres",
    cloud: "rds" as const,
  },
};

const sqlCalls = () => raw.mock.calls.map(([sql]) => sql);

const filterDropStatements = () =>
  sqlCalls().filter((sql) => sql.startsWith("DROP ROLE"));

const filterWriteStatements = () =>
  sqlCalls().filter(
    (sql) =>
      /^(CREATE|ALTER|DROP) ROLE/.test(sql) ||
      sql.includes("pg_terminate_backend")
  );

const filterGrantAndWriteStatements = () =>
  sqlCalls().filter(
    (sql) =>
      /^(GRANT|REVOKE|CREATE ROLE|ALTER ROLE|DROP ROLE)/.test(sql) ||
      sql.includes("pg_terminate_backend")
  );

// The SCRAM verifier is random, so only its shape is checked here.
const PASSWORD = "PASSWORD 'SCRAM-SHA-256\\$4096:[^']+'";

const matchStatements = (patterns: string[]) =>
  patterns.map((pattern) => expect.stringMatching(new RegExp(`^${pattern}$`)));

beforeEach(() => {
  vi.clearAllMocks();
  fakeDb();
});

describe("Postgres deleteUser connector boundary", () => {
  it("refuses to drop the connector's own user", async () => {
    await expect(
      client.deleteUser({ userId: P0_USER, userBody: P0_USER, context })
    ).rejects.toThrow("the connector's own identity");
    expect(filterDropStatements()).toEqual([]);
  });

  it("refuses to drop a role the connector inherits", async () => {
    fakeDb({ connectorHeldRoles: ["p0_connector_group"] });
    await expect(
      client.deleteUser({
        userId: "p0_connector_group",
        userBody: "p0_connector_group",
        context,
      })
    ).rejects.toThrow("the connector's own identity");
    expect(filterDropStatements()).toEqual([]);
  });

  it("only drops a user that no longer exists", async () => {
    await client.deleteUser({
      userId: "p0_alice",
      userBody: "p0_alice",
      context,
    });
    expect(filterWriteStatements()).toEqual(['DROP ROLE IF EXISTS "p0_alice"']);
  });

  it("deletes the user's grant secret after it drops the user", async () => {
    fakeDb({ existingRoles: ["p0_alice"], existingSecrets: [ALICE_SECRET] });
    await client.deleteUser({
      userId: "p0_alice",
      userBody: "p0_alice",
      context,
    });
    expect(secrets.deleteSecret).toHaveBeenCalledWith({ ref: ALICE_SECRET });
    expect(secretValues.has(ALICE_SECRET)).toBe(false);
  });

  it("blocks new sign-ins and ends open sessions before it drops the user", async () => {
    fakeDb({
      existingRoles: ["p0_alice"],
      openSessions: { p0_alice: [true, true] },
    });
    await client.deleteUser({
      userId: "p0_alice",
      userBody: "p0_alice",
      context,
    });
    expect(filterWriteStatements()).toEqual([
      'ALTER ROLE "p0_alice" NOLOGIN',
      "SELECT pid, pg_terminate_backend(pid) AS ended FROM pg_stat_activity WHERE usename = ?",
      'DROP ROLE IF EXISTS "p0_alice"',
    ]);
  });

  it("drops the user, then throws, when a session doesn't end", async () => {
    fakeDb({
      existingRoles: ["p0_alice"],
      openSessions: { p0_alice: [true, false] },
    });
    await expect(
      client.deleteUser({ userId: "p0_alice", userBody: "p0_alice", context })
    ).rejects.toThrow("failed to end its open sessions");
    expect(filterDropStatements()).toEqual(['DROP ROLE IF EXISTS "p0_alice"']);
  });

  it("doesn't throw when a session exits on its own before it is ended", async () => {
    fakeDb({
      existingRoles: ["p0_alice"],
      openSessions: { p0_alice: [true, false] },
      exitedPids: [1],
    });
    await client.deleteUser({
      userId: "p0_alice",
      userBody: "p0_alice",
      context,
    });
    expect(filterDropStatements()).toEqual(['DROP ROLE IF EXISTS "p0_alice"']);
  });

  it("drops the user, then throws, when ending sessions fails", async () => {
    fakeDb({
      existingRoles: ["p0_alice"],
      existingSecrets: [ALICE_SECRET],
      terminateFails: true,
    });
    await expect(
      client.deleteUser({ userId: "p0_alice", userBody: "p0_alice", context })
    ).rejects.toThrow("failed to end its open sessions");
    expect(filterDropStatements()).toEqual(['DROP ROLE IF EXISTS "p0_alice"']);
    expect(secretValues.has(ALICE_SECRET)).toBe(false);
  });
});

describe("Postgres role drop with dependent objects", () => {
  const CLEANUP =
    'REASSIGN OWNED BY "p0_alice" TO <new owner>; DROP OWNED BY "p0_alice";';

  it("names the user, its databases and the cleanup when the user still owns objects", async () => {
    fakeDb({
      existingRoles: ["p0_alice"],
      existingSecrets: [ALICE_SECRET],
      ownedIn: { p0_alice: ["analytics", "postgres"] },
    });
    const error = await client
      .deleteUser({ userId: "p0_alice", userBody: "p0_alice", context })
      .catch((e: unknown) => e);
    expect(error).toMatchObject({
      code: "CONFLICT",
      data: {
        type: "dependency_violation",
        payload: { username: "p0_alice", databases: "analytics, postgres" },
      },
    });
    const { message } = (error as ConnectorError).data;
    expect(message).toContain('drop the user "p0_alice"');
    expect(message).toContain(
      "in these databases: analytics, postgres. In each of them, run:"
    );
    expect(message).toContain(CLEANUP);
  });

  it("names the access role and its databases when the role still owns objects", async () => {
    fakeDb({ ownedIn: { p0_role: ["postgres"] } });
    await expect(
      client.deleteAccessResource({ resourceId: "p0_role", context })
    ).rejects.toMatchObject({
      data: {
        type: "dependency_violation",
        payload: { rolename: "p0_role", databases: "postgres" },
        message: expect.stringMatching(
          /drop the role "p0_role".*REASSIGN OWNED BY "p0_role" TO <new owner>; DROP OWNED BY "p0_role";/
        ),
      },
    });
  });

  it("still gives the cleanup when no database lists the dependency", async () => {
    fakeDb({ ownedIn: { p0_alice: [] } });
    await expect(
      client.deleteUser({ userId: "p0_alice", userBody: "p0_alice", context })
    ).rejects.toThrow(
      `still owns objects or holds privileges. In each database where it does, run: ${CLEANUP}`
    );
  });

  it("keeps the dependency error when the database lookup fails", async () => {
    fakeDb({ ownedIn: { p0_role: ["postgres"] }, shdependFails: true });
    await expect(
      client.deleteAccessResource({ resourceId: "p0_role", context })
    ).rejects.toMatchObject({
      data: { type: "dependency_violation", payload: { databases: "" } },
    });
  });

  it("reports sessions it could not end when the drop fails", async () => {
    fakeDb({
      existingRoles: ["p0_alice"],
      openSessions: { p0_alice: [false] },
      ownedIn: { p0_alice: ["postgres"] },
    });
    await expect(
      client.deleteUser({ userId: "p0_alice", userBody: "p0_alice", context })
    ).rejects.toMatchObject({
      data: {
        type: "dependency_violation",
        payload: { sessionsNotEnded: true },
      },
    });
  });

  it("maps another PostgreSQL refusal to its connector error type", async () => {
    fakeDb({ dropFailsWith: "42501" });
    await expect(
      client.deleteAccessResource({ resourceId: "p0_role", context })
    ).rejects.toMatchObject({
      code: "FORBIDDEN",
      data: { type: "insufficient_privileges", payload: { sqlState: "42501" } },
    });
  });

  it("passes through a failure that PostgreSQL did not answer with", async () => {
    fakeDb({ roleWriteFails: true });
    await expect(
      client.provisionUser({ userBody: "p0_alice", context })
    ).rejects.not.toBeInstanceOf(ConnectorError);
  });
});

describe("Postgres shared login end", () => {
  it("creates a missing user with a password, stored in its grant secret", async () => {
    await client.provisionUser({ userBody: "p0_alice", context });
    expect(filterWriteStatements()).toEqual(
      matchStatements([`CREATE ROLE "p0_alice" ${LOGIN_UNTIL} ${PASSWORD}`])
    );
    const password = secretValues.get(ALICE_SECRET);
    expect(password).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(filterWriteStatements()[0]).not.toContain(password);
  });

  // Bind moves the end, so provisioning an existing user writes nothing
  it("keeps an existing user and its password", async () => {
    fakeDb({ existingRoles: ["p0_alice"], existingSecrets: [ALICE_SECRET] });
    await client.provisionUser({ userBody: "p0_alice", context });
    expect(filterWriteStatements()).toEqual([]);
    expect(secretValues.get(ALICE_SECRET)).toBe("old-password");
  });

  it("sets a new password on an existing user whose grant secret is missing", async () => {
    fakeDb({ existingRoles: ["p0_alice"] });
    await client.provisionUser({ userBody: "p0_alice", context });
    expect(filterWriteStatements()).toEqual(
      matchStatements([`ALTER ROLE "p0_alice" ${LOGIN_UNTIL} ${PASSWORD}`])
    );
    expect(secretValues.get(ALICE_SECRET)).toMatch(/^[A-Za-z0-9_-]{43}$/);
  });

  it("reuses a grant secret left from an earlier user", async () => {
    fakeDb({ existingSecrets: [ALICE_SECRET] });
    await client.provisionUser({ userBody: "p0_alice", context });
    expect(secretValues.get(ALICE_SECRET)).toMatch(/^[A-Za-z0-9_-]{43}$/);
  });

  it("deletes the grant secret when it can't set the password", async () => {
    fakeDb({ roleWriteFails: true });
    await expect(
      client.provisionUser({ userBody: "p0_alice", context })
    ).rejects.toThrow();
    expect(secretValues.has(ALICE_SECRET)).toBe(false);
  });

  it("returns null and writes nothing for a missing user", async () => {
    await expect(
      client.identifyUser({ userBody: "p0_alice", context })
    ).resolves.toBeNull();
    expect(filterWriteStatements()).toEqual([]);
  });

  it("returns null and writes nothing for a user without its grant secret", async () => {
    fakeDb({ existingRoles: ["p0_alice"] });
    await expect(
      client.identifyUser({ userBody: "p0_alice", context })
    ).resolves.toBeNull();
    expect(filterWriteStatements()).toEqual([]);
  });

  // Revoke identifies the user too, so identifying must not re-enable it
  it("writes nothing when it identifies an existing user", async () => {
    fakeDb({ existingRoles: ["p0_alice"], existingSecrets: [ALICE_SECRET] });
    await expect(
      client.identifyUser({ userBody: "p0_alice", context })
    ).resolves.toBe("p0_alice");
    expect(filterWriteStatements()).toEqual([]);
  });

  it("moves the user's end and allows sign-in when it binds a grant", async () => {
    fakeDb({ existingRoles: ["p0_alice", "p0_role"] });
    await client.bindAccessResource({
      userId: "p0_alice",
      userBody: "p0_alice",
      resourceId: "p0_role",
      context,
    });
    expect(filterGrantAndWriteStatements()).toEqual([
      'GRANT "p0_role" TO "p0_alice"',
      `ALTER ROLE "p0_alice" ${LOGIN_UNTIL}`,
    ]);
  });

  it("refuses to move the end of the connector's own user", async () => {
    fakeDb({ existingRoles: [P0_USER] });
    await expect(
      client.provisionUser({ userBody: P0_USER, context })
    ).rejects.toThrow("the connector's own identity");
    expect(filterWriteStatements()).toEqual([]);
    expect(secrets.createSecret).not.toHaveBeenCalled();
  });

  it.each([
    ["is missing", undefined],
    ["is not a timestamp", "tomorrow'; DROP ROLE x; --"],
    ["has no offset", "2026-12-01T17:30:00"],
  ])("refuses a request whose grantEndsAt %s", async (_, grantEndsAt) => {
    fakeDb({ existingRoles: ["p0_alice"] });
    await expect(
      client.provisionUser({
        userBody: "p0_alice",
        // @ts-expect-error -- the request is invalid on purpose
        context: { ...context, grantEndsAt },
      })
    ).rejects.toThrow();
    expect(raw).not.toHaveBeenCalled();
  });
});

describe("Postgres revoke retries", () => {
  const unbind = () =>
    client.unbindAccessResource({
      userId: "p0_alice",
      userBody: "p0_alice",
      resourceId: "p0_role",
      context,
    });

  it("unbinds a bound grant and moves the user's end without allowing sign-in", async () => {
    fakeDb({
      existingRoles: ["p0_alice", "p0_role"],
      memberships: [["p0_role", "p0_alice"]],
    });
    await unbind();
    expect(filterGrantAndWriteStatements()).toEqual([
      'REVOKE "p0_role" FROM "p0_alice"',
      `ALTER ROLE "p0_alice" ${VALID_UNTIL}`,
    ]);
  });

  it("skips the unbind when an earlier attempt already dropped the access role", async () => {
    fakeDb({ existingRoles: ["p0_alice"] });
    await unbind();
    expect(filterGrantAndWriteStatements()).toEqual([
      `ALTER ROLE "p0_alice" ${VALID_UNTIL}`,
    ]);
  });

  it("writes nothing to unbind when the user is gone", async () => {
    await unbind();
    expect(filterGrantAndWriteStatements()).toEqual([]);
  });

  it("skips removing a role policy that is no longer granted", async () => {
    await client.removePoliciesFromResource({
      resourceId: "p0_role",
      policies: [{ type: "role", rolename: "app_rw" }],
      context,
    });
    expect(filterGrantAndWriteStatements()).toEqual([]);
  });

  it("never re-enables sign-in when it retries a revoke after a failed user drop", async () => {
    // The first attempt dropped the access role, then failed to drop the user
    fakeDb({ existingRoles: ["p0_alice"], existingSecrets: [ALICE_SECRET] });
    await client.identifyUser({ userBody: "p0_alice", context });
    await unbind();
    await client.removePoliciesFromResource({
      resourceId: "p0_role",
      policies: [{ type: "role", rolename: "app_rw" }],
      context,
    });
    await client.deleteAccessResource({ resourceId: "p0_role", context });
    await client.deleteUser({
      userId: "p0_alice",
      userBody: "p0_alice",
      context,
    });
    expect(filterGrantAndWriteStatements()).toEqual([
      `ALTER ROLE "p0_alice" ${VALID_UNTIL}`,
      'DROP ROLE IF EXISTS "p0_role"',
      'ALTER ROLE "p0_alice" NOLOGIN',
      expect.stringContaining("pg_terminate_backend"),
      'DROP ROLE IF EXISTS "p0_alice"',
    ]);
  });
});

describe("Postgres upstream failures", () => {
  const unreachable = () =>
    Object.assign(new Error("connect ECONNREFUSED 10.0.0.1:5432"), {
      code: "ECONNREFUSED",
    });

  it.each([
    ["a grant", () => client.provisionUser({ userBody: "p0_alice", context })],
    [
      "a revoke",
      () => client.deleteAccessResource({ resourceId: "p0_role", context }),
    ],
    [
      "a list",
      () => client.list({ query: { type: "role", context: context.db } }),
    ],
  ])(
    "maps an unreachable database in %s to upstream_unavailable",
    async (_, call) => {
      raw.mockRejectedValue(unreachable());
      await expect(call()).rejects.toMatchObject({
        data: { type: "upstream_unavailable" },
      });
    }
  );

  it.each([
    ["28P01", "insufficient_privileges"],
    ["3D000", "object_not_found"],
  ])("maps a list that fails with %s to %s", async (sqlState, type) => {
    raw.mockRejectedValue(serverError(sqlState));
    await expect(
      client.list({ query: { type: "role", context: context.db } })
    ).rejects.toMatchObject({ data: { type, payload: { sqlState } } });
  });

  it("keeps the statement out of the response", async () => {
    raw.mockRejectedValue(
      Object.assign(new Error("ALTER ROLE \"p0_alice\" PASSWORD 'SCRAM'"), {
        code: "42501",
        severity: "ERROR",
      })
    );
    const error = await client
      .provisionUser({ userBody: "p0_alice", context })
      .catch((e: unknown) => e);
    expect(error).toBeInstanceOf(ConnectorError);
    expect(JSON.stringify(error)).not.toContain("ALTER ROLE");
    expect((error as Error).message).not.toContain("ALTER ROLE");
  });

  it("names the grant secret the connector may not write", async () => {
    secrets.createSecret.mockRejectedValueOnce(new UnauthorizedError("aws"));
    await expect(
      client.provisionUser({ userBody: "p0_alice", context })
    ).rejects.toMatchObject({
      data: {
        type: "insufficient_privileges",
        message: expect.stringContaining(ALICE_SECRET),
      },
    });
  });
});
