import { createLogger } from "@p0security/connector-core";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { router } from "../accesses/sql/handler.ts";
import { t } from "../router.ts";
import { GRANT_SECRET_PREFIX } from "./fixtures.ts";

type FakeDbArgs = {
  existingRoles?: string[];
  // [role, member] pairs
  memberships?: [string, string][];
  schemas?: string[];
  tables?: string[];
};

const raw = vi.fn(
  async (
    _sql: string,
    _bindings?: unknown[]
  ): Promise<{ rows: unknown[] }> => ({ rows: [] })
);

const fakeDb = (args: FakeDbArgs = {}) => {
  const {
    existingRoles = [],
    memberships = [],
    schemas = [],
    tables = [],
  } = args;
  raw.mockImplementation(async (sql: string, bindings?: unknown[]) => {
    if (sql === "SELECT rolname FROM pg_roles WHERE rolname = ?") {
      const [name] = (bindings ?? []) as [string];
      return { rows: existingRoles.includes(name) ? [{ rolname: name }] : [] };
    }
    if (sql.includes("JOIN pg_roles u")) {
      const [role, member] = (bindings ?? []) as [string, string];
      const found = memberships.some(([r, m]) => r === role && m === member);
      return { rows: found ? [{}] : [] };
    }
    if (sql.includes("FROM pg_namespace")) {
      const [schema] = (bindings ?? []) as [string];
      return { rows: schemas.includes(schema) ? [{}] : [] };
    }
    if (sql.includes("to_regclass")) {
      const [table] = (bindings ?? []) as [string];
      return { rows: [{ found: tables.includes(table) }] };
    }
    // The connector-role check: no name is the connector's
    return { rows: [] };
  });
};

vi.mock("../dbclient.ts", () => ({
  newClient: vi.fn(async () => ({ raw, destroy: async () => {} })),
}));

const client = router(t).createCaller({ logger: createLogger() });

const context = {
  requestId: "test-request-id",
  grantEndsAt: "2099-01-01T00:00:00Z",
  grantSecretPrefix: GRANT_SECRET_PREFIX,
  db: {
    host: "localhost",
    port: 5432,
    p0User: "p0_iam_manager",
    managerSecret:
      "p0/install/postgres/vpc-0a1b2c3d4e5f67890/test-target/p0manager",
    database: "postgres",
    cloud: "rds" as const,
  },
};

const ROLE = { type: "role", rolename: "app_rw" } as const;
const SCHEMA = {
  type: "schema-privilege",
  privilege: "USAGE",
  schema: "reporting",
} as const;
const TABLE = {
  type: "table-privilege",
  privilege: "SELECT",
  table: "reporting.invoices",
} as const;

const removePolicies = (
  policies: (typeof ROLE | typeof SCHEMA | typeof TABLE)[]
) =>
  client.removePoliciesFromResource({
    resourceId: "p0_role",
    policies,
    context,
  });

const revokes = () =>
  raw.mock.calls.map(([sql]) => sql).filter((sql) => sql.startsWith("REVOKE"));

beforeEach(() => {
  vi.clearAllMocks();
  fakeDb();
});

describe("Postgres sql access revoke retries", () => {
  it("revokes every policy while the role, schema and table exist", async () => {
    fakeDb({
      existingRoles: ["p0_role"],
      memberships: [["app_rw", "p0_role"]],
      schemas: ["reporting"],
      tables: ['"reporting"."invoices"'],
    });
    await removePolicies([ROLE, SCHEMA, TABLE]);
    expect(revokes()).toEqual([
      'REVOKE "app_rw" FROM "p0_role"',
      'REVOKE USAGE ON SCHEMA "reporting" FROM "p0_role"',
      'REVOKE SELECT ON TABLE "reporting"."invoices" FROM "p0_role"',
    ]);
  });

  it("revokes nothing once an earlier attempt dropped the access role", async () => {
    await removePolicies([ROLE, SCHEMA, TABLE]);
    expect(revokes()).toEqual([]);
  });

  it("skips a role policy that is no longer granted", async () => {
    fakeDb({ existingRoles: ["p0_role"] });
    await removePolicies([ROLE]);
    expect(revokes()).toEqual([]);
  });

  it("skips a privilege on a dropped schema", async () => {
    fakeDb({ existingRoles: ["p0_role"] });
    await removePolicies([SCHEMA]);
    expect(revokes()).toEqual([]);
  });

  it("skips a privilege on a dropped table", async () => {
    fakeDb({ existingRoles: ["p0_role"] });
    await removePolicies([TABLE]);
    expect(revokes()).toEqual([]);
  });
});
