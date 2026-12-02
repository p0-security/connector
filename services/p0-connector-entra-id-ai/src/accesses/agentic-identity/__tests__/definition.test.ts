import { describe, expect, it } from "vitest";

import { schema } from "../definition.ts";

const ISSUER = "https://gateway.example.p0.app/oauth";
const SUBJECT = "mcps/sharepoint/0123456789abcdef";

describe("agentic identity wire schema", () => {
  it("carries everything createUser needs in the user body", () => {
    expect(
      schema.userBody.safeParse({
        displayName: "p0a-agile-otter-1f2e3d4c",
        issuer: ISSUER,
        subject: SUBJECT,
      }).success
    ).toBe(true);
    expect(
      schema.userBody.safeParse({ displayName: "p0a-agile-otter-1f2e3d4c" })
        .success
    ).toBe(false);
  });

  // Roles are granted per grant, not at creation.
  it("keeps app roles out of the user body", () => {
    expect(
      schema.userBody.parse({
        displayName: "p0a-agile-otter-1f2e3d4c",
        issuer: ISSUER,
        subject: SUBJECT,
        appRoles: ["User.Read.All"],
      })
    ).not.toHaveProperty("appRoles");
  });

  it("requires a list of app roles on every policy", () => {
    expect(schema.policy.safeParse({ appRoles: [] }).success).toBe(true);
    expect(
      schema.policy.safeParse({ appRoles: ["User.Read.All"] }).success
    ).toBe(true);
    expect(schema.policy.safeParse({}).success).toBe(false);
    expect(schema.policy.safeParse({ appRoles: [""] }).success).toBe(false);
  });

  it("accepts only the unsupported lister query", () => {
    expect(schema.listerQuery.safeParse({ type: "unsupported" }).success).toBe(
      true
    );
    expect(schema.listerQuery.safeParse({ type: "apps" }).success).toBe(false);
  });

  it("keeps the request context to the id and the directory", () => {
    expect(
      schema.requestContext.parse({
        requestId: "r",
        directoryId: "11111111-2222-3333-4444-555555555555",
        appRoles: ["ignored"],
      })
    ).toEqual({
      requestId: "r",
      directoryId: "11111111-2222-3333-4444-555555555555",
    });
  });
});
