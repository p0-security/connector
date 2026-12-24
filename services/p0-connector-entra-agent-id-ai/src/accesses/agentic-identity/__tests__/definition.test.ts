import { describe, expect, it } from "vitest";

import { schema } from "../definition.ts";

const NAME = "p0a-agile-otter-1f2e3d4c";
const SPONSOR = "ada@contoso.com";

describe("agentic identity wire schema", () => {
  it("carries the name and the sponsor in the user body", () => {
    expect(
      schema.userBody.safeParse({ displayName: NAME, sponsorUpn: SPONSOR })
        .success
    ).toBe(true);
    expect(schema.userBody.safeParse({ displayName: NAME }).success).toBe(
      false
    );
  });

  it("accepts only an empty policy", () => {
    expect(schema.policy.safeParse({}).success).toBe(true);
    expect(
      schema.policy.safeParse({ appRoles: ["User.Read.All"] }).success
    ).toBe(false);
  });

  it("accepts only the unsupported lister query", () => {
    expect(schema.listerQuery.safeParse({ type: "unsupported" }).success).toBe(
      true
    );
    expect(schema.listerQuery.safeParse({ type: "agents" }).success).toBe(
      false
    );
  });

  it("keeps the request context to the id and the directory", () => {
    expect(
      schema.requestContext.parse({
        requestId: "r",
        directoryId: "11111111-2222-3333-4444-555555555555",
        sponsorUpn: "ignored",
      })
    ).toEqual({
      requestId: "r",
      directoryId: "11111111-2222-3333-4444-555555555555",
    });
  });
});
