import { describe, expect, it } from "vitest";

import { schema } from "../definition.ts";

const SITE_ID =
  "contoso.sharepoint.com,2c712604-1370-44e7-a1f5-426573fda80a,2d2244c3-251a-49ea-93a8-39e1c3a060fe";

describe("site wire schema", () => {
  it.each(["read", "write", "owner", null])(
    "accepts the role %s, null being a revoke",
    (role) => {
      expect(schema.policy.safeParse({ siteId: SITE_ID, role }).success).toBe(
        true
      );
    }
  );

  // Never written, so never accepted on the wire.
  it("refuses fullcontrol", () => {
    expect(
      schema.policy.safeParse({ siteId: SITE_ID, role: "fullcontrol" }).success
    ).toBe(false);
  });

  it("requires a site on every policy", () => {
    expect(schema.policy.safeParse({ role: "read" }).success).toBe(false);
  });

  it("accepts only the site lister query", () => {
    expect(schema.listerQuery.safeParse({ type: "site" }).success).toBe(true);
    expect(schema.listerQuery.safeParse({ type: "drive" }).success).toBe(false);
  });

  it("keeps the request context to the id and the site", () => {
    expect(
      schema.requestContext.parse({
        requestId: "r",
        siteId: SITE_ID,
        role: "ignored",
      })
    ).toEqual({ requestId: "r", siteId: SITE_ID });
  });
});
