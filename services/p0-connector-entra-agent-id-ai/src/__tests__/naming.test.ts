import { describe, expect, it } from "vitest";

import {
  isAgenticIdentityName,
  isGuid,
  isUserPrincipalName,
} from "../naming.ts";

describe("isAgenticIdentityName", () => {
  it("accepts the name P0 sends", () => {
    expect(isAgenticIdentityName("p0a-agile-otter-1f2e3d4c")).toBe(true);
  });

  it.each([
    ["no name", undefined],
    ["a name without the p0a- prefix", "admin-app"],
    ["a name with a quote in it", "p0a-agile-otter-1f2e3d4c')"],
    ["a name with upper case hex", "p0a-agile-otter-1F2E3D4C"],
    ["a name over 64 characters", `p0a-${"a".repeat(50)}-otter-1f2e3d4c`],
  ])("refuses %s", (_, name) => {
    expect(isAgenticIdentityName(name)).toBe(false);
  });
});

// A client ID is written into Graph paths.
describe("isGuid", () => {
  it("accepts a GUID in any case", () => {
    expect(isGuid("cccccccc-0000-4000-8000-000000000003")).toBe(true);
    expect(isGuid("CCCCCCCC-0000-4000-8000-000000000003")).toBe(true);
  });

  it("refuses anything with more after it", () => {
    expect(isGuid("cccccccc-0000-4000-8000-000000000003')/owners")).toBe(false);
  });
});

describe("isUserPrincipalName", () => {
  it.each(["ada@contoso.com", "ada.lovelace+p0@eng.contoso.co.uk"])(
    "accepts %s",
    (upn) => {
      expect(isUserPrincipalName(upn)).toBe(true);
    }
  );

  it.each([
    ["no domain", "ada"],
    ["a path", "ada@contoso.com/memberOf"],
    ["a query", "ada@contoso.com?$select=id"],
    ["a quote", "a'da@contoso.com"],
    ["a guest's #EXT# name", "ada_fabrikam.com#EXT#@contoso.com"],
    ["over 113 characters", `${"a".repeat(110)}@contoso.com`],
  ])("refuses one with %s", (_, upn) => {
    expect(isUserPrincipalName(upn)).toBe(false);
  });
});
