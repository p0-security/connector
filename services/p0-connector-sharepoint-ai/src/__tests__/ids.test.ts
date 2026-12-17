import { describe, expect, it } from "vitest";

import { getSiteKey, isGuid, isPersonalHost } from "../ids.ts";

const SITE_ID =
  "contoso.sharepoint.com,2c712604-1370-44e7-a1f5-426573fda80a,2d2244c3-251a-49ea-93a8-39e1c3a060fe";

describe("isGuid", () => {
  it("accepts a GUID in any case", () => {
    expect(isGuid("bbbbbbbb-0000-4000-8000-000000000002")).toBe(true);
    expect(isGuid("BBBBBBBB-0000-4000-8000-000000000002")).toBe(true);
  });

  // A client ID is written into Graph paths.
  it("refuses anything with more after it", () => {
    expect(isGuid("bbbbbbbb-0000-4000-8000-000000000002')/owners")).toBe(false);
  });
});

describe("getSiteKey", () => {
  it("answers a site ID lowercased, whatever the case of its GUIDs", () => {
    expect(getSiteKey(SITE_ID.toUpperCase())).toBe(SITE_ID);
  });

  it.each([
    ["a bare site collection ID", "2c712604-1370-44e7-a1f5-426573fda80a"],
    ["a sovereign cloud host", SITE_ID.replace(".com", ".us")],
    ["a path after the ID", `${SITE_ID}/permissions`],
    ["a query after the ID", `${SITE_ID}?$select=id`],
  ])("refuses %s", (_, siteId) => {
    expect(getSiteKey(siteId)).toBeUndefined();
  });
});

describe("isPersonalHost", () => {
  it("tells a OneDrive personal site by its host", () => {
    expect(isPersonalHost(SITE_ID.replace("contoso.", "contoso-my."))).toBe(
      true
    );
    expect(isPersonalHost(SITE_ID)).toBe(false);
  });
});
