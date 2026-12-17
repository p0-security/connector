import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { newGraphClient } from "../client.ts";

const { getToken } = vi.hoisted(() => ({
  getToken: vi.fn(async (_scopes: unknown) => ({
    token: "managed-identity-token",
    expiresOnTimestamp: Date.now() + 60_000,
  })),
}));

vi.mock("@azure/identity", () => ({
  DefaultAzureCredential: vi.fn(function (this: { getToken: unknown }) {
    this.getToken = getToken;
  }),
}));

let fetchMock: ReturnType<typeof vi.fn<typeof fetch>>;

beforeEach(() => {
  getToken.mockClear();
  fetchMock = vi.fn<typeof fetch>(async () =>
    Response.json({ value: [] }, { status: 200 })
  );
  vi.stubGlobal("fetch", fetchMock);
});

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("newGraphClient", () => {
  it("calls Graph with the managed identity's token for Graph", async () => {
    await newGraphClient().api("/sites").get();

    expect([getToken.mock.calls[0]?.[0]].flat()).toEqual([
      "https://graph.microsoft.com/.default",
    ]);
    const init = fetchMock.mock.calls[0]?.[1];
    expect(new Headers(init?.headers).get("Authorization")).toBe(
      "Bearer managed-identity-token"
    );
  });
});
