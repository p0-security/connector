import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { newGraphClient } from "../client.ts";

const { ClientAssertionCredential, managedIdentityToken } = vi.hoisted(() => {
  const managedIdentityToken = vi.fn(async () => ({
    token: "managed-identity-token",
    expiresOnTimestamp: Date.now() + 60_000,
  }));
  const ClientAssertionCredential = vi.fn(function (
    this: { getToken: unknown },
    _tenantId: string,
    _clientId: string,
    _assertion: () => Promise<string>
  ) {
    this.getToken = async () => ({
      token: "blueprint-token",
      expiresOnTimestamp: Date.now() + 60_000,
    });
  });
  return { ClientAssertionCredential, managedIdentityToken };
});

vi.mock("@azure/identity", () => ({
  ClientAssertionCredential,
  DefaultAzureCredential: vi.fn(function (this: { getToken: unknown }) {
    this.getToken = managedIdentityToken;
  }),
}));

const TENANT_ID = "11111111-2222-3333-4444-555555555555";
const BLUEPRINT_APP_ID = "aaaaaaaa-0000-4000-8000-000000000001";

beforeEach(() => {
  ClientAssertionCredential.mockClear();
  managedIdentityToken.mockClear();
  vi.stubGlobal(
    "fetch",
    vi.fn(async () => Response.json({ value: [] }, { status: 200 }))
  );
});

afterEach(() => {
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
});

describe("newGraphClient", () => {
  // A missing setting mustn't stop the process at startup, so the client
  // reads its settings only when it signs in.
  it("builds without its settings and signs in only on the first call", () => {
    vi.stubEnv("P0_INVOKER_TENANT_ID", "");

    expect(() => newGraphClient()).not.toThrow();
    expect(ClientAssertionCredential).not.toHaveBeenCalled();
  });

  it("refuses to sign in while a setting is unset", async () => {
    vi.stubEnv("P0_INVOKER_TENANT_ID", TENANT_ID);
    vi.stubEnv("P0_AGENT_IDENTITY_BLUEPRINT_APP_ID", "");

    await expect(newGraphClient().api("/users").get()).rejects.toThrow(
      "P0_AGENT_IDENTITY_BLUEPRINT_APP_ID isn't set"
    );
  });

  it("signs in as the blueprint with the managed identity's token as its assertion", async () => {
    vi.stubEnv("P0_INVOKER_TENANT_ID", TENANT_ID);
    vi.stubEnv("P0_AGENT_IDENTITY_BLUEPRINT_APP_ID", BLUEPRINT_APP_ID);

    await newGraphClient().api("/users").get();

    expect(ClientAssertionCredential).toHaveBeenCalledWith(
      TENANT_ID,
      BLUEPRINT_APP_ID,
      expect.any(Function)
    );
    const assertion = ClientAssertionCredential.mock.calls[0]?.[2];
    await expect(assertion?.()).resolves.toBe("managed-identity-token");
    expect(managedIdentityToken).toHaveBeenCalledWith(
      "api://AzureADTokenExchange/.default"
    );
  });
});
