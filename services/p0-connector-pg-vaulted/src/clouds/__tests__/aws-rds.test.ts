import { beforeEach, describe, expect, it, vi } from "vitest";

import { target } from "../../__tests__/fixtures.ts";
import { awsRdsConfig, readManagerCredential } from "../aws-rds.ts";

const { getSecretValue } = vi.hoisted(() => ({ getSecretValue: vi.fn() }));

vi.mock("@p0security/connector-secret-manager-client", () => ({
  createSecretManagerClient: async () => ({ getSecretValue }),
}));

const { host, managerSecret } = target;

const holds = (value: Record<string, unknown>) =>
  getSecretValue.mockResolvedValue({ value: JSON.stringify(value) });

beforeEach(() => {
  vi.stubEnv("AWS_REGION", "us-east-1");
  getSecretValue.mockReset();
  holds({ username: "p0manager", password: "pw", host });
});

describe("readManagerCredential", () => {
  it("returns the username and password when the secret's host is the request's, ignoring case", async () => {
    holds({ username: "p0manager", password: "pw", host: host.toUpperCase() });

    await expect(readManagerCredential(managerSecret, host)).resolves.toEqual({
      username: "p0manager",
      password: "pw",
    });
  });

  it("refuses a secret whose host is another host", async () => {
    await expect(
      readManagerCredential(managerSecret, `other-${host}`)
    ).rejects.toThrow("pg-vaulted's manager secret is not for this host");
  });

  it("refuses a secret with no host", async () => {
    holds({ username: "p0manager", password: "pw" });

    await expect(readManagerCredential(managerSecret, host)).rejects.toThrow(
      "must be a JSON object with a username, a password and a host"
    );
  });

  it("leaves the secret's value out of the error when it isn't JSON", async () => {
    getSecretValue.mockResolvedValue({ value: "pw-not-json" });

    const error = await readManagerCredential(managerSecret, host).catch(
      (e: unknown) => e
    );
    expect(error).toBeInstanceOf(Error);
    expect((error as Error).message).not.toContain("pw-not-json");
  });
});

describe("fetchDbPassword", () => {
  it("refuses a secret whose username is not the request's", async () => {
    await expect(
      awsRdsConfig.fetchDbPassword({ ...target, user: "someone" })
    ).rejects.toThrow("pg-vaulted's manager secret is not for this username");
  });
});
