import { ConnectorError, createLogger } from "@p0security/connector-core";
import { GaxiosError } from "gaxios";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { loadClients } from "../../clients.ts";
import { connectorRouter } from "../../router.ts";

vi.mock("../../clients.ts");

const logger = createLogger();
logger.level = "silent";

const input = { projectId: "my-project", instanceId: "my-instance" };

const get = vi.fn();

const lookUp = () =>
  connectorRouter.createCaller({ logger }).cloudsql.install.hostname.get(input);

describe("cloudsql.install.hostname.get", () => {
  beforeEach(() => {
    get.mockReset();
    vi.mocked(loadClients).mockResolvedValue({
      sqladmin: { instances: { get } },
    } as never);
  });

  it("prefers the Private Service Connect DNS name and strips its trailing dot", async () => {
    get.mockResolvedValue({
      data: {
        dnsNames: [
          { connectionType: "PUBLIC", name: "public.example." },
          {
            connectionType: "PRIVATE_SERVICE_CONNECT",
            name: "abc.us-west1.sql.goog.",
          },
        ],
        ipAddresses: [{ type: "PRIVATE", ipAddress: "10.0.0.5" }],
      },
    });

    await expect(lookUp()).resolves.toEqual({
      hostname: "abc.us-west1.sql.goog",
    });
    expect(get).toHaveBeenCalledWith({
      project: "my-project",
      instance: "my-instance",
    });
  });

  it("falls back to the private IP address", async () => {
    get.mockResolvedValue({
      data: {
        ipAddresses: [
          { type: "PRIMARY", ipAddress: "34.1.2.3" },
          { type: "PRIVATE", ipAddress: "10.0.0.5" },
        ],
      },
    });

    await expect(lookUp()).resolves.toEqual({ hostname: "10.0.0.5" });
  });

  it("rejects an instance with no reachable address", async () => {
    get.mockResolvedValue({
      data: { ipAddresses: [{ type: "PRIMARY", ipAddress: "34.1.2.3" }] },
    });

    const rejection = lookUp();

    await expect(rejection).rejects.toBeInstanceOf(ConnectorError);
    await expect(rejection).rejects.toMatchObject({
      data: { type: "validation_error", payload: input },
    });
  });

  it("maps a sqladmin 403 to insufficient_privileges", async () => {
    const error = new GaxiosError(
      "The client is not authorized to make this request.",
      {} as never
    );
    error.status = 403;
    get.mockRejectedValue(error);

    await expect(lookUp()).rejects.toMatchObject({
      message:
        "CloudSQL API request failed for instance 'my-instance' in project 'my-project' (403): The client is not authorized to make this request.",
      data: {
        type: "insufficient_privileges",
        payload: { ...input, status: 403 },
      },
    });
  });
});
