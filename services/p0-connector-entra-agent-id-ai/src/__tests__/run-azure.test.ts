import type * as connectorModule from "@p0security/connector-core";
import { describe, expect, it, vi } from "vitest";

import { connectorRouter } from "../router.ts";
// The Azure entry point, which starts its server as it loads.
import "../run-azure.ts";

// `vi.hoisted` guarantees this exists before the (hoisted) `vi.mock` factory runs.
const runAzureConnector = vi.hoisted(() =>
  vi.fn<typeof connectorModule.runAzureConnector>()
);

vi.mock("@p0security/connector-core", async (importOriginal) => ({
  ...(await importOriginal<typeof connectorModule>()),
  runAzureConnector,
}));

describe("the Azure entry point", () => {
  it("serves the connector's router", () => {
    expect(runAzureConnector).toHaveBeenCalledTimes(1);
    expect(runAzureConnector).toHaveBeenCalledWith(
      "P0 Microsoft Entra Agent ID (AI) connector",
      connectorRouter,
      expect.any(Function)
    );
  });

  // Every procedure logs through the logger in its context.
  it("gives each request a context with a logger", async () => {
    const createContext = runAzureConnector.mock.calls[0]?.[2];

    await expect(
      // @ts-expect-error The Express request and response are left out: every request gets the same context.
      createContext?.()
    ).resolves.toEqual({
      logger: expect.objectContaining({ info: expect.any(Function) }),
    });
  });
});
