import { ConnectorError } from "@p0security/connector-core";
import { describe, expect, it } from "vitest";

import { callGraph, mapGraphError, messageOf, statusOf } from "../errors.ts";

const PAYLOAD = {
  requestId: "req-1",
  query:
    "contoso.sharepoint.com,2c712604-1370-44e7-a1f5-426573fda80a,2d2244c3-251a-49ea-93a8-39e1c3a060fe",
};

/** A `GraphError`-shaped failure: the status on `statusCode`. */
const graphError = (statusCode: number, message = "refused") =>
  Object.assign(new Error(message), { statusCode, code: "accessDenied" });

describe("statusOf", () => {
  it("reads the status from statusCode", () => {
    expect(statusOf(graphError(404))).toBe(404);
  });

  // The SDK sets -1 when the call never got a response.
  it("answers undefined when there is no status", () => {
    expect(statusOf(graphError(-1))).toBeUndefined();
    expect(statusOf(new Error("socket hang up"))).toBeUndefined();
    expect(statusOf(undefined)).toBeUndefined();
  });
});

describe("mapGraphError", () => {
  it("maps a 404 to object_not_found", () => {
    expect(mapGraphError(graphError(404), PAYLOAD).data.type).toBe(
      "object_not_found"
    );
  });

  it.each([401, 403])(
    "maps a %i to insufficient_privileges, naming the permission",
    (status) => {
      const { data } = mapGraphError(graphError(status), PAYLOAD);

      expect(data.type).toBe("insufficient_privileges");
      expect(data.message).toContain("Sites.FullControl.All");
    }
  );

  // The SDK has already retried it, honouring Retry-After.
  it("maps a 429 to rate_limited", () => {
    expect(mapGraphError(graphError(429), PAYLOAD).data.type).toBe(
      "rate_limited"
    );
  });

  it("maps a 5xx to upstream_unavailable and anything else to unknown", () => {
    expect(mapGraphError(graphError(503), PAYLOAD).data.type).toBe(
      "upstream_unavailable"
    );
    expect(mapGraphError(graphError(400), PAYLOAD).data.type).toBe("unknown");
    expect(mapGraphError(new Error("socket hang up"), PAYLOAD).data.type).toBe(
      "unknown"
    );
  });

  it("keeps the payload", () => {
    expect(mapGraphError(graphError(404), PAYLOAD).data.payload).toEqual(
      PAYLOAD
    );
  });

  it("passes an already-categorized error through untouched", () => {
    const original = new ConnectorError({
      type: "dependency_violation",
      message: "already categorized",
      payload: PAYLOAD,
    });

    expect(mapGraphError(original, PAYLOAD)).toBe(original);
  });
});

describe("messageOf", () => {
  it("reads an error's message, and stringifies anything else", () => {
    expect(messageOf(graphError(400, "Bad request"))).toBe("Bad request");
    expect(messageOf("plain")).toBe("plain");
  });
});

describe("callGraph", () => {
  it("answers what the call answers", async () => {
    await expect(callGraph(async () => 42, PAYLOAD)).resolves.toBe(42);
  });

  it("throws a categorized error when the call fails", async () => {
    await expect(
      callGraph(() => Promise.reject(graphError(404)), PAYLOAD)
    ).rejects.toMatchObject({ data: { type: "object_not_found" } });
  });
});
