import { beforeEach, describe, expect, it, vi } from "vitest";

import {
  REPLICATION_DELAYS_MS,
  retryWhileReplicating,
  untilReplicated,
} from "../replication.ts";

const graphError = (statusCode: number, message = "refused") =>
  Object.assign(new Error(message), { statusCode });

/** Entra's answer for an object it hasn't replicated yet. */
const NOT_REPLICATED = "Object with id 'bbbbbbbb' not found.";

let waitFor: ReturnType<typeof vi.fn<(ms: number) => Promise<void>>>;

beforeEach(() => {
  waitFor = vi.fn<(ms: number) => Promise<void>>().mockResolvedValue();
});

describe("retryWhileReplicating", () => {
  it.each([
    ["a 404", graphError(404)],
    ["a 400 that says an object wasn't found", graphError(400, NOT_REPLICATED)],
    [
      "a 400 that says an object doesn't exist",
      graphError(400, "Resource 'x' does not exist."),
    ],
  ])("retries %s", async (_, error) => {
    const write = vi
      .fn<() => Promise<string>>()
      .mockRejectedValueOnce(error)
      .mockResolvedValue("done");

    await expect(retryWhileReplicating(write, waitFor)).resolves.toBe("done");
    expect(write).toHaveBeenCalledTimes(2);
    expect(waitFor).toHaveBeenCalledWith(REPLICATION_DELAYS_MS[0]);
  });

  it.each([
    ["any other 400", graphError(400, "Invalid value for 'displayName'.")],
    ["a 403", graphError(403)],
  ])("throws %s at once", async (_, error) => {
    const write = vi.fn<() => Promise<string>>().mockRejectedValue(error);

    await expect(retryWhileReplicating(write, waitFor)).rejects.toBe(error);
    expect(write).toHaveBeenCalledTimes(1);
    expect(waitFor).not.toHaveBeenCalled();
  });

  it("throws the last failure once the delays run out", async () => {
    const error = graphError(404);
    const write = vi.fn<() => Promise<string>>().mockRejectedValue(error);

    await expect(retryWhileReplicating(write, waitFor)).rejects.toBe(error);
    expect(write).toHaveBeenCalledTimes(REPLICATION_DELAYS_MS.length + 1);
  });
});

describe("untilReplicated", () => {
  it("reads again until the change shows", async () => {
    const read = vi
      .fn<() => Promise<string | undefined>>()
      .mockResolvedValueOnce(undefined)
      .mockResolvedValue("found");

    await expect(untilReplicated(read, waitFor)).resolves.toBe("found");
    expect(waitFor).toHaveBeenCalledTimes(1);
  });

  it("answers undefined when the change never shows", async () => {
    const read = vi
      .fn<() => Promise<string | undefined>>()
      .mockResolvedValue(undefined);

    await expect(untilReplicated(read, waitFor)).resolves.toBeUndefined();
    expect(read).toHaveBeenCalledTimes(REPLICATION_DELAYS_MS.length + 1);
  });
});
