import { messageOf, statusOf } from "./errors.ts";

/**
 * Delays before each retry while Entra replicates a change made seconds
 * earlier: about 15 seconds in all. A grant often names an agent identity
 * Microsoft Entra Agent ID (AI) made moments before, which Graph may not find
 * yet, and SharePoint may refuse a permission for it. The SDK's own retries cover
 * 429, 503 and 504 only.
 */
export const REPLICATION_DELAYS_MS: readonly number[] = [
  1_000, 2_000, 4_000, 8_000,
];

/** Waits `ms` milliseconds. Injected so tests don't wait. */
export type Wait = (ms: number) => Promise<void>;

export const wait: Wait = (ms) =>
  new Promise((resolve) => setTimeout(resolve, ms));

/** Graph's answer when an object it was just given hasn't replicated yet:
 * a 404, or a 400 that says an object it names wasn't found. Any other 400 is
 * a request Graph will never accept, so it isn't retried. */
const isReplicationLag = (error: unknown): boolean => {
  const status = statusOf(error);
  return (
    status === 404 ||
    (status === 400 && /not found|does not exist/i.test(messageOf(error)))
  );
};

/**
 * Runs a write that names an object created moments ago, retrying while
 * Graph says that object isn't there yet. The last failure is thrown as it
 * came.
 */
export const retryWhileReplicating = async <T>(
  write: () => Promise<T>,
  waitFor: Wait
): Promise<T> => {
  for (const delay of REPLICATION_DELAYS_MS) {
    try {
      return await write();
    } catch (error) {
      if (!isReplicationLag(error)) throw error;
      await waitFor(delay);
    }
  }
  return await write();
};

/**
 * Runs a call that answers `undefined` until a change made moments ago has
 * replicated, retrying while it does. Answers `undefined` if the change never
 * shows.
 */
export const untilReplicated = async <T>(
  call: () => Promise<T | undefined>,
  waitFor: Wait
): Promise<T | undefined> => {
  for (const delay of REPLICATION_DELAYS_MS) {
    const found = await call();
    if (found !== undefined) return found;
    await waitFor(delay);
  }
  return await call();
};
