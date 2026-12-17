// modelled on services/p0-connector-gcp-service-account/src/accesses/agentic-identity/definition.ts
import { newZodResourceRootParsers } from "@p0security/connector-core";
import { z } from "zod";

/** The agent identity to find or create, and the directory user who sponsors
 * it: the person who requested the grant. Everything `createUser` needs is
 * here. The perimeter's namespacing guards re-check each field's shape. */
const userBody = z.object({
  displayName: z.string().min(1),
  sponsorUpn: z.string().min(1),
});

/** The agent identity's client ID. */
const userId = z.string().min(1);

/** An agent identity holds no policies: what it may reach is consented on
 * the blueprint and granted by each product. The framework still needs a
 * shape, so this one is empty. */
const policy = z.object({}).strict();

// Listing is refused by this connector, but the framework mounts the endpoint
// unconditionally, so the query still needs a shape.
const listerQuery = z.object({
  type: z.literal("unsupported"),
});

const listerResponse = z
  .object({
    key: z.string(),
    value: z.string(),
    group: z.string().optional(),
  })
  .array();

/** `directoryId` is the Entra tenant the request was approved against. Every
 * call checks it is the tenant this connector runs in. */
const requestContext = z.object({
  requestId: z.string(),
  directoryId: z.string().min(1),
});

export const schema = {
  userBody,
  userId,
  policy,
  listerQuery,
  listerResponse,
  requestContext,
};

export const spec = newZodResourceRootParsers(schema);
