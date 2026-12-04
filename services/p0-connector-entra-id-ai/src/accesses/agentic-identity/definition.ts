// modelled on services/p0-connector-gcp-service-account/src/accesses/agentic-identity/definition.ts
import { newZodResourceRootParsers } from "@p0security/connector-core";
import { z } from "zod";

/** The app registration to find or create, and the federated identity that may
 * sign in as it. Everything `createUser` needs is here. The perimeter's
 * namespacing guards re-check each field's shape, and the issuer is pinned to
 * the install's own. */
const userBody = z.object({
  displayName: z.string().min(1),
  issuer: z.string().min(1),
  subject: z.string().min(1),
});

/** The app's client ID. */
const userId = z.string().min(1);

/** The Microsoft Graph app roles the app holds, by value
 * (`User.Read.All`). An empty list holds none. */
const policy = z.object({
  appRoles: z.array(z.string().min(1)),
});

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
