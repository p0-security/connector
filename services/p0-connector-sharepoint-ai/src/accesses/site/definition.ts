// modelled on services/p0-connector-google-drive-ai/src/accesses/resource/definition.ts
import { newZodResourceRootParsers } from "@p0security/connector-core";
import { z } from "zod";

import { SiteRoles } from "../../graph/api.ts";

// The grantee is the per-grant app registration the Microsoft Entra ID (AI)
// connector made for this grant, and a site permission names an app by client
// ID, so body and id are the same string. Its shape is enforced in
// `validation`, and that the app really is that connector's in the
// primitives, before any write.
const userBody = z.string().min(1);
const userId = z.string().min(1);

// The grantee's one permission on one site: `role` is what the permission
// should converge to, with `null` meaning no permission, which is how
// revocation is expressed.
//
// Three roles, deliberately not SharePoint's four: `fullcontrol` is never
// written.
const policy = z.object({
  siteId: z.string().min(1),
  role: z.enum(SiteRoles).nullable(),
});

// Lists every site in the tenant but personal ones. The control plane does the
// matching and filtering.
const listerQuery = z.object({
  type: z.literal("site"),
});

const listerResponse = z
  .object({
    key: z.string(),
    value: z.string(),
    group: z.string().optional(),
  })
  .array();

// `siteId` is the site the request was approved against. The policy must name
// the same one.
const requestContext = z.object({
  requestId: z.string(),
  siteId: z.string().min(1),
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
