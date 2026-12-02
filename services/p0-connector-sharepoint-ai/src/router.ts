import {
  newConnectorRouter,
  newConnectorTRPC,
  newMetadataRouter,
} from "@p0security/connector-core";

import sharePointAiConnectorPackageJson from "../package.json" with { type: "json" };
import { router as siteRouter } from "./accesses/site/handler.ts";

export const t = newConnectorTRPC();
export const router = t.router;
export const baseProcedure = t.procedure;

// The install's own work (this connector's managed identity, the Graph app
// roles it holds, and its Container App) is customer-applied Terraform.
const installRouter = router({});

export const connectorRouter = newConnectorRouter("sharepoint-ai" as const, t, {
  accesses: { site: siteRouter(t) },
  install: installRouter,
  metadata: newMetadataRouter(
    t,
    sharePointAiConnectorPackageJson.version ?? "unknown"
  ),
});
