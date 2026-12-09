import {
  newConnectorRouter,
  newConnectorTRPC,
  newMetadataRouter,
} from "@p0security/connector-core";

import cloudsqlConnectorPackageJson from "../package.json" with { type: "json" };
import { router as userRouter } from "./accesses/user/handler.ts";
import { router as hostnameRouter } from "./install/handler.ts";

export const t = newConnectorTRPC();
export const router = t.router;
export const baseProcedure = t.procedure;

// Lets P0 look up the instance's hostname with the connector's own sqladmin access, so P0's service account needs no Cloud SQL permission.
const installRouter = router({ hostname: hostnameRouter(t) });

export const connectorRouter = newConnectorRouter("cloudsql" as const, t, {
  accesses: { user: userRouter(t) },
  install: installRouter,
  metadata: newMetadataRouter(
    t,
    cloudsqlConnectorPackageJson.version ?? "unknown"
  ),
});
