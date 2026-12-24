import {
  newConnectorRouter,
  newConnectorTRPC,
  newMetadataRouter,
} from "@p0security/connector-core";

import entraAgentIdAiConnectorPackageJson from "../package.json" with { type: "json" };
import { router as agenticIdentityRouter } from "./accesses/agentic-identity/handler.ts";

export const t = newConnectorTRPC();
export const router = t.router;
export const baseProcedure = t.procedure;

// The install's own work (the blueprint, this connector's managed identity,
// the federated credential between them, and its Container App) is
// customer-applied Terraform.
const installRouter = router({});

export const connectorRouter = newConnectorRouter(
  "entra-agent-id-ai" as const,
  t,
  {
    accesses: { agenticIdentity: agenticIdentityRouter(t) },
    install: installRouter,
    metadata: newMetadataRouter(
      t,
      entraAgentIdAiConnectorPackageJson.version ?? "unknown"
    ),
  }
);
