import {
  newConnectorRouter,
  newConnectorTRPC,
  newMetadataRouter,
} from "@p0security/connector-core";

import entraAgentIdAiConnectorPackageJson from "../package.json" with { type: "json" };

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
    accesses: {},
    install: installRouter,
    metadata: newMetadataRouter(
      t,
      entraAgentIdAiConnectorPackageJson.version ?? "unknown"
    ),
  }
);
