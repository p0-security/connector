// The connector runs only on Azure Container Apps, from `run-azure.ts`, so
// unlike the Lambda connectors this entry point builds no handler.
import { connectorRouter } from "./router.ts";
import { connectorSpec } from "./spec.ts";

export const EntraAgentIdAiConnectorSpec = connectorSpec;
export const EntraAgentIdAiConnectorRouter = connectorRouter;

export type EntraAgentIdAiConnectorSpec = typeof connectorSpec;
export type EntraAgentIdAiConnectorRouter = typeof connectorRouter;
