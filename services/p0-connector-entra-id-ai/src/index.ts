// The connector runs only on Azure Container Apps, from `run-azure.ts`, so
// unlike the Lambda connectors this entry point builds no handler.
import { connectorRouter } from "./router.ts";
import { connectorSpec } from "./spec.ts";

export const EntraIdAiConnectorSpec = connectorSpec;
export const EntraIdAiConnectorRouter = connectorRouter;

export type EntraIdAiConnectorSpec = typeof connectorSpec;
export type EntraIdAiConnectorRouter = typeof connectorRouter;
