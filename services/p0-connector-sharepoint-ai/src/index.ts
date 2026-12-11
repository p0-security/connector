// The connector runs only on Azure Container Apps, from `run-azure.ts`, so
// unlike the Lambda connectors this entry point builds no handler.
import { connectorRouter } from "./router.ts";
import { connectorSpec } from "./spec.ts";

export const SharePointAiConnectorSpec = connectorSpec;
export const SharePointAiConnectorRouter = connectorRouter;

export type SharePointAiConnectorSpec = typeof connectorSpec;
export type SharePointAiConnectorRouter = typeof connectorRouter;
