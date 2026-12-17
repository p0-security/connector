import { createLogger, runAzureConnector } from "@p0security/connector-core";

import { connectorRouter } from "./router.ts";

// The Azure runner accepts a call only with an Entra token for the install's
// trust app, from the tenant in `P0_INVOKER_TENANT_ID`.
const logger = createLogger();
const createContext = async () => ({ logger });
runAzureConnector(
  "P0 Microsoft Entra Agent ID (AI) connector",
  connectorRouter,
  createContext
);
