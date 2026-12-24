/** The parsers and router type the P0 control plane builds its typed client
 * against.
 *
 * A separate entry point from `run-azure.ts`, which starts the server on
 * import. The control plane needs the contract, not the server.
 */
import type { connectorRouter } from "./router.ts";

export { connectorRouter } from "./router.ts";
export type EntraAgentIdAiConnectorRouter = typeof connectorRouter;

export { spec as agenticIdentitySpec } from "./accesses/agentic-identity/definition.ts";
