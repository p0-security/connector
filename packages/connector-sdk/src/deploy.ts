import {
  type CloudFunctionOutput,
  type ConnectorContext,
  createLogger,
  newCloudFunction,
  runCloudRunConnector,
  runHttpConnector,
} from "@p0security/connector-core";

import { CUSTOM_APP_NAMESPACE } from "./constants.ts";
import {
  type CustomAppConnectorParams,
  newCustomAppConnectorRouter,
} from "./router.ts";

/**
 * The tRPC context every connector procedure runs with.
 */
const newConnectorContext = () => {
  const logger = createLogger({ connector: CUSTOM_APP_NAMESPACE });
  return async (): Promise<ConnectorContext> => ({ logger });
};

/**
 * Builds the AWS Lambda handler for a Custom Application connector:
 *
 * ```ts
 * export const handler = newCustomAppLambdaHandler({
 *   actions,
 *   connectorVersion: packageJson.version,
 * });
 * ```
 *
 * @category Deployment
 */
export const newCustomAppLambdaHandler = (
  params: CustomAppConnectorParams
): ((input: unknown) => Promise<CloudFunctionOutput>) =>
  newCloudFunction(newCustomAppConnectorRouter(params), newConnectorContext());

/**
 * Builds the GCP Cloud Run server for a Custom Application connector:
 *
 * ```ts
 * const run = newCustomAppCloudRunServer({
 *   actions,
 *   connectorVersion: packageJson.version,
 * });
 * run();
 * ```
 *
 * The server doesn't check the token's audience. Cloud Run IAM does, so the
 * service must stay private. Off Cloud Run, use {@link newCustomAppHttpServer}.
 * @category Deployment
 */
export const newCustomAppCloudRunServer = (
  params: CustomAppConnectorParams
): (() => void) => {
  const router = newCustomAppConnectorRouter(params);
  const createContext = newConnectorContext();
  return () =>
    runCloudRunConnector(CUSTOM_APP_NAMESPACE, router, createContext);
};

/**
 * Builds a server for a Custom Application connector, for any host other than
 * a private Cloud Run service:
 *
 * ```ts
 * const run = newCustomAppHttpServer({
 *   actions,
 *   connectorVersion: packageJson.version,
 * });
 * run();
 * ```
 *
 * The server requires `CONNECTOR_AUDIENCE` and rejects a token whose `aud`
 * differs. It speaks plain HTTP on `$PORT`, so put it behind something that
 * terminates TLS.
 * Behind a trusted proxy, `CONNECTOR_AUTH=trusted-proxy` reads P0's Google ID
 * token from `X-P0-Authorization` instead; see the README.
 * @category Deployment
 */
export const newCustomAppHttpServer = (
  params: CustomAppConnectorParams
): (() => void) => {
  const router = newCustomAppConnectorRouter(params);
  const createContext = newConnectorContext();
  return () => runHttpConnector(CUSTOM_APP_NAMESPACE, router, createContext);
};
