import type { TokenCredential } from "@azure/identity";
import {
  ClientAssertionCredential,
  DefaultAzureCredential,
} from "@azure/identity";
import { Client } from "@microsoft/microsoft-graph-client";
import { TokenCredentialAuthenticationProvider } from "@microsoft/microsoft-graph-client/authProviders/azureTokenCredentials/index.js";

const GRAPH_SCOPE = "https://graph.microsoft.com/.default";

/** The audience Entra requires on a token used as a federated credential. */
const TOKEN_EXCHANGE_SCOPE = "api://AzureADTokenExchange/.default";

/** The customer's tenant, which `runAzureConnector` also pins tokens to. */
export const TENANT_ENV = "P0_INVOKER_TENANT_ID";

/** The client ID of the install's agent identity blueprint. The customer's
 * Terraform sets it. Nothing in a call can change it. */
export const BLUEPRINT_APP_ID_ENV = "P0_AGENT_IDENTITY_BLUEPRINT_APP_ID";

const getEnv = (name: string): string => {
  const value = process.env[name]?.trim();
  if (!value) throw new Error(`${name} isn't set`);
  return value;
};

/**
 * Signs in as the install's blueprint.
 *
 * The Container App's user-assigned managed identity, which
 * `DefaultAzureCredential` selects through `AZURE_CLIENT_ID`, gets a token for
 * `api://AzureADTokenExchange`. The blueprint trusts that token through a
 * federated credential the install's Terraform adds, so it is the blueprint's
 * client assertion. Graph then sees the blueprint principal, which creates and
 * deletes agent identities as their manager.
 *
 * Built on first use, so a missing setting throws when the connector first
 * signs in rather than at startup.
 */
const newBlueprintCredential = (): TokenCredential => {
  const managedIdentity = new DefaultAzureCredential();
  let credential: ClientAssertionCredential | undefined;
  return {
    getToken: (scopes, options) => {
      credential ??= new ClientAssertionCredential(
        getEnv(TENANT_ENV),
        getEnv(BLUEPRINT_APP_ID_ENV),
        async () => (await managedIdentity.getToken(TOKEN_EXCHANGE_SCOPE)).token
      );
      return credential.getToken(scopes, options);
    },
  };
};

/**
 * Builds the Microsoft Graph client every call in this connector goes through,
 * signed in as the blueprint.
 *
 * The SDK's default middleware retries 429, 503 and 504, honouring
 * `Retry-After`, before a failure reaches this connector.
 */
export const newGraphClient = (): Client =>
  Client.initWithMiddleware({
    authProvider: new TokenCredentialAuthenticationProvider(
      newBlueprintCredential(),
      { scopes: [GRAPH_SCOPE] }
    ),
  });
