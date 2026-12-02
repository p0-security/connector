// copy of services/p0-connector-entra-id-ai/src/graph/client.ts
import { DefaultAzureCredential } from "@azure/identity";
import { Client } from "@microsoft/microsoft-graph-client";
import { TokenCredentialAuthenticationProvider } from "@microsoft/microsoft-graph-client/authProviders/azureTokenCredentials/index.js";

const GRAPH_SCOPE = "https://graph.microsoft.com/.default";

/**
 * Builds the Microsoft Graph client every call in this connector goes through.
 *
 * The credential is the Container App's user-assigned managed identity, which
 * `DefaultAzureCredential` selects through `AZURE_CLIENT_ID` (as
 * packages/secret-manager-client/src/providers/keyvault.ts does). A bare
 * `new ManagedIdentityCredential()` would ask for a system-assigned identity,
 * which this Container App doesn't have.
 *
 * The SDK's default middleware retries 429, 503 and 504, honouring
 * `Retry-After`, before a failure reaches this connector.
 */
export const newGraphClient = (): Client =>
  Client.initWithMiddleware({
    authProvider: new TokenCredentialAuthenticationProvider(
      new DefaultAzureCredential(),
      { scopes: [GRAPH_SCOPE] }
    ),
  });
