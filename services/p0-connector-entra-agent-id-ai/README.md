# p0-connector-entra-agent-id-ai

Microsoft Entra Agent ID (AI) connector. Creates and deletes the agent
identity each grant runs as.

Ships only as an Azure Container Apps image.

## What it does

One resource-root access type, `agenticIdentity`. The "user" is an agent
identity named `p0a-<adjective>-<animal>-<8 hex>`, by client ID, created from
the install's agent identity blueprint and sponsored by the person who
requested the grant. It holds no policies: the blueprint carries the delegated
consent, and each product grants the agent identity what it may reach.

P0 calls `provisionUser` when it stages a grant, so the client ID exists before
the grant starts, and `deleteUser` when the grant ends. Listing is refused.

Three guarantees shape the code:

- **It acts as the blueprint.** Every Graph call signs in as the install's
  blueprint, which manages only the agent identities it created.
- **It deletes only this blueprint's identities.** Before a delete it reads the
  agent identity and checks it came from the blueprint in
  `P0_AGENT_IDENTITY_BLUEPRINT_APP_ID`.
- **The sponsor is a member of the directory.** The requester is looked up by
  user principal name. A guest or a missing user is refused.

A blueprint holds at most 250 agent identities. A grant past that is refused
until other grants end.

## Environment

| Variable                             | What it holds                                                                                                                       |
| ------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------- |
| `AZURE_CLIENT_ID`                    | The client ID of the Container App's user-assigned managed identity, whose token is the blueprint's client assertion.               |
| `P0_INVOKER_TENANT_ID`               | The customer's Entra tenant. P0's tokens must come from it, and every request must name it.                                         |
| `P0_INVOKER_CLIENT_ID`               | The client ID of the app registration P0's tokens are issued for.                                                                   |
| `P0_AGENT_IDENTITY_BLUEPRINT_APP_ID` | The client ID of the install's agent identity blueprint, which the connector signs in as and which every agent identity comes from. |

The server listens on `PORT`, or 8080.

## Creating local builds

The build pulls P0's base images from a private Artifact Registry, so log in and
register gcloud as a Docker credential helper for that host first:

```bash
gcloud auth configure-docker us-west1-docker.pkg.dev
```

Then run this from the repository root:

```bash
docker build \
  --platform linux/amd64 \
  -f ./docker/connector/azure/Dockerfile \
  --build-arg WORKSPACE=@p0security/p0-connector-entra-agent-id-ai \
  --build-arg GIT_REF=$(git rev-parse HEAD) \
  --build-arg BUILD_DATE=$(date -u +%Y-%m-%dT%H:%M:%SZ) \
  -t p0-connector-entra-agent-id-ai:dev .
```

## Deploying

The install's Terraform sets up:

- the blueprint and its principal, with the Container App's managed identity as
  an owner and a federated credential that trusts that managed identity
- `AgentIdentity.CreateAsManager` on the blueprint principal, to create and
  delete the agent identities it manages
- `User.Read.All` on the blueprint principal, to look up each sponsor

The managed identity holds no Graph role of its own, and the connector holds no
secret.
