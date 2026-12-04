# p0-connector-entra-id-ai

Microsoft Entra ID (AI) connector. Creates and deletes the app
registration each Microsoft 365 grant runs as, and assigns it the Microsoft
Graph app roles the grant needs.

Ships only as an Azure Container Apps image.

## What it does

One resource-root access type, `agenticIdentity`. The "user" is an app
registration named `p0a-<adjective>-<animal>-<8 hex>`, by client ID. It has a
service principal and one federated credential, which lets P0's gateway sign
in as the app with a token for its own subject, `mcps/<backend ID>/<16 hex>`. The
"policy" is the list of Microsoft Graph app roles the app holds.

P0 calls `provisionUser` when it stages a grant, so the client ID exists before
the grant starts. `setPoliciesForUser` assigns the roles when the grant starts
and removes them when it ends, and `deleteUser` then deletes the app and purges
it from the tenant's deleted items. Listing is refused.

Three guarantees shape the code:

- **It changes only apps it created.** Its identity can assign app roles to
  any service principal in the tenant, so before any write it checks the app
  has a `p0a-` name and lists this connector's identity among its owners.
- **The federation target is pinned.** An app may trust only the issuer in
  `P0_AGENTIC_ISSUER` and a subject of the shape above, so nothing P0 sends can
  bind a role to tokens someone else mints. The pin is checked when an app is
  created and before a role is added. Revoking doesn't check it: the app's
  roles are removed and the app is deleted whatever it trusts.
- **Roles come from an allowlist.** A role must be in `P0_APP_ROLE_ALLOWLIST`
  and be one Microsoft Graph lets an app hold. An unset allowlist refuses every
  role. Removing roles never consults it.

## Environment

| Variable                | What it holds                                                                                     |
| ----------------------- | ------------------------------------------------------------------------------------------------- |
| `AZURE_CLIENT_ID`       | The client ID of the Container App's user-assigned managed identity, which every Graph call uses. |
| `P0_INVOKER_TENANT_ID`  | The customer's Entra tenant. P0's tokens must come from it, and every request must name it.       |
| `P0_INVOKER_CLIENT_ID`  | The client ID of the app registration P0's tokens are issued for.                                 |
| `P0_AGENTIC_ISSUER`     | The issuer every per-grant app's federated credential trusts: the install's P0 gateway.           |
| `P0_APP_ROLE_ALLOWLIST` | The comma-separated Microsoft Graph app roles per-grant apps may hold.                            |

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
  --build-arg WORKSPACE=@p0security/p0-connector-entra-id-ai \
  --build-arg GIT_REF=$(git rev-parse HEAD) \
  --build-arg BUILD_DATE=$(date -u +%Y-%m-%dT%H:%M:%SZ) \
  -t p0-connector-entra-id-ai:dev .
```

## Deploying

The Container App runs as a user-assigned managed identity holding exactly
these Microsoft Graph app roles, which the install's Terraform grants:

- `Application.ReadWrite.OwnedBy`, to create apps and service principals and
  to delete and purge the apps it owns
- `AppRoleAssignment.ReadWrite.All`, to assign and remove app roles
- `Application.Read.All`, to read app owners, Microsoft Graph's app roles and
  deleted apps

It holds no secret: P0's gateway gets each grant's tokens through the federated
credential, not from this connector.

`AppRoleAssignment.ReadWrite.All` can assign any app role in the tenant,
including ones that make an identity a directory administrator, such as
`RoleManagement.ReadWrite.Directory`. Only this connector's own checks keep it
to the `p0a-` apps it created and the roles in `P0_APP_ROLE_ALLOWLIST`. Treat
its managed identity and Container App as privileged, and keep
`P0_APP_ROLE_ALLOWLIST` free of roles that grant directory or app-role
management.
