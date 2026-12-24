# p0-connector-sharepoint-ai

Microsoft SharePoint (AI) connector. Grants and revokes access to a single
SharePoint site for the agent identity P0 runs one grant as.

Ships only as an Azure Container Apps image.

## What it does

One resource-root access type, `site`. The grantee is the agent identity P0's
Microsoft Entra Agent ID (AI) connector made for the grant, by client ID. The
requester acts through it with delegated `Sites.Selected`, so the one
permission this connector writes on the requested site, at `read`, `write` or
`owner`, is the only site they reach through P0, at that role at most. A revoke
deletes the permission. A revoke whose agent identity is already deleted
deletes nothing: it succeeds when the site holds no permission for it, and
fails when it still does, so someone removes that permission in SharePoint.

Three guarantees shape the code:

- **It grants only this install's agent identities.** Its identity can grant
  any app in the tenant a site, and a client ID says nothing about who made it.
  So before any write it reads the service principal and checks it is an agent
  identity from the blueprint in `P0_AGENT_IDENTITY_BLUEPRINT_APP_ID`.
- **Personal sites are never granted.** The site is read at grant time and
  refused when it is a OneDrive personal site. The lister leaves them out too.
- **It never writes `fullcontrol`.** It also refuses to change a permission
  that holds `fullcontrol` or several roles, since it can't have written that
  one itself.

## Environment

| Variable                             | What it holds                                                                                           |
| ------------------------------------ | ------------------------------------------------------------------------------------------------------- |
| `AZURE_CLIENT_ID`                    | The client ID of the Container App's user-assigned managed identity, which every Graph call uses.       |
| `P0_INVOKER_TENANT_ID`               | The customer's Entra tenant. P0's tokens must come from it.                                             |
| `P0_INVOKER_CLIENT_ID`               | The client ID of the app registration P0's tokens are issued for.                                       |
| `P0_AGENT_IDENTITY_BLUEPRINT_APP_ID` | The client ID of the Microsoft Entra Agent ID (AI) install's blueprint, which every grantee comes from. |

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
  --build-arg WORKSPACE=@p0security/p0-connector-sharepoint-ai \
  --build-arg GIT_REF=$(git rev-parse HEAD) \
  --build-arg BUILD_DATE=$(date -u +%Y-%m-%dT%H:%M:%SZ) \
  -t p0-connector-sharepoint-ai:dev .
```

## Deploying

The Container App runs as a user-assigned managed identity holding exactly
these Microsoft Graph app roles, which the install's Terraform grants:

- `Sites.FullControl.All`, to read, write and delete site permissions, and to
  list sites if the INT-1912 live check confirms it is enough for that
- `Application.Read.All`, to read a grantee agent identity and its blueprint
