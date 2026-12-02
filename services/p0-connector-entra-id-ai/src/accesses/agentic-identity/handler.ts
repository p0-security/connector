/**
 * Per-grant app registrations, as a resource-root connector.
 *
 * Each grant runs as its own Entra app registration: P0's gateway signs in as
 * it through a federated credential, so an AI agent reaching a Microsoft API
 * does so as itself rather than as the human who asked. The "user" of the
 * resource-root contract is that app, by client ID. Its "policies" are the
 * Microsoft Graph app roles it holds.
 *
 * P0 calls `provisionUser` when it stages a grant, assigns roles with
 * `setPoliciesForUser` when the grant starts, removes them the same way when
 * it ends, and then calls `deleteUser`, which deletes the app permanently.
 *
 * The connector's identity holds `AppRoleAssignment.ReadWrite.All`, which
 * reaches every service principal in the tenant. So before it writes to an
 * app it proves the app is one it made: a `p0a-` name, and this connector's
 * own identity among the app's owners.
 */
import type {
  AnyConnectorTRPCInstance,
  ConnectorContext,
  Logger,
  ResourceRootConnectorPrimitives,
  ResourceRootSchemaOf,
} from "@p0security/connector-core";
import {
  ConnectorError,
  newResourceRootRouter,
} from "@p0security/connector-core";

import { assertAllowedAppRoles } from "../../allowlist.ts";
import type {
  EntraApi,
  EntraAppRole,
  EntraApplication,
  EntraFederatedCredential,
} from "../../graph/api.ts";
import { newEntraApi } from "../../graph/api.ts";
import { newGraphClient } from "../../graph/client.ts";
import type { GraphErrorPayload } from "../../graph/errors.ts";
import { callGraph } from "../../graph/errors.ts";
import type { Wait } from "../../graph/replication.ts";
import {
  retryWhileReplicating,
  untilReplicated,
  wait,
} from "../../graph/replication.ts";
import {
  federatedCredentialName,
  isAgenticIdentityName,
  isAgenticIdentitySubject,
  isGuid,
} from "../../naming.ts";
import { spec } from "./definition.ts";

type Schema = ResourceRootSchemaOf<typeof spec>;
type RequestContext = Schema["RequestContext"];
type UserBody = Schema["UserBody"];

/** The issuer every per-grant app trusts: the install's P0 gateway. The
 * customer's Terraform sets it. Nothing in a call can change it. */
export const AGENTIC_ISSUER_ENV = "P0_AGENTIC_ISSUER";

/** The customer's tenant, which `runAzureConnector` also pins tokens to. */
const TENANT_ENV = "P0_INVOKER_TENANT_ID";

/** This connector's own managed identity, and so the owner of every app it
 * creates. */
const OWN_CLIENT_ID_ENV = "AZURE_CLIENT_ID";

const refusal = (message: string, payload: GraphErrorPayload) =>
  new ConnectorError({ type: "validation_error", message, payload });

/** An environment variable the connector can't work without. Fails closed. */
const requiredEnv = (name: string, requestId: string): string => {
  const value = process.env[name]?.trim();
  if (!value) {
    throw refusal(
      `The Microsoft Entra ID (AI) connector refuses every request: ${name} isn't set on its Container App. Run terraform apply again on the configuration you installed it with, which sets it.`,
      { requestId }
    );
  }
  return value;
};

/** Refuses a request approved for a tenant other than the one this connector
 * writes to. */
const assertDirectory = ({ requestId, directoryId }: RequestContext) => {
  const tenantId = requiredEnv(TENANT_ENV, requestId);
  if (directoryId.toLowerCase() !== tenantId.toLowerCase()) {
    throw refusal(
      `Directory '${directoryId}' isn't the directory this Microsoft Entra ID (AI) connector runs in. Check that the directory ID you added in P0 is the directory you applied its Terraform in.`,
      { requestId, directoryId }
    );
  }
};

/**
 * Pins the federation target. With a free issuer, a compromised control plane
 * could bind an allowlisted role to tokens it mints itself.
 */
const assertIssuer = ({ requestId }: RequestContext, body: UserBody) => {
  const issuer = requiredEnv(AGENTIC_ISSUER_ENV, requestId);
  if (body.issuer !== issuer) {
    throw refusal(
      `Issuer '${body.issuer}' isn't the P0 gateway issuer this Microsoft Entra ID (AI) connector trusts, so no per-grant app may trust it. If your P0 gateway changed, set ${AGENTIC_ISSUER_ENV} in its Terraform to the new gateway's issuer and apply it.`,
      { requestId, issuer: body.issuer }
    );
  }
};

/** The one federated credential a per-grant app may carry: the body's. */
const isOnlyCredential = (
  credentials: EntraFederatedCredential[],
  body: UserBody
): boolean => {
  const [credential, ...rest] = credentials;
  return (
    !!credential &&
    rest.length === 0 &&
    credential.name === federatedCredentialName(body.subject) &&
    credential.issuer === body.issuer &&
    credential.subject === body.subject
  );
};

/**
 * Builds the resource-root primitives for per-grant app registrations.
 *
 * Exported separately from {@link router} so the primitives can be driven
 * against an {@link EntraApi} double.
 *
 * @param waitFor how to wait between replication retries. Tests pass a no-op.
 */
export const newAgenticIdentityPrimitives = (
  logger: Logger,
  api: EntraApi,
  waitFor: Wait = wait
): ResourceRootConnectorPrimitives<Schema> => {
  /**
   * Proves an app is one this connector made before anything is written to
   * it: a `p0a-` name, and this connector's identity among its owners.
   *
   * Owners are read again for a while if this connector isn't among them,
   * since an app created moments ago may not list its owner yet.
   */
  const assertCreatedHere = async (
    { requestId }: RequestContext,
    app: EntraApplication
  ) => {
    const payload = { requestId, query: app.appId };
    if (!isAgenticIdentityName(app.uniqueName)) {
      throw refusal(
        `App registration '${app.appId}' isn't a P0 per-grant app, so the Microsoft Entra ID (AI) connector won't change it. It changes only the p0a- apps it created.`,
        payload
      );
    }
    const ownClientId = requiredEnv(OWN_CLIENT_ID_ENV, requestId).toLowerCase();
    const owned = await callGraph(
      () =>
        untilReplicated(async () => {
          const owners = await api.listOwnerAppIds(app.id);
          return owners.some((owner) => owner.toLowerCase() === ownClientId)
            ? true
            : undefined;
        }, waitFor),
      payload
    );
    if (!owned) {
      throw refusal(
        `App registration '${app.appId}' wasn't created by this Microsoft Entra ID (AI) connector, so it won't change it. If the app is left over from an earlier install, delete it in Microsoft Entra.`,
        payload
      );
    }
  };

  /**
   * The app's federated credentials. A credential made moments ago may not be
   * listed yet, so an empty list is read again for a while before it counts
   * as empty.
   */
  const listCredentials = async (
    app: EntraApplication,
    payload: GraphErrorPayload
  ): Promise<EntraFederatedCredential[]> =>
    (await callGraph(
      () =>
        untilReplicated(async () => {
          const listed = await api.listFederatedCredentials(app.id);
          return listed.length > 0 ? listed : undefined;
        }, waitFor),
      payload
    )) ?? [];

  /**
   * Pins the federation target before a role is added: the app must carry
   * exactly one federated credential, for the install's issuer and a P0
   * subject.
   */
  const assertPinnedCredential = async (
    { requestId }: RequestContext,
    app: EntraApplication
  ) => {
    const issuer = requiredEnv(AGENTIC_ISSUER_ENV, requestId);
    const payload = { requestId, query: app.appId };
    const credentials = await listCredentials(app, payload);
    const [credential, ...rest] = credentials;
    const pinned =
      !!credential &&
      rest.length === 0 &&
      credential.issuer === issuer &&
      isAgenticIdentitySubject(credential.subject) &&
      credential.name === federatedCredentialName(credential.subject);
    if (!pinned) {
      throw refusal(
        `App registration '${app.appId}' trusts an issuer other than your P0 gateway, or more than one, so the Microsoft Entra ID (AI) connector won't add a role to it. Request access again so P0 creates a new app.`,
        payload
      );
    }
  };

  /** Microsoft Graph's IDs for the role values asked for. Only roles an app
   * can hold count. An unknown value is refused like an off-allowlist one. */
  const resolveRoles = (
    { requestId }: RequestContext,
    appRoles: EntraAppRole[],
    values: string[]
  ): Set<string> => {
    const roles = values.map((value) => ({
      value,
      role: appRoles.find(
        (candidate) =>
          candidate.value === value &&
          candidate.isEnabled &&
          candidate.allowedMemberTypes.includes("Application")
      ),
    }));
    const unknown = roles
      .filter(({ role }) => role === undefined)
      .map(({ value }) => value);
    if (unknown.length > 0) {
      throw refusal(
        `Microsoft Graph has no app role an app can hold named ${unknown.join(", ")}.`,
        { requestId, unknown: unknown.join(",") }
      );
    }
    return new Set(roles.flatMap(({ role }) => (role ? [role.id] : [])));
  };

  /** Removes the role assignments of the app `userId` names, and soft-deletes
   * it. Answers the object ID to purge. */
  const softDelete = async (
    context: RequestContext,
    { app, userId }: { app: EntraApplication; userId: string }
  ): Promise<string> => {
    const payload = { requestId: context.requestId, query: userId };
    await assertCreatedHere(context, app);
    const servicePrincipal = await callGraph(
      () => api.getServicePrincipal(userId),
      payload
    );
    if (servicePrincipal) {
      const assignments = await callGraph(
        () => api.listAppRoleAssignments(servicePrincipal.id),
        payload
      );
      for (const assignment of assignments) {
        await callGraph(
          () => api.deleteAppRoleAssignment(servicePrincipal.id, assignment.id),
          payload
        );
      }
    }
    await callGraph(() => api.deleteApplication(app.id), payload);
    return app.id;
  };

  /** The object ID of an app already soft-deleted, for a retry after a delete
   * that stopped before the purge. `undefined` when it is already purged. */
  const findSoftDeleted = async (
    { requestId }: RequestContext,
    userId: string
  ): Promise<string | undefined> => {
    const payload = { requestId, query: userId };
    // A deleted app lists no owners, so only the name is checked. The purge
    // itself is limited to apps this identity owns.
    const deleted = await callGraph(
      () => api.findDeletedApplication(userId),
      payload
    );
    if (!deleted) return undefined;
    if (!isAgenticIdentityName(deleted.uniqueName)) {
      throw refusal(
        `Deleted app registration '${userId}' isn't a P0 per-grant app, so the Microsoft Entra ID (AI) connector won't purge it.`,
        payload
      );
    }
    return deleted.id;
  };

  return {
    validation: () => ({
      user: {
        // A client ID is a GUID and carries no namespace. The I/O half of the
        // guard is `assertCreatedHere`, run before every write. The shape is
        // checked here because the ID is written into Graph paths.
        userIsNamespacedById: async (userId) => isGuid(userId),
        userIsNamespacedByBody: async (body) =>
          isAgenticIdentityName(body.displayName) &&
          isAgenticIdentitySubject(body.subject),
      },
    }),

    /**
     * The app's client ID, found by name and this connector's ownership. Revoke
     * finds the app this way too, so the answer doesn't depend on the issuer
     * the install pins now or on which credentials the app carries: an app
     * that trusts an old gateway, or carries a credential someone else added,
     * still has its roles removed and is deleted.
     *
     * Null only for a create that stopped before the app could hold anything:
     * no service principal, or no federated credential and no role assignment.
     * `provisionUser` is get-or-create, so answering then would leave the
     * create unfinished. The issuer and the credential are checked on the
     * writes that create or grant: `createUser`, and `setPoliciesForUser` when
     * it adds roles.
     */
    getUser: async (context, body) => {
      assertDirectory(context);
      const payload = { requestId: context.requestId, query: body.displayName };

      const app = await callGraph(
        () => api.getApplicationByUniqueName(body.displayName),
        payload
      );
      if (!app) return null;
      await assertCreatedHere(context, app);

      const servicePrincipal = await callGraph(
        () => api.getServicePrincipal(app.appId),
        payload
      );
      if (!servicePrincipal) return null;

      const assignments = await callGraph(
        () => api.listAppRoleAssignments(servicePrincipal.id),
        payload
      );
      if (assignments.length > 0) return app.appId;
      // A grant straight after its stage can read a replica that doesn't list
      // the new credential yet. Answering null then would send `provisionUser`
      // on to `createUser`, which would add a second one.
      const credentials = await listCredentials(app, payload);
      return credentials.length > 0 ? app.appId : null;
    },

    /**
     * Finds or creates each step in turn, so a retry after a partial failure
     * finishes the job: the app (keyed on `uniqueName`), its service principal,
     * then the federated credential.
     *
     * Find then create isn't atomic. What keeps two calls for one app apart
     * is P0's resource-root lock on the app name, taken around the grant's
     * and the revoke's calls. Stage runs before the grant and names a fresh
     * app. What a lock can't cover is a replica that hasn't caught up, so a
     * credential is read again before one is added to an app found by name.
     */
    createUser: async (context, body) => {
      assertDirectory(context);
      assertIssuer(context, body);
      const { requestId } = context;
      const name = body.displayName;
      const log = logger.child({ requestId, name });
      const payload = { requestId, query: name };

      const found = await callGraph(
        () => api.getApplicationByUniqueName(name),
        payload
      );
      if (found) await assertCreatedHere(context, found);
      const created = found
        ? undefined
        : await callGraph(
            () =>
              api.createApplication(name, {
                description: `Per-grant app for P0 request ${requestId}. Created by the P0 Microsoft Entra ID (AI) connector, which deletes it when the grant ends.`,
                tags: ["p0-agentic-identity", `p0-request:${requestId}`],
              }),
            payload
          );
      // No app back means the name already existed: a concurrent create won
      // the race. That app is checked like any other found by name.
      const raced =
        found || created
          ? undefined
          : await callGraph(
              () =>
                untilReplicated(
                  () => api.getApplicationByUniqueName(name),
                  waitFor
                ),
              payload
            );
      const app = found ?? created ?? raced;
      if (!app) {
        throw new ConnectorError({
          type: "upstream_unavailable",
          message: `App registration '${name}' was created but can't be read yet. Try again.`,
          payload,
        });
      }
      if (raced) await assertCreatedHere(context, raced);
      if (created) {
        log.info({ appId: created.appId }, "created the app registration");
      }

      const { id: objectId, appId } = app;
      const appPayload = { requestId, query: appId };

      const servicePrincipal = await callGraph(
        () => api.getServicePrincipal(appId),
        appPayload
      );
      if (!servicePrincipal) {
        await callGraph(
          () =>
            retryWhileReplicating(
              () => api.createServicePrincipal(appId, name),
              waitFor
            ),
          appPayload
        );
        log.info({ appId }, "created the service principal");
      }

      // An app this call made has no credential yet. One found by name may
      // have one a replica doesn't list yet, so an empty list is read again
      // before a second credential is added.
      const credentials = created
        ? await callGraph(
            () =>
              retryWhileReplicating(
                () => api.listFederatedCredentials(objectId),
                waitFor
              ),
            appPayload
          )
        : await listCredentials(app, appPayload);
      if (credentials.length === 0) {
        await callGraph(
          () =>
            retryWhileReplicating(
              () =>
                api.createFederatedCredential(objectId, {
                  name: federatedCredentialName(body.subject),
                  issuer: body.issuer,
                  subject: body.subject,
                  description: `Lets P0 sign in as this app for P0 request ${requestId}.`,
                }),
              waitFor
            ),
          appPayload
        );
        log.info({ appId }, "created the federated credential");
      } else if (!isOnlyCredential(credentials, body)) {
        // Every grant names a fresh random app, so a credential this body
        // didn't ask for means the app wasn't made for this grant.
        throw refusal(
          `App registration '${name}' already trusts a federated identity this grant didn't ask for. Request access again so P0 creates a new app.`,
          appPayload
        );
      }

      return appId;
    },

    /**
     * Converges the app's role assignments to exactly the app roles in the
     * policies: assigns the missing ones and removes every other assignment
     * the app holds. An empty set removes them all, which is how a revoke
     * takes the roles away before the app is deleted.
     *
     * Requested roles must be on the install's allowlist, checked before
     * anything is read, and the app must trust only the install's issuer.
     * Removing roles consults neither.
     */
    setPoliciesForUser: async (context, userId, _user, policies) => {
      assertDirectory(context);
      const { requestId } = context;
      const log = logger.child({ requestId, userId });
      const payload = { requestId, query: userId };
      const wanted = [...new Set(policies.flatMap(({ appRoles }) => appRoles))];
      assertAllowedAppRoles(wanted, { requestId, logger });

      const app = await callGraph(
        () => api.getApplicationByAppId(userId),
        payload
      );
      const servicePrincipal = app
        ? await callGraph(() => api.getServicePrincipal(userId), payload)
        : undefined;
      if (!app || !servicePrincipal) {
        if (wanted.length === 0) {
          log.info("the app is already gone, so there are no roles to remove");
          return;
        }
        throw new ConnectorError({
          type: "object_not_found",
          message: `App registration '${userId}' doesn't exist in this directory, or has no service principal. Request access again so P0 creates a new app.`,
          payload,
        });
      }
      await assertCreatedHere(context, app);
      // A grant is a write that binds roles to whoever can sign in as the app;
      // removing roles needs no pin.
      if (wanted.length > 0) await assertPinnedCredential(context, app);

      // Graph's service principal is read only when there is a role to
      // resolve: a revoke needs nothing from it.
      const graph =
        wanted.length > 0
          ? await callGraph(() => api.getGraphServicePrincipal(), payload)
          : undefined;
      const wantedIds = graph
        ? resolveRoles(context, graph.appRoles, wanted)
        : new Set<string>();
      const isWanted = (resourceId: string, appRoleId: string) =>
        resourceId === graph?.id && wantedIds.has(appRoleId);

      const assignments = await callGraph(
        () => api.listAppRoleAssignments(servicePrincipal.id),
        payload
      );
      const stale = assignments.filter(
        ({ resourceId, appRoleId }) => !isWanted(resourceId, appRoleId)
      );
      const held = new Set(
        assignments
          .filter(({ resourceId, appRoleId }) =>
            isWanted(resourceId, appRoleId)
          )
          .map(({ appRoleId }) => appRoleId)
      );
      const missing = graph
        ? [...wantedIds]
            .filter((id) => !held.has(id))
            .map((appRoleId) => ({ resourceId: graph.id, appRoleId }))
        : [];

      // Removed first, so the app never holds more than the union of what was
      // asked for before and after.
      for (const assignment of stale) {
        await callGraph(
          () => api.deleteAppRoleAssignment(servicePrincipal.id, assignment.id),
          payload
        );
      }
      for (const { resourceId, appRoleId } of missing) {
        await callGraph(
          () =>
            retryWhileReplicating(
              () =>
                api.createAppRoleAssignment(
                  servicePrincipal.id,
                  resourceId,
                  appRoleId
                ),
              waitFor
            ),
          payload
        );
      }
      log.info(
        { added: missing.length, removed: stale.length },
        "converged the app's role assignments"
      );
    },

    /**
     * Deletes the app permanently: removes its role assignments, soft-deletes
     * it, then purges it from `deletedItems`. An app already soft-deleted is
     * purged. One already purged counts as done. Neither the issuer nor the
     * app's credentials are checked: whatever it trusts, it goes.
     */
    deleteUser: async (context, userId) => {
      assertDirectory(context);
      const { requestId } = context;
      const log = logger.child({ requestId, userId });
      const payload = { requestId, query: userId };

      const app = await callGraph(
        () => api.getApplicationByAppId(userId),
        payload
      );
      const objectId = app
        ? await softDelete(context, { app, userId })
        : await findSoftDeleted(context, userId);
      if (!objectId) {
        log.info("the app is already gone, so there is nothing to delete");
        return;
      }

      // Right after the soft delete, `deletedItems` may not list the app yet.
      const purged = await callGraph(
        () =>
          untilReplicated(
            async () =>
              (await api.purgeDeletedApplication(objectId)) === "deleted"
                ? true
                : undefined,
            waitFor
          ),
        payload
      );
      if (purged) {
        log.info("deleted the app registration permanently");
      } else {
        log.warn(
          { objectId },
          "the app is deleted but deletedItems never listed it to purge"
        );
      }
    },

    /** Always throws.
     *
     * `list` is mounted unconditionally by the framework and is the one
     * endpoint its namespacing fold does not guard, so a working implementation
     * here would be an unguarded enumeration primitive inside the perimeter.
     */
    list: async () => {
      throw new ConnectorError({
        type: "validation_error",
        message:
          "The Microsoft Entra ID (AI) connector doesn't list app registrations.",
        payload: {},
      });
    },
  };
};

// Built once per process rather than per call: the client holds the token
// cache, and the connector's identity never varies by request.
let entraApi: EntraApi | undefined;
const sharedEntraApi = () => (entraApi ??= newEntraApi(newGraphClient()));

export const router = (t: AnyConnectorTRPCInstance) =>
  newResourceRootRouter<Schema>(t, spec, (ctx: ConnectorContext) =>
    newAgenticIdentityPrimitives(ctx.logger, sharedEntraApi())
  );
