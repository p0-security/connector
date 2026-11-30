import {
  type AnyConnectorTRPCInstance,
  type ConnectorContext,
  ConnectorError,
  type ConnectorErrorOptions,
  type Logger,
  type ResourceRootParsers,
  type ResourceRootSchema,
  newResourceRootRouter,
} from "@p0security/connector-core";

import type { RequestContext } from "../context.ts";
import { newKeyPair } from "../keys.ts";
import { type ListerDependencies, listFor } from "../listing/lister.ts";
import { markerFor } from "../marker.ts";
import {
  INSTANCE_STATE_EXIT_CODE,
  type ProvisionAction,
  TRY_AGAIN_EXIT_CODE,
  buildProvisionScript,
  commandTagFor,
  hostKeysOf,
  reasonOf,
} from "../script/provision.ts";
import { type SecretStoreDependencies, newSecretStore } from "../secrets.ts";
import {
  CommandFailedError,
  type RunScriptDependencies,
  runScript,
  stderrTailOf,
} from "../ssm/run-script.ts";
import type { ListerQuery, SessionSecret } from "./session/definition.ts";

/** What stands in for AWS in tests. */
export type KeyAccessDependencies = {
  ssm?: RunScriptDependencies;
  secrets?: SecretStoreDependencies;
  ec2?: ListerDependencies["ec2"];
};

/** What every access that hands out a key takes. */
export type KeyAccessSchema = ResourceRootSchema & {
  UserBody: {
    /** The agent's Linux user on the instance. */
    user: string;
    /** The name of the secret that holds the group's key. */
    secretName: string;
    /** The user the group's key line switches to. Blank or absent is none. */
    runAs?: string;
  };
  ListerQuery: ListerQuery;
  RequestContext: RequestContext;
};

/** What one access that hands out a key does its own way. */
export type KeyAccess<Schema extends KeyAccessSchema> = {
  /**
   * The Linux user the group's key signs in as, which the secret names for
   * the gateway.
   */
  linuxUserOf: (body: Schema["UserBody"], marker: string) => string;
  /** The script action that puts the group's key line on the instance. */
  keyActionOf: (
    body: Schema["UserBody"],
    key: { user: string; marker: string; publicKey: string }
  ) => ProvisionAction;
  /** The run-as user that one holder's policy grants, or "" for none. */
  runAsOf: (policy: Schema["Policy"]) => string;
  /** The script action that takes the group's access away. */
  removeAction: "remove-command-user" | "remove-key";
};

/**
 * Refuses a secret ARN that doesn't name the request's secret in the
 * request's region, so that a revoke deletes only the request's own secret.
 * Secrets Manager ends an ARN with the name, a hyphen and six characters of
 * its own.
 */
const validateSecretArn = (
  arn: string,
  secretName: string,
  context: RequestContext
) => {
  const { requestId, secrets } = context;
  const [prefix, , service, region, , type, resource = "", ...rest] =
    arn.split(":");
  const named =
    prefix === "arn" &&
    service === "secretsmanager" &&
    region === secrets.region &&
    type === "secret" &&
    rest.length === 0 &&
    resource.startsWith(`${secretName}-`) &&
    resource.length === secretName.length + 7;
  if (!named) {
    throw new ConnectorError({
      // Not `validation_error`, which P0 shows the user as their own
      // mistake. P0 sends both the ARN and the name, so a mismatch is P0's
      // bug.
      type: "unknown",
      message:
        "The secret P0 asked to delete doesn't belong to this access, so the connector kept it. Contact P0 support.",
      payload: { requestId },
    });
  }
};

/**
 * The type of a failed script's error, by the script's exit code, for the
 * failures that aren't P0's bug. The type sets what the requester reads. P0
 * shows a `dependency_violation`'s message word for word, so the requester
 * learns what to fix on the instance, and shows an `upstream_unavailable`
 * as a short outage. Any other code stays `unknown`, which P0 records as its
 * own bug. P0 retries a failed call the same way, whatever its type.
 */
const EXIT_CODE_TYPES: Record<number, ConnectorErrorOptions["type"]> = {
  [INSTANCE_STATE_EXIT_CODE]: "dependency_violation",
  [TRY_AGAIN_EXIT_CODE]: "upstream_unavailable",
};

/**
 * What P0 shows the requester when the instance's own state stopped the
 * script: the reason the script gave on stdout, and where to read the rest.
 * Nothing in it comes from stderr, which the agent can write to.
 */
const toInstanceStateMessage = (
  error: CommandFailedError,
  instanceId: string
) => {
  const reason = reasonOf(error.output.stdout);
  const details = `The output of SSM command ${error.data.payload.commandId} has the details.`;
  return reason
    ? `P0's script couldn't change ${instanceId}: ${reason.replace(/\.$/, "")}. ${details}`
    : `P0's script couldn't change ${instanceId}. ${details}`;
};

/**
 * Gives a failed script's error the type of its exit code. A
 * `dependency_violation` gets a message P0 can show the requester, and the
 * end of stderr goes to the connector's log instead. An
 * `upstream_unavailable` or an `unknown` keeps runScript's message, which
 * ends with the last 500 characters of stderr, because P0 never shows
 * either one's message.
 */
const withExitCodeType = (
  error: unknown,
  instanceId: string,
  logger: Logger
) => {
  if (!(error instanceof CommandFailedError)) return error;
  const { data, output } = error;
  const type = EXIT_CODE_TYPES[output.exitCode];
  if (type !== "dependency_violation") {
    return type ? new ConnectorError({ ...data, type }) : error;
  }
  logger.warn(
    {
      commandId: data.payload.commandId,
      stderrTail: stderrTailOf(output.stderr),
    },
    "the script failed on the instance's state"
  );
  return new ConnectorError({
    ...data,
    type,
    message: toInstanceStateMessage(error, instanceId),
  });
};

/**
 * The lifecycle of an access that hands out a key. It gives a holder group
 * a key to one instance: an ed25519 key pair whose public half goes into
 * the `authorized_keys` of a Linux user, and whose private half goes into a
 * secret the gateway reads. The access decides which Linux user that is,
 * what the key line runs, and what a revoke takes away.
 *
 * The "user" of this lifecycle is that secret, as it is for
 * `p0-connector-github-ai`. The policies are what P0 granted each holder of
 * the group, and they decide one thing: which run-as users the Linux user
 * can switch to with sudo. The key line itself switches to the group's own
 * run-as user, from the user body.
 *
 * A revoke that can't remove access from the instance fails and keeps the
 * secret. P0 then marks the request errored, and a person cleans up by
 * hand: first the key line and the sudoers entry on the instance (for a
 * command grant, its whole Linux user), then the secret. P0 finds the group by its secret, so a secret deleted first hides
 * what is left on the instance.
 *
 * Every primitive can run again and gives the same result. The P0 control
 * plane makes sure that two calls for one instance don't run at once.
 *
 * Nothing here puts the private key in an error, or logs a key pair, a
 * script or a secret's value.
 */
export const newKeyAccessRouter = <Schema extends KeyAccessSchema>(
  t: AnyConnectorTRPCInstance,
  spec: ResourceRootParsers<Schema>,
  access: KeyAccess<Schema>,
  dependencies: KeyAccessDependencies = {}
) =>
  newResourceRootRouter<Schema>(t, spec, (ctx: ConnectorContext) => {
    const secretsFor = ({ secrets, requestId }: RequestContext) =>
      newSecretStore(
        { region: secrets.region, requestId },
        dependencies.secrets
      );

    /** Bound to the request, so each log line names its request. */
    const loggerFor = (context: RequestContext, user: string) =>
      ctx.logger.child({
        requestId: context.requestId,
        instanceId: context.instance.id,
        user,
      });

    const run = (
      context: RequestContext,
      logger: Logger,
      action: ProvisionAction
    ) =>
      runScript(
        {
          instance: context.instance,
          script: buildProvisionScript(action),
          tag: commandTagFor(action),
          requestId: context.requestId,
        },
        logger,
        dependencies.ssm
      ).catch((error: unknown) => {
        throw withExitCodeType(error, context.instance.id, logger);
      });

    /** The group's marker, and the Linux user its key signs in as. */
    const groupOf = (body: Schema["UserBody"]) => {
      const marker = markerFor(body.secretName);
      return { marker, user: access.linuxUserOf(body, marker) };
    };

    return {
      // The schema holds the Linux user to the `-ai` namespace, and
      // deleteUser checks the secret's ARN against the secret's name.
      validation: () => ({ user: null }),

      getUser: async (context, { secretName }) => {
        const secret = await secretsFor(context).describe(secretName);
        // A secret with no value is a grant that stopped halfway. `null`
        // sends the framework to createUser, which finishes it.
        return secret?.hasValue ? secret.arn : null;
      },

      createUser: async (context, body) => {
        const { user, marker } = groupOf(body);
        const logger = loggerFor(context, user);
        const secrets = secretsFor(context);
        // The empty secret comes first, so that when Secrets Manager
        // refuses it the instance is still as it was.
        const arn = await secrets.findOrCreate(body.secretName);
        const keys = newKeyPair();
        // A marker's new key replaces its old one, so a second try after a
        // failure below leaves one key on the instance, the one it stores.
        const { stdout } = await run(
          context,
          logger,
          access.keyActionOf(body, {
            user,
            marker,
            publicKey: keys.publicKey,
          })
        );
        const value: SessionSecret = {
          privateKey: keys.privateKey,
          user,
          hostKeys: hostKeysOf(stdout, context.requestId),
        };
        await secrets.write(arn, JSON.stringify(value));
        logger.info(
          { nHostKeys: value.hostKeys.length },
          "installed a new key and stored it"
        );
        return arn;
      },

      setPoliciesForUser: async (context, _userId, body, policies) => {
        const { user, marker } = groupOf(body);
        const logger = loggerFor(context, user);
        // The full set every time: the user can switch to every run-as user
        // P0 grants any holder of the group, and to none once no holder is
        // left.
        const runAs = [
          ...new Set(policies.map(access.runAsOf).filter(Boolean)),
        ].sort();
        await run(context, logger, {
          action: "set-run-as",
          user,
          marker,
          runAs,
        });
        logger.info(
          { runAs, nPolicies: policies.length },
          "set the run-as users"
        );
      },

      deleteUser: async (context, userId, body) => {
        validateSecretArn(userId, body.secretName, context);
        const { user, marker } = groupOf(body);
        const logger = loggerFor(context, user);
        // A failure here fails the revoke and keeps the secret, so a person
        // can still find the group and clear the instance.
        await run(context, logger, {
          action: access.removeAction,
          user,
          marker,
        });
        await secretsFor(context).remove(userId);
        logger.info("removed the access and deleted the secret");
      },

      list: async (query) => {
        const logger = ctx.logger.child({ region: query.context.region });
        const items = await listFor(query, logger, {
          ssm: dependencies.ssm?.client,
          ec2: dependencies.ec2,
        });
        logger.info(
          { type: query.type, count: items.length },
          "listed the instances"
        );
        return items;
      },
    };
  });
