import type {
  AnyConnectorTRPCInstance,
  ResourceRootSchemaOf,
} from "@p0security/connector-core";

import {
  type KeyAccessDependencies,
  newKeyAccessRouter,
} from "../key-access.ts";
import { spec } from "./definition.ts";

/** How much of the agent's user name a command user keeps. */
const AGENT_PREFIX_LENGTH = 15;

/** How many hex digits of the marker name a command user. */
const MARKER_PREFIX_LENGTH = 12;

/**
 * The group's own Linux user: the start of the agent's user, so a person on
 * the instance sees whose it is, and the start of the group's marker, so no
 * two groups share one. `alice-ai` with marker `0123456789ab...` gets
 * `alice-c0123456789ab-ai`.
 */
export const commandUserFor = (agentUser: string, marker: string) =>
  `${agentUser.slice(0, -"-ai".length).slice(0, AGENT_PREFIX_LENGTH)}-c${marker.slice(0, MARKER_PREFIX_LENGTH)}-ai`;

/**
 * The command lifecycle: the group's key runs only the approved commands, and
 * nothing else, as often as the agent likes until P0 revokes it. Whatever
 * command the agent sends, the instance runs an approved one, as the
 * group's run-as user, or as the group's own command user when the run-as
 * is blank.
 *
 * The key signs in as that command user, not as the agent's user. The agent
 * owns its own user's home, and bash reads files there before it runs the
 * key line's command. Root owns the command user's home, so nothing the
 * agent wrote runs first, and only this group's sudo entry names the user.
 * A revoke deletes the user.
 */
export const router = (
  t: AnyConnectorTRPCInstance,
  dependencies: KeyAccessDependencies = {}
) =>
  newKeyAccessRouter<ResourceRootSchemaOf<typeof spec>>(
    t,
    spec,
    {
      linuxUserOf: ({ user }, marker) => commandUserFor(user, marker),
      keyActionOf: ({ runAs, command }, { user, marker, publicKey }) => ({
        action: "ensure-command-key",
        user,
        marker,
        publicKey,
        command,
        runAs: runAs || undefined,
      }),
      runAsOf: (policy) => policy.runAs ?? "",
      removeAction: "remove-command-user",
    },
    dependencies
  );
