import type {
  AnyConnectorTRPCInstance,
  ResourceRootSchemaOf,
} from "@p0security/connector-core";

import {
  type KeyAccessDependencies,
  newKeyAccessRouter,
} from "../key-access.ts";
import { spec } from "./definition.ts";

/** What stands in for AWS in tests. */
export type SessionDependencies = KeyAccessDependencies;

/**
 * The session lifecycle: the group's key signs the agent in to a shell. A
 * blank run-as gets the plain key line, and any other switches to that user
 * with sudo for the command the agent sends.
 */
export const router = (
  t: AnyConnectorTRPCInstance,
  dependencies: SessionDependencies = {}
) =>
  newKeyAccessRouter<ResourceRootSchemaOf<typeof spec>>(
    t,
    spec,
    {
      linuxUserOf: ({ user }) => user,
      keyActionOf: ({ runAs }, { user, marker, publicKey }) => ({
        action: "ensure-key",
        user,
        marker,
        publicKey,
        runAs: runAs || undefined,
      }),
      // A grant from before run-as has sudo, which was root.
      runAsOf: (policy) => policy.runAs || (policy.sudo ? "root" : ""),
      removeAction: "remove-key",
    },
    dependencies
  );
