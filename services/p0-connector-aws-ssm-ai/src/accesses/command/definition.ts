import { newZodResourceRootParsers } from "@p0security/connector-core";
import { z } from "zod";

import { isPinnableCommand } from "../../script/provision.ts";
import { schema as sessionSchema } from "../session/definition.ts";

/**
 * The command P0 approved, as the agent wrote it. The key line runs it byte
 * for byte, so it must have UTF-8 of at most 4096 bytes, and no NUL.
 */
const command = z
  .string()
  .refine(isPinnableCommand, "must be 1 to 4096 bytes of UTF-8, with no NUL");

/**
 * A holder group of the command access: the session access's group, plus
 * the one command its key runs. P0 gives each command a secret of its own,
 * so a group has one.
 */
const userBody = sessionSchema.userBody.extend({ command });

/** What P0 granted one holder of the group. */
const policy = z.object({ runAs: sessionSchema.policy.shape.runAs });

export const schema = { ...sessionSchema, userBody, policy };

export const spec = newZodResourceRootParsers(schema);
