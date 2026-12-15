import { newZodResourceRootParsers } from "@p0security/connector-core";
import { z } from "zod";

import {
  COMMANDS_MAX_COUNT,
  COMMANDS_MAX_ENCODED_LENGTH,
  isPinnableCommand,
  toCommandList,
} from "../../script/provision.ts";
import { schema as sessionSchema } from "../session/definition.ts";

/**
 * One command P0 approved, as the agent wrote it. The key line runs it byte
 * for byte, so it must have UTF-8 of at most 4096 bytes, and no NUL.
 */
const oneCommand = z
  .string()
  .refine(isPinnableCommand, "must be 1 to 4096 bytes of UTF-8, with no NUL");

/**
 * The commands P0 approved: one string, or a list of strings the agent
 * chooses from. A string is a list of one, and behaves as it always did. A
 * list of two or more has to fit in one key line, so its commands together
 * can take only so much room.
 */
const command = z
  .union([oneCommand, z.array(oneCommand).min(1).max(COMMANDS_MAX_COUNT)])
  .refine((value) => {
    const commands = toCommandList(value);
    if (commands.length < 2) return true;
    const encoded = commands.map((each) =>
      Buffer.from(each, "utf8").toString("base64")
    );
    return encoded.join(",").length <= COMMANDS_MAX_ENCODED_LENGTH;
  }, "a list of commands must fit in one key line, which takes about 3.5 KB of commands in all");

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
