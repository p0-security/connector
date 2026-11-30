import { beforeEach, describe, expect, it } from "vitest";

import {
  HOST_KEYS,
  errorOf,
  fakeEc2,
  fakeInstance,
  fakeSecretsManager,
  recordingLogger,
} from "../../../__tests__/fakes.ts";
import { publicKeyOf } from "../../../__tests__/openssh.ts";
import { markerFor } from "../../../marker.ts";
import { t } from "../../../router.ts";
import {
  COMMAND_USER_PATTERN,
  INSTANCE_STATE_EXIT_CODE,
} from "../../../script/provision.ts";
import type { SessionSecret } from "../../session/definition.ts";
import { commandUserFor, router } from "../handler.ts";

const context = {
  requestId: "r1",
  secrets: { manager: "aws" as const, region: "us-west-2" },
  instance: { id: "i-0123456789abcdef0", region: "us-east-1" },
};
const SECRET = "p0/ssh-ai/i-0123456789abcdef0/alice-ai/c0ffee";
const ARN = `arn:aws:secretsmanager:us-west-2:123456789012:secret:${SECRET}-AbCdEf`;
const MARKER = markerFor(SECRET);
const COMMAND = `systemctl restart "my app"; echo '$HOME' \`id\`\n`;
const userBody = { user: "alice-ai", secretName: SECRET, command: COMMAND };
// The group's own Linux user: the agent's, then 12 hex digits of the marker.
const COMMAND_USER = `alice-c${MARKER.slice(0, 12)}-ai`;

let instance = fakeInstance();
let vault = fakeSecretsManager();
let log = recordingLogger();

beforeEach(() => {
  instance = fakeInstance();
  vault = fakeSecretsManager();
  log = recordingLogger();
});

const access = () =>
  router(t, {
    ssm: instance.ssm,
    secrets: vault.dependencies,
    ec2: fakeEc2().client,
  }).createCaller({ logger: log.logger });

type UserBody = typeof userBody & { runAs?: string };

const grant = (body: UserBody = userBody) =>
  access().provisionUser({ userBody: body, context });

const setPolicies = (policies: { runAs?: string }[]) =>
  access().setPoliciesForUser({
    userId: ARN,
    userBody,
    policies,
    context,
  });

const revoke = () => access().deleteUser({ userId: ARN, userBody, context });

const stored = (): SessionSecret => JSON.parse(vault.valueOf(SECRET) ?? "");

describe("commandUserFor", () => {
  it.each([
    ["a-ai", "a-c0123456789ab-ai"],
    ["alice-ai", "alice-c0123456789ab-ai"],
    [`${"x".repeat(29)}-ai`, `${"x".repeat(15)}-c0123456789ab-ai`],
  ])("names %s's command user %s, a name the script takes", (agent, user) => {
    expect(commandUserFor(agent, "0123456789abcdef")).toBe(user);
    expect(COMMAND_USER_PATTERN.test(user)).toBe(true);
    expect(user.length).toBeLessThanOrEqual(32);
  });

  it("names each group's command user apart", () => {
    expect(commandUserFor("alice-ai", markerFor(`${SECRET}2`))).not.toBe(
      COMMAND_USER
    );
  });
});

describe("grant", () => {
  it.each([
    ["no run-as", {}, undefined],
    ["a blank run-as", { runAs: "" }, undefined],
    ["root", { runAs: "root" }, "root"],
    ["another user", { runAs: "bob" }, "bob"],
  ])(
    "pins the group's new key to the approved command, for %s",
    async (_name, change, runAs) => {
      await expect(grant({ ...userBody, ...change })).resolves.toBe(ARN);
      const installed = instance.keys.get(MARKER);
      expect(installed).toEqual({
        user: COMMAND_USER,
        publicKey: installed?.publicKey,
        command: COMMAND,
        runAs,
      });
      expect(instance.actions).toEqual([
        [
          "ensure-command-key",
          COMMAND_USER,
          MARKER,
          installed?.publicKey,
          Buffer.from(COMMAND).toString("base64"),
          ...(runAs ? [runAs] : []),
        ],
      ]);
      const secret = stored();
      expect(secret.user).toBe(COMMAND_USER);
      expect(secret.hostKeys).toEqual(HOST_KEYS);
      expect(publicKeyOf(secret.privateKey)).toBe(installed?.publicKey);
    }
  );

  it.each([
    ["an empty command", ""],
    ["a command with a NUL", "echo a\0b"],
    ["a command of 4097 bytes", "x".repeat(4097)],
    ["a command with half a surrogate pair", "echo \ud800"],
  ])("refuses %s before it calls AWS", async (_name, command) => {
    await errorOf(grant({ ...userBody, command }));
    expect(instance.actions).toEqual([]);
    expect(vault.calls).toEqual([]);
  });

  it("refuses a grant with no command", async () => {
    const { command: _command, ...session } = userBody;
    await errorOf(
      access().provisionUser({ userBody: session as UserBody, context })
    );
    expect(instance.actions).toEqual([]);
  });
});

describe("the run-as users", () => {
  it("give the group's sudoers entry every holder's run-as user, once each", async () => {
    await setPolicies([{ runAs: "root" }, { runAs: "bob" }, { runAs: "" }, {}]);
    expect(instance.sudo.get(MARKER)).toEqual({
      user: COMMAND_USER,
      runAs: ["bob", "root"],
    });
  });

  it("take the entry out when no holder has one", async () => {
    await setPolicies([{ runAs: "root" }]);
    await setPolicies([{}]);
    expect(instance.sudo.has(MARKER)).toBe(false);
  });

  // Only a session grant from before run-as has sudo.
  it("give no root for the sudo field of a session grant", async () => {
    await setPolicies([{ sudo: true } as { runAs?: string }]);
    expect(instance.actions).toEqual([["set-run-as", COMMAND_USER, MARKER]]);
  });
});

describe("revoke", () => {
  it("deletes the group's command user and its sudo, then the secret", async () => {
    await grant({ ...userBody, runAs: "root" });
    await setPolicies([{ runAs: "root" }]);
    await revoke();
    expect(instance.keys.has(MARKER)).toBe(false);
    expect(instance.sudo.has(MARKER)).toBe(false);
    expect(vault.secrets.has(SECRET)).toBe(false);
    expect(instance.actions.at(-1)).toEqual([
      "remove-command-user",
      COMMAND_USER,
      MARKER,
    ]);
  });

  it("fails and keeps the secret when the script can't remove the key line", async () => {
    await grant();
    instance.state.failNext = {
      stderr: "",
      exitCode: INSTANCE_STATE_EXIT_CODE,
      reason: "could not edit authorized_keys",
    };
    await errorOf(revoke());
    expect(vault.secrets.has(SECRET)).toBe(true);
  });
});
