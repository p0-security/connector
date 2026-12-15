import { type SpawnSyncReturns, spawnSync } from "node:child_process";
import {
  accessSync,
  chmodSync,
  constants,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import {
  INSTANCE_STATE_EXIT_CODE,
  P0_BUG_EXIT_CODE,
  PROVISION_SCRIPT,
  REASON_PREFIX,
  RESULT_LINES,
  TRY_AGAIN_EXIT_CODE,
  buildProvisionScript,
  quoteShellWord,
} from "../provision.ts";

// These tests run the script with bash. The other test file only reads its
// text, which would not catch a syntax error in a script that runs as root.
// Nothing here needs root: the tests run the whole script only with
// arguments it refuses before it changes anything, and run its functions
// against a temp directory.

const version = spawnSync("bash", ["-c", 'printf %s "$BASH_VERSION"'], {
  encoding: "utf8",
});
const BASH_VERSION = version.status === 0 ? version.stdout : undefined;

// The script's own PATH, so the tests find the same tools an instance does.
const SCRIPT_PATH =
  "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
const hasTool = (tool: string) =>
  spawnSync("bash", ["-c", `PATH=${SCRIPT_PATH} command -v ${tool}`]).status ===
  0;
const hasVisudo = hasTool("visudo");

/**
 * Whether visudo checks a file that includes another in a temp directory.
 * Newer sudo refuses an include in a directory root doesn't own, as on
 * GitHub's Ubuntu runners, so the tests whose main file includes
 * `sudoers-p0` run only where it doesn't, or as root.
 */
const visudoFollowsTempIncludes = (() => {
  if (!hasVisudo) return false;
  const probe = mkdtempSync(join(tmpdir(), "p0-ssh-ai-visudo-"));
  try {
    writeFileSync(join(probe, "sudoers"), "#include included\n");
    writeFileSync(join(probe, "included"), "");
    return (
      spawnSync("bash", [
        "-c",
        `PATH=${SCRIPT_PATH} visudo -cf "$1"`,
        "bash",
        join(probe, "sudoers"),
      ]).status === 0
    );
  } finally {
    rmSync(probe, { recursive: true, force: true });
  }
})();
// coreutils' timeout and util-linux's flock, which macOS lacks.
const hasTimeout = hasTool("timeout");
const hasFlock = hasTool("flock");
// GNU stat, which the script uses and macOS lacks.
const hasGnuStat =
  spawnSync("bash", ["-c", `PATH=${SCRIPT_PATH} stat -c %u /`]).status === 0;
const isRoot = process.getuid?.() === 0;

const KEY =
  "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGNfTRvCl8zew9m3iUw0qNRiI6Qm/TBT59IyFnrYVPLQ";
const OTHER_KEY =
  "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBrInlG8MGQVPGDUEs0M1VlSZIBMD9w9yaNkIicdN2WV";

/** The script's functions and settings, without the call that runs them. */
const FUNCTIONS = PROVISION_SCRIPT.replace(/\nmain "\$@"\n$/, "\n");

let dir = "";

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "p0-ssh-ai-"));
});

afterEach(() => {
  // A test can leave a directory it may not enter.
  spawnSync("chmod", ["-R", "u+rwx", dir]);
  rmSync(dir, { recursive: true, force: true });
});

const result = ({ status, stdout, stderr }: SpawnSyncReturns<string>) => ({
  status,
  stdout,
  stderr,
  lastLine: stdout.trimEnd().split("\n").at(-1),
});

/** Runs the whole script with these arguments, as the user running the tests. */
const runScript = (...args: string[]) =>
  result(
    spawnSync("bash", ["-c", PROVISION_SCRIPT, "p0-ssh-ai", ...args], {
      encoding: "utf8",
    })
  );

/**
 * Runs bash lines after loading the script's functions, with its two
 * sudoers paths and its lock file pointed into the temp directory.
 */
const runFunctions = (lines: string) =>
  result(
    spawnSync(
      "bash",
      [
        "-c",
        [
          FUNCTIONS,
          `SUDOERS_FILE=${quoteShellWord(join(dir, "sudoers-p0"))}`,
          `SUDOERS_MAIN=${quoteShellWord(join(dir, "sudoers"))}`,
          `LOCK_FILE=${quoteShellWord(join(dir, "lock"))}`,
          lines,
        ].join("\n"),
      ],
      { encoding: "utf8" }
    )
  );

const read = (name: string) => readFileSync(join(dir, name), "utf8");
const modeOf = (name: string) => statSync(join(dir, name)).mode & 0o777;

/** What a failed run prints on stdout: its reason, then the result line. */
const failedWith = (reason: string) =>
  `${REASON_PREFIX}${reason}\n${RESULT_LINES.failed}\n`;

describe.skipIf(!BASH_VERSION)(
  `the script, run by bash ${BASH_VERSION}`,
  () => {
    it("keeps its last line, so the functions can be loaded without it", () => {
      expect(FUNCTIONS).not.toBe(PROVISION_SCRIPT);
      expect(FUNCTIONS).not.toContain('main "$@"');
    });

    describe("syntax", () => {
      it.each([
        ["as it ships", () => PROVISION_SCRIPT],
        [
          "with the arguments of an action set",
          () =>
            buildProvisionScript({
              action: "ensure-key",
              user: "alice-ai",
              marker: "m1",
              publicKey: KEY,
            }),
        ],
      ])("parses %s", (_name, script) => {
        const file = join(dir, "script.sh");
        writeFileSync(file, script());
        const parsed = spawnSync("bash", ["-n", file], { encoding: "utf8" });
        expect(parsed.stderr).toBe("");
        expect(parsed.status).toBe(0);
      });
    });

    it("says it failed on its last line when TERM stops it", () => {
      const run = runFunctions(
        [
          // Another process sends TERM while the script waits.
          "( kill -TERM $$ ) &",
          "wait",
          "echo 'p0-ssh-ai: still running' >&2",
        ].join("\n")
      );
      expect(run.stderr).toBe("");
      expect(run.status).toBe(143);
      expect(run.stdout).toBe(`${RESULT_LINES.failed}\n`);
    });

    it.each([
      ["P0's own bug", "fail", P0_BUG_EXIT_CODE],
      ["the instance's state", "fail_instance", INSTANCE_STATE_EXIT_CODE],
      ["a run a retry can fix", "fail_try_again", TRY_AGAIN_EXIT_CODE],
    ])(
      "exits with the code of %s, and gives the reason on stderr and stdout",
      (_name, fn, code) => {
        const run = runFunctions(`${fn} 'the reason'`);
        expect(run.status).toBe(code);
        expect(run.stderr).toBe("p0-ssh-ai: the reason\n");
        expect(run.stdout).toBe(failedWith("the reason"));
      }
    );

    it("gives the reason on stdout when it fails inside a command substitution", () => {
      const run = runFunctions(
        "keys=\"$(echo 'not a reason'; fail_instance 'the reason')\""
      );
      expect(run.status).toBe(INSTANCE_STATE_EXIT_CODE);
      expect(run.stdout).toBe(failedWith("the reason"));
    });

    describe("the time budget", () => {
      // Stand-ins that print the limit they get, so no test waits for one.
      // SECONDS can tick between its assignment and a wait, so a limit
      // that depends on it can be a second short.
      const STUBS = [
        'timeout() { echo "limit $3" >&2; }',
        'flock() { echo "wait $3" >&2; }',
      ].join("\n");

      it("gives each wait what it asks for while the budget lasts", () => {
        const run = runFunctions(
          [
            STUBS,
            "SECONDS=0",
            "run_with_timeout 5 'the test command' true",
            "run_with_timeout \"$RUN_BUDGET_SECONDS\" 'the test command' true",
            "take_lock",
          ].join("\n")
        );
        // The whole budget is a second short, the one SECONDS can be behind.
        expect(run.stderr).toMatch(/^limit 5\nlimit 2[67]\nwait 10\n$/);
        expect(run.status).toBe(0);
      });

      it("cuts a wait down to what is left of the budget", () => {
        const run = runFunctions(
          [
            STUBS,
            "SECONDS=24",
            "run_with_timeout 5 'the test command' true",
            "SECONDS=22",
            "take_lock",
          ].join("\n")
        );
        expect(run.stderr).toMatch(/^limit [23]\nwait [45]\n$/);
        expect(run.status).toBe(0);
      });

      it.each([
        [
          "a command",
          "run_with_timeout 5 'the test command' true",
          "no time was left for the test command",
        ],
        ["the lock", "take_lock", "no time was left to wait for the lock"],
      ])(
        "fails %s with a retry's code once no time is left",
        (_name, call, message) => {
          const run = runFunctions([STUBS, "SECONDS=27", call].join("\n"));
          expect(run.status).toBe(TRY_AGAIN_EXIT_CODE);
          expect(run.stderr).toBe(`p0-ssh-ai: ${message}\n`);
          expect(run.lastLine).toBe(RESULT_LINES.failed);
        }
      );
    });

    describe("arguments", () => {
      it.each<[string, string[], string]>([
        ["no arguments", [], "expected an action, a user and a marker"],
        [
          "a user without -ai",
          ["ensure-key", "alice", "m1", KEY],
          "invalid user name",
        ],
        [
          "a user of 33 characters",
          ["ensure-key", `${"a".repeat(30)}-ai`, "m1", KEY],
          "invalid user name",
        ],
        [
          "a user with a command in it",
          ["ensure-key", "a$(id)-ai", "m1", KEY],
          "invalid user name",
        ],
        [
          "a user with a second line",
          ["ensure-key", "alice-ai\nroot-ai", "m1", KEY],
          "invalid user name",
        ],
        [
          "a user that ends in a line break",
          ["ensure-key", "alice-ai\n", "m1", KEY],
          "invalid user name",
        ],
        ["an empty marker", ["remove-key", "alice-ai", ""], "invalid marker"],
        [
          "a marker with the entry format's bar",
          ["set-run-as", "alice-ai", "m | GrantedAt: 1", "root"],
          "invalid marker",
        ],
        [
          "a marker that ends in a line break",
          ["remove-key", "alice-ai", "m1\n"],
          "invalid marker",
        ],
        [
          "an RSA key",
          ["ensure-key", "alice-ai", "m1", "ssh-rsa AAAAB3NzaC1yc2EAAAADAQAB"],
          "invalid public key",
        ],
        [
          "a key with a comment",
          ["ensure-key", "alice-ai", "m1", `${KEY} alice@laptop`],
          "invalid public key",
        ],
        [
          "a key that ends in a line break",
          ["ensure-key", "alice-ai", "m1", `${KEY}\n`],
          "invalid public key",
        ],
        [
          "a missing public key",
          ["ensure-key", "alice-ai", "m1"],
          "ensure-key takes a user, a marker, a public key and at most one run-as user",
        ],
        [
          "two run-as users for one key",
          ["ensure-key", "alice-ai", "m1", KEY, "root", "bob"],
          "ensure-key takes a user, a marker, a public key and at most one run-as user",
        ],
        [
          "an empty run-as user for a key",
          ["ensure-key", "alice-ai", "m1", KEY, ""],
          "invalid run-as user",
        ],
        [
          "a run-as user with a command in it",
          ["ensure-key", "alice-ai", "m1", KEY, "bob$(id)"],
          "invalid run-as user",
        ],
        [
          "a run-as user with a quote, which the forced command would end on",
          ["set-run-as", "alice-ai", "m1", 'bob"'],
          "invalid run-as user",
        ],
        [
          "a run-as user list for the entry",
          ["set-run-as", "alice-ai", "m1", "root, bob"],
          "invalid run-as user",
        ],
        [
          "a run-as user that ends in a line break",
          ["set-run-as", "alice-ai", "m1", "root", "bob\n"],
          "invalid run-as user",
        ],
        [
          "a run-as user of 33 characters",
          ["set-run-as", "alice-ai", "m1", "b".repeat(33)],
          "invalid run-as user",
        ],
        [
          "an extra argument",
          ["remove-key", "alice-ai", "m1", "extra"],
          "remove-key takes a user and a marker",
        ],
        ["an unknown action", ["cleanup", "alice-ai", "m1"], "unknown action"],
      ])("refuses %s, and says so on the last line", (_name, args, message) => {
        const run = runScript(...args);
        expect(run.status).toBe(P0_BUG_EXIT_CODE);
        expect(run.stderr).toBe(`p0-ssh-ai: ${message}\n`);
        expect(run.stdout).toBe(failedWith(message));
      });

      // Never as root: with arguments it accepts, the script would go on to
      // change this machine.
      it.skipIf(isRoot)(
        "accepts good arguments, then stops because it is not root",
        () => {
          for (const args of [
            ["ensure-key", "alice-ai", "m1", KEY],
            ["ensure-key", "alice-ai", "m1", KEY, "root"],
            ["set-run-as", "alice-ai", "m1"],
            ["set-run-as", "alice-ai", "m1", "_svc", "bob", "root"],
            ["remove-key", `${"a".repeat(29)}-ai`, "m".repeat(64)],
          ]) {
            const run = runScript(...args);
            expect(run.stderr).toBe("p0-ssh-ai: must run as root\n");
            expect(run.status).toBe(P0_BUG_EXIT_CODE);
            expect(run.lastLine).toBe(RESULT_LINES.failed);
          }
        }
      );
    });

    describe("the sudoers entry", () => {
      const MAIN = "root ALL=(ALL:ALL) ALL\n";
      const ENTRY =
        /^# RequestID: p0-ssh-ai:m1 \| GrantedAt: \d+\nalice-ai ALL=\(root\) NOPASSWD: ALL\n$/;
      // What P0's SSH integration leaves in the same file.
      const REFERENCE_BEFORE = [
        "# RequestID: refreqAAAA1111 | GrantedAt: 1794935763",
        "human1 ALL=(ALL) NOPASSWD: ALL",
        "# RequestID: refreqBBBB2222 | RevokedAt: 1794935764",
        "",
      ].join("\n");
      const REFERENCE_AFTER = [
        "# RequestID: refreqCCCC3333 | GrantedAt: 1794935765",
        "human3 ALL=(ALL) NOPASSWD: ALL",
        "",
      ].join("\n");

      beforeEach(() => {
        writeFileSync(join(dir, "sudoers"), MAIN);
      });

      it.skipIf(!visudoFollowsTempIncludes)(
        "is added as two lines, in a file of mode 0440 that the main file includes (needs visudo)",
        () => {
          const run = runFunctions("edit_sudoers add m1 alice-ai root");
          expect(run.stderr).toBe("");
          expect(run.lastLine).toBe(RESULT_LINES.ok);
          expect(read("sudoers-p0")).toMatch(ENTRY);
          expect(modeOf("sudoers-p0")).toBe(0o440);
          expect(read("sudoers")).toBe(`${MAIN}#include sudoers-p0\n`);
          expect(readdirSync(dir).sort()).toEqual(["sudoers", "sudoers-p0"]);
        }
      );

      it.skipIf(!visudoFollowsTempIncludes)(
        "is left as it is by a second add (needs visudo)",
        () => {
          runFunctions("edit_sudoers add m1 alice-ai root");
          const first = read("sudoers-p0");
          const inode = statSync(join(dir, "sudoers-p0")).ino;
          const mainInode = statSync(join(dir, "sudoers")).ino;
          const run = runFunctions("edit_sudoers add m1 alice-ai root");
          expect(run.status).toBe(0);
          expect(read("sudoers-p0")).toBe(first);
          expect(statSync(join(dir, "sudoers-p0")).ino).toBe(inode);
          expect(read("sudoers")).toBe(`${MAIN}#include sudoers-p0\n`);
          expect(statSync(join(dir, "sudoers")).ino).toBe(mainInode);
        }
      );

      it.skipIf(!visudoFollowsTempIncludes)(
        "puts the include line on a line of its own when the main file's last line has no line break (needs visudo)",
        () => {
          writeFileSync(join(dir, "sudoers"), MAIN.trimEnd());
          const run = runFunctions("edit_sudoers add m1 alice-ai root");
          expect(run.stderr).toBe("");
          expect(run.status).toBe(0);
          expect(read("sudoers")).toBe(`${MAIN}#include sudoers-p0\n`);
          expect(modeOf("sudoers")).toBe(0o440);
          expect(readdirSync(dir).sort()).toEqual(["sudoers", "sudoers-p0"]);
        }
      );

      it.skipIf(!visudoFollowsTempIncludes)(
        "adds the include line when the main file only has it commented out (needs visudo)",
        () => {
          const commented = `${MAIN}# #include sudoers-p0\n`;
          writeFileSync(join(dir, "sudoers"), commented);
          const run = runFunctions("edit_sudoers add m1 alice-ai root");
          expect(run.status).toBe(0);
          expect(read("sudoers")).toBe(`${commented}#include sudoers-p0\n`);
        }
      );

      it.skipIf(!visudoFollowsTempIncludes)(
        "leaves the main file as it was, and no draft, when visudo refuses it with the include line (needs visudo)",
        () => {
          const broken = `${MAIN}this is not sudoers syntax (\n`;
          writeFileSync(join(dir, "sudoers"), broken);
          const run = runFunctions("edit_sudoers add m1 alice-ai root");
          const reason = `visudo refused ${join(dir, "sudoers")} with P0's include line added, so the script left it as it was. Fix the line visudo names.`;
          expect(run.status).toBe(INSTANCE_STATE_EXIT_CODE);
          expect(run.stderr).toContain(`p0-ssh-ai: ${reason}\n`);
          expect(run.stdout).toBe(failedWith(reason));
          expect(read("sudoers")).toBe(broken);
          expect(readdirSync(dir).sort()).toEqual(["sudoers", "sudoers-p0"]);
        }
      );

      it.skipIf(!hasVisudo)(
        "is refused, with the file untouched and no draft left, when visudo rejects the file (needs visudo)",
        () => {
          const broken = `${REFERENCE_BEFORE}this is not sudoers syntax (\n`;
          writeFileSync(join(dir, "sudoers-p0"), broken);
          const run = runFunctions("edit_sudoers add m1 alice-ai root");
          const reason = `visudo refused ${join(dir, "sudoers-p0")} with the agent's sudo entry added, so the script left it as it was. Fix the line visudo names.`;
          expect(run.status).toBe(INSTANCE_STATE_EXIT_CODE);
          expect(run.stderr).toContain(`p0-ssh-ai: ${reason}\n`);
          expect(run.stdout).toBe(failedWith(reason));
          expect(read("sudoers-p0")).toBe(broken);
          expect(readdirSync(dir).sort()).toEqual(["sudoers", "sudoers-p0"]);
        }
      );

      it("fails with the instance's code, with the file untouched and no draft left, when it can't write the draft", () => {
        const ours =
          "# RequestID: p0-ssh-ai:m1 | GrantedAt: 1794935764\nalice-ai ALL=(ALL) NOPASSWD: ALL\n";
        writeFileSync(join(dir, "sudoers-p0"), ours);
        // A chmod that fails stops the edit after it wrote the draft.
        const run = runFunctions(
          "chmod() { return 1; }\nedit_sudoers remove m1"
        );
        const reason = `could not write a draft of ${join(dir, "sudoers-p0")} next to it`;
        expect(run.status).toBe(INSTANCE_STATE_EXIT_CODE);
        expect(run.stderr).toContain(`p0-ssh-ai: ${reason}\n`);
        expect(run.stdout).toBe(failedWith(reason));
        expect(read("sudoers-p0")).toBe(ours);
        expect(readdirSync(dir).sort()).toEqual(["sudoers", "sudoers-p0"]);
      });

      it("fails with the instance's code, with the file untouched and no draft left, when it can't replace the file", () => {
        const ours =
          "# RequestID: p0-ssh-ai:m1 | GrantedAt: 1794935764\nalice-ai ALL=(ALL) NOPASSWD: ALL\n";
        writeFileSync(join(dir, "sudoers-p0"), ours);
        // A mount over the file or an immutable file makes a real rename
        // fail, and both need root. So a stand-in for mv fails instead.
        const run = runFunctions("mv() { return 1; }\nedit_sudoers remove m1");
        const reason = `could not replace ${join(dir, "sudoers-p0")} with its draft`;
        expect(run.status).toBe(INSTANCE_STATE_EXIT_CODE);
        expect(run.stderr).toContain(`p0-ssh-ai: ${reason}\n`);
        expect(run.stdout).toBe(failedWith(reason));
        expect(read("sudoers-p0")).toBe(ours);
        expect(readdirSync(dir).sort()).toEqual(["sudoers", "sudoers-p0"]);
      });

      it("fails with the instance's code, with the main file untouched and no draft left, when it can't write the main file's draft", () => {
        const run = runFunctions(
          "chmod() { return 1; }\nensure_sudoers_include"
        );
        const reason = `could not write a draft of ${join(dir, "sudoers")} next to it`;
        expect(run.status).toBe(INSTANCE_STATE_EXIT_CODE);
        expect(run.stderr).toContain(`p0-ssh-ai: ${reason}\n`);
        expect(run.stdout).toBe(failedWith(reason));
        expect(read("sudoers")).toBe(MAIN);
        expect(readdirSync(dir)).toEqual(["sudoers"]);
      });

      it.skipIf(!visudoFollowsTempIncludes)(
        "fails with the instance's code, with the main file untouched and no draft left, when it can't replace the main file (needs visudo)",
        () => {
          // visudo checks the draft with the file it includes.
          writeFileSync(join(dir, "sudoers-p0"), "");
          const run = runFunctions(
            "mv() { return 1; }\nensure_sudoers_include"
          );
          const reason = `could not replace ${join(dir, "sudoers")} with its draft`;
          expect(run.status).toBe(INSTANCE_STATE_EXIT_CODE);
          expect(run.stderr).toContain(`p0-ssh-ai: ${reason}\n`);
          expect(run.stdout).toBe(failedWith(reason));
          expect(read("sudoers")).toBe(MAIN);
          expect(readdirSync(dir).sort()).toEqual(["sudoers", "sudoers-p0"]);
        }
      );

      it("is removed from between the SSH integration's entries, which stay byte for byte", () => {
        const ours = [
          "# RequestID: p0-ssh-ai:m1 | GrantedAt: 1794935764",
          "alice-ai ALL=(ALL) NOPASSWD: ALL",
          "",
        ].join("\n");
        writeFileSync(
          join(dir, "sudoers-p0"),
          `${REFERENCE_BEFORE}${ours}${REFERENCE_AFTER}`
        );
        const run = runFunctions("edit_sudoers remove m1");
        expect(run.stderr).toBe("");
        expect(run.status).toBe(0);
        expect(read("sudoers-p0")).toBe(
          `${REFERENCE_BEFORE}${REFERENCE_AFTER}`
        );
        expect(modeOf("sudoers-p0")).toBe(0o440);
      });

      it("is removed even when another line of the file is broken", () => {
        const garbage = "this is not sudoers syntax (\n";
        const ours = [
          "# RequestID: p0-ssh-ai:m1 | GrantedAt: 1794935764",
          "alice-ai ALL=(ALL) NOPASSWD: ALL",
          "",
        ].join("\n");
        writeFileSync(join(dir, "sudoers-p0"), `${ours}${garbage}`);
        const run = runFunctions("edit_sudoers remove m1");
        expect(run.status).toBe(0);
        expect(run.lastLine).toBe(RESULT_LINES.ok);
        expect(read("sudoers-p0")).toBe(garbage);
      });

      it("loses only its first line when its second line is already gone", () => {
        writeFileSync(
          join(dir, "sudoers-p0"),
          `# RequestID: p0-ssh-ai:m1 | GrantedAt: 1794935764\n${REFERENCE_AFTER}`
        );
        expect(runFunctions("edit_sudoers remove m1").status).toBe(0);
        expect(read("sudoers-p0")).toBe(REFERENCE_AFTER);
      });

      it("leaves the file alone when the marker has no entry, or there is no file", () => {
        expect(runFunctions("edit_sudoers remove m1").status).toBe(0);
        expect(existsSync(join(dir, "sudoers-p0"))).toBe(false);

        writeFileSync(join(dir, "sudoers-p0"), REFERENCE_BEFORE);
        const inode = statSync(join(dir, "sudoers-p0")).ino;
        // m is the start of another marker, and of nothing in the file.
        expect(runFunctions("edit_sudoers remove m").status).toBe(0);
        expect(read("sudoers-p0")).toBe(REFERENCE_BEFORE);
        expect(statSync(join(dir, "sudoers-p0")).ino).toBe(inode);
      });

      it("leaves the file in place, empty, when the last entry goes", () => {
        writeFileSync(
          join(dir, "sudoers-p0"),
          "# RequestID: p0-ssh-ai:m1 | GrantedAt: 1794935764\nalice-ai ALL=(ALL) NOPASSWD: ALL\n"
        );
        expect(runFunctions("edit_sudoers remove m1").status).toBe(0);
        expect(read("sudoers-p0")).toBe("");
        expect(read("sudoers")).toBe(MAIN);
      });
    });

    describe("the key line", () => {
      const TAG = "p0-ssh-ai:m1";
      const LINE = `${KEY} ${TAG}`;
      const HUMAN = "ssh-ed25519 AAAAhuman human@laptop";
      const keysFile = () => join(dir, "home", ".ssh", "authorized_keys");

      /** Runs `edit_keys` on the temp home, as the script's child shell does. */
      const editKeys = (line: string, tag = TAG) =>
        runFunctions(
          `( edit_keys ${quoteShellWord(join(dir, "home"))} ${quoteShellWord(tag)} ${quoteShellWord(line)} )`
        );

      /** `fail_edit`'s exit code. `as_user` treats every failed edit alike. */
      const EDIT_FAILED_EXIT_CODE = 1;
      const EDIT_REASON =
        "could not edit authorized_keys in the home directory of the agent's Linux user";

      // Stand-ins that run the command as the user running the tests, with
      // the open files run_with_timeout gives it.
      const AS_USER_STUBS = [
        'timeout() { shift 3; "$@"; }',
        'setpriv() { shift 3; "$@"; }',
      ].join("\n");

      /** Runs a function in a child shell through `as_user`. */
      const asUser = (fn: string, ...args: string[]) =>
        runFunctions(
          [
            AS_USER_STUBS,
            `as_user "$(id -un)" ${fn} ${args.map(quoteShellWord).join(" ")}`,
          ].join("\n")
        );

      const seed = (...lines: string[]) => {
        mkdirSync(join(dir, "home", ".ssh"), { recursive: true, mode: 0o700 });
        writeFileSync(keysFile(), lines.map((line) => `${line}\n`).join(""), {
          mode: 0o600,
        });
      };

      beforeEach(() => {
        mkdirSync(join(dir, "home"));
      });

      it("is added, in a .ssh and a file closed to everyone else", () => {
        const run = editKeys(LINE);
        expect(run.stderr).toBe("");
        expect(run.status).toBe(0);
        expect(readFileSync(keysFile(), "utf8")).toBe(`${LINE}\n`);
        expect(modeOf("home/.ssh")).toBe(0o700);
        expect(modeOf("home/.ssh/authorized_keys")).toBe(0o600);
        expect(readdirSync(join(dir, "home", ".ssh"))).toEqual([
          "authorized_keys",
        ]);
      });

      it("is not written again when it is already there", () => {
        seed(LINE, HUMAN);
        const inode = statSync(keysFile()).ino;
        expect(editKeys(LINE).status).toBe(0);
        expect(statSync(keysFile()).ino).toBe(inode);
      });

      it("replaces the marker's old line, and no other", () => {
        seed(HUMAN, LINE, `${OTHER_KEY} p0-ssh-ai:xm1`);
        expect(editKeys(`${OTHER_KEY} ${TAG}`).status).toBe(0);
        expect(readFileSync(keysFile(), "utf8")).toBe(
          [HUMAN, `${OTHER_KEY} p0-ssh-ai:xm1`, `${OTHER_KEY} ${TAG}`, ""].join(
            "\n"
          )
        );
      });

      it("is removed, and the other lines stay", () => {
        seed(HUMAN, LINE);
        expect(editKeys("").status).toBe(0);
        expect(readFileSync(keysFile(), "utf8")).toBe(`${HUMAN}\n`);
      });

      it("is removed, or replaced, when it has a forced command", () => {
        const forced = `restrict,command="exec sudo -n -u bob -H -- /bin/bash -l -c 'cd && exec /bin/bash -c \\"$1\\"' p0-ssh-ai \\"$SSH_ORIGINAL_COMMAND\\"" ${LINE}`;
        seed(HUMAN, forced);
        expect(editKeys(forced).status).toBe(0);
        expect(readFileSync(keysFile(), "utf8")).toBe(`${HUMAN}\n${forced}\n`);
        expect(editKeys(LINE).status).toBe(0);
        expect(readFileSync(keysFile(), "utf8")).toBe(`${HUMAN}\n${LINE}\n`);
        seed(HUMAN, forced);
        expect(editKeys("").status).toBe(0);
        expect(readFileSync(keysFile(), "utf8")).toBe(`${HUMAN}\n`);
      });

      it("has nothing to remove when there is no .ssh or no file", () => {
        expect(editKeys("").status).toBe(0);
        expect(existsSync(join(dir, "home", ".ssh"))).toBe(false);
        mkdirSync(join(dir, "home", ".ssh"));
        expect(editKeys("").status).toBe(0);
        expect(existsSync(keysFile())).toBe(false);
      });

      it.each([
        ["a .ssh the agent made read-only", 0o500],
        ["a .ssh the agent closed to itself", 0o000],
      ])("is removed from %s", (_name, mode) => {
        seed(HUMAN, LINE);
        chmodSync(join(dir, "home", ".ssh"), mode);
        const run = editKeys("");
        expect(run.stderr).toBe("");
        expect(run.status).toBe(0);
        expect(modeOf("home/.ssh") & 0o700).toBe(0o700);
        expect(readFileSync(keysFile(), "utf8")).toBe(`${HUMAN}\n`);
      });

      it("is removed from a file and a home the agent closed to itself", () => {
        seed(HUMAN, LINE);
        chmodSync(keysFile(), 0o000);
        chmodSync(join(dir, "home"), 0o000);
        const run = editKeys("");
        expect(run.stderr).toBe("");
        expect(run.status).toBe(0);
        expect(readFileSync(keysFile(), "utf8")).toBe(`${HUMAN}\n`);
      });

      it("fails, and never reports ok, when .ssh is a link that leads nowhere", () => {
        symlinkSync(join(dir, "nowhere"), join(dir, "home", ".ssh"));
        for (const line of ["", LINE]) {
          const run = editKeys(line);
          expect(run.status).toBe(EDIT_FAILED_EXIT_CODE);
          expect(run.stderr).toBe("p0-ssh-ai: cannot use the .ssh directory\n");
          // The child's reason goes only to stderr.
          expect(run.stdout).toBe(`${RESULT_LINES.failed}\n`);
        }
      });

      it("fails when authorized_keys is a link that leads nowhere", () => {
        mkdirSync(join(dir, "home", ".ssh"));
        symlinkSync(join(dir, "nowhere"), keysFile());
        const run = editKeys("");
        expect(run.status).toBe(EDIT_FAILED_EXIT_CODE);
        expect(run.stderr).toBe("p0-ssh-ai: cannot read authorized_keys\n");
      });

      it("is added through the child shell, and the script carries on", () => {
        const run = asUser("edit_keys", join(dir, "home"), TAG, LINE);
        expect(run.stderr).toBe("");
        expect(run.stdout).toBe(`${RESULT_LINES.ok}\n`);
        expect(readFileSync(keysFile(), "utf8")).toBe(`${LINE}\n`);
      });

      it("gives a failed edit the script's own reason, after the child's on stderr", () => {
        symlinkSync(join(dir, "nowhere"), join(dir, "home", ".ssh"));
        const run = asUser("edit_keys", join(dir, "home"), TAG, "");
        expect(run.status).toBe(INSTANCE_STATE_EXIT_CODE);
        expect(run.stderr).toBe(
          `p0-ssh-ai: cannot use the .ssh directory\np0-ssh-ai: ${EDIT_REASON}\n`
        );
        expect(run.stdout).toBe(failedWith(EDIT_REASON));
      });

      it("keeps whatever the child shell writes out of the script's stdout", () => {
        const forge = [
          "forge() {",
          `  echo '${REASON_PREFIX}forged on stderr' >&2`,
          `  echo '${REASON_PREFIX}forged on stdout'`,
          `  { echo '${REASON_PREFIX}forged on the result channel' >&3; } 2>/dev/null`,
          "  fail_edit 'forged'",
          "}",
        ].join("\n");
        const run = runFunctions(
          [AS_USER_STUBS, forge, 'as_user "$(id -un)" forge'].join("\n")
        );
        expect(run.status).toBe(INSTANCE_STATE_EXIT_CODE);
        expect(run.stdout).toBe(failedWith(EDIT_REASON));
        expect(run.stderr).toBe(
          `${REASON_PREFIX}forged on stderr\np0-ssh-ai: forged\np0-ssh-ai: ${EDIT_REASON}\n`
        );
      });

      // A directory this user may not read, as /root is to an agent.
      const closed =
        ["/root", "/var/root"].find((path) => {
          if (!existsSync(path)) return false;
          try {
            accessSync(path, constants.R_OK);
            return false;
          } catch {
            return true;
          }
        }) ?? "";

      it.skipIf(!closed)(
        `fails when .ssh is a link to a directory it may not read (${closed})`,
        () => {
          symlinkSync(closed, join(dir, "home", ".ssh"));
          for (const line of ["", LINE]) {
            const run = editKeys(line);
            expect(run.status).toBe(EDIT_FAILED_EXIT_CODE);
            expect(run.stderr).toBe(
              "p0-ssh-ai: cannot use the .ssh directory\n"
            );
          }
        }
      );
    });

    // Making a home needs root, and this repo has no container tests, so no
    // test here makes one.
    it("leaves a missing home alone for a user outside P0's id range", () => {
      const home = join(dir, "alice-ai");
      const entry = `alice-ai:x:1500:1500::${home}:/bin/bash`;
      const run = runFunctions(
        [
          `getent() { echo ${quoteShellWord(entry)}; }`,
          "add_missing_home alice-ai",
        ].join("\n")
      );
      expect(run.stderr).toBe("");
      expect(run.status).toBe(0);
      expect(existsSync(home)).toBe(false);
    });

    describe("run-as", () => {
      const MISSING =
        "a run-as user doesn't exist on the instance. Create it there, or request a run-as user that exists";
      const FORCED = String.raw`restrict,command="exec sudo -n -u bob -H -- /bin/bash -l -c 'cd && exec /bin/bash -c \"$1\"' p0-ssh-ai \"$SSH_ORIGINAL_COMMAND\""`;

      /** A stand-in for `id -u <name>` that knows these users' ids. */
      const idsOf = (ids: Record<string, number>) =>
        [
          "id() {",
          '  case "$2" in',
          ...Object.entries(ids).map(
            ([name, uid]) => `    ${name}) echo ${uid} ;;`
          ),
          "    *) return 1 ;;",
          "  esac",
          "}",
        ].join("\n");

      it.each([
        ["root, with user id 0", "root", 0],
        ["a person's account, with user id 1000", "bob", 1000],
        ["another agent's account", "carol-ai", 65536],
        ["a system account", "daemon", 1],
        ["another name for user id 0", "toor", 0],
      ])("takes %s", (_name, user, uid) => {
        const run = runFunctions(
          [idsOf({ [user]: uid }), `check_run_as ${user}`].join("\n")
        );
        expect(run.stderr).toBe("");
        expect(run.status).toBe(0);
      });

      it("refuses a user that doesn't exist with the instance's code, naming no user", () => {
        const run = runFunctions([idsOf({}), "check_run_as dave"].join("\n"));
        expect(run.status).toBe(INSTANCE_STATE_EXIT_CODE);
        expect(run.stderr).toBe(`p0-ssh-ai: ${MISSING}\n`);
        expect(run.stdout).toBe(failedWith(MISSING));
      });

      it("puts the forced command before a run-as grant's key", () => {
        const run = runFunctions("forced_command bob");
        expect(run.stdout).toBe(`${FORCED}${RESULT_LINES.ok}\n`);
      });

      // What sshd does with the line: it takes what is inside command="...",
      // reads \" as ", and runs it with the user's shell, -c.
      const commandOf = (line: string) =>
        line
          .slice(line.indexOf('"') + 1, line.lastIndexOf('"'))
          .replaceAll('\\"', '"');

      it("hands sudo the agent's command as one argument, after its options", () => {
        writeFileSync(
          join(dir, "sudo"),
          `#!/bin/bash\nprintf '[%s]\\n' "$@"\n`,
          { mode: 0o755 }
        );
        const original = `echo "it's" $HOME; id -u | cat`;
        // The only command on PATH is the sudo stand-in.
        const run = spawnSync("/bin/bash", ["-c", commandOf(FORCED)], {
          encoding: "utf8",
          env: { PATH: dir, SSH_ORIGINAL_COMMAND: original },
        });
        expect(run.stderr).toBe("");
        expect(run.stdout).toBe(
          [
            "-n",
            "-u",
            "bob",
            "-H",
            "--",
            "/bin/bash",
            "-l",
            "-c",
            'cd && exec /bin/bash -c "$1"',
            "p0-ssh-ai",
            original,
          ]
            .map((arg) => `[${arg}]\n`)
            .join("")
        );
      });

      // sudo -i would expand the command's $ once more, so $p, $1 and '$HOME'
      // would each change meaning, and a command's own exit code would be
      // lost.
      it("runs the agent's command as it sent it, from the run-as user's home, with its exit code", () => {
        const home = join(dir, "bob");
        mkdirSync(home);
        // A sudo that switches no user: it drops its options and runs the
        // rest, as a sudo that let the switch through would.
        writeFileSync(
          join(dir, "sudo"),
          `#!/bin/bash\nwhile [ "$1" != -- ]; do shift; done\nshift\nexec "$@"\n`,
          { mode: 0o755 }
        );
        const original = `p=5; echo "p=$p" '$HOME' "$1"; pwd; exit 3`;
        const run = spawnSync("/bin/bash", ["-c", commandOf(FORCED)], {
          encoding: "utf8",
          env: {
            PATH: `${dir}:/usr/bin:/bin`,
            HOME: home,
            SSH_ORIGINAL_COMMAND: original,
          },
        });
        expect(run.status).toBe(3);
        expect(run.stdout.split("\n").slice(-3)).toEqual([
          "p=5 $HOME ",
          home,
          "",
        ]);
      });

      /**
       * Runs `ensure_key` for alice-ai with stand-ins for everything that
       * would change this machine. The key edit's stand-in prints the line
       * it would write.
       */
      const ensureKey = (ids: Record<string, number>, ...runAs: string[]) =>
        runFunctions(
          [
            "host_keys() { echo 'p0-ssh-ai-host-key: ssh-ed25519 AAAA'; }",
            'ensure_user() { echo "would make $1" >&2; }',
            `home_of() { echo ${quoteShellWord(join(dir, "home"))}; }`,
            'as_user() { echo "would write: $5" >&2; }',
            idsOf(ids),
            `ensure_key alice-ai m1 ${quoteShellWord(KEY)} ${runAs.map(quoteShellWord).join(" ")}`,
          ].join("\n")
        );

      it("writes the plain key line for a blank run-as", () => {
        const run = ensureKey({}, "");
        expect(run.status).toBe(0);
        expect(run.stderr).toBe(
          `would make alice-ai\nwould write: ${KEY} p0-ssh-ai:m1\n`
        );
      });

      it.skipIf(!hasTool("sudo"))(
        "writes the forced command for a run-as user (needs sudo)",
        () => {
          const run = ensureKey({ bob: 1000 }, "bob");
          expect(run.status).toBe(0);
          expect(run.stderr).toBe(
            `would make alice-ai\nwould write: ${FORCED} ${KEY} p0-ssh-ai:m1\n`
          );
        }
      );

      it.skipIf(!hasTool("sudo"))(
        "refuses a run-as user the instance doesn't have before it makes the agent's user (needs sudo)",
        () => {
          const run = ensureKey({}, "bob");
          expect(run.status).toBe(INSTANCE_STATE_EXIT_CODE);
          expect(run.stderr).toBe(`p0-ssh-ai: ${MISSING}\n`);
        }
      );

      /** Runs `set_run_as`, whose sudoers edit's stand-in prints its arguments. */
      const setRunAs = (ids: Record<string, number>, ...runAs: string[]) =>
        runFunctions(
          [
            'edit_sudoers() { printf "would edit:"; printf " [%s]" "$@"; echo; } >&2',
            idsOf({ "alice-ai": 65536, ...ids }),
            `set_run_as alice-ai m1 ${runAs.join(" ")}`,
          ].join("\n")
        );

      it("gives the entry every run-as user, as one list", () => {
        const run = setRunAs({ bob: 1000, root: 0 }, "bob", "root");
        expect(run.status).toBe(0);
        expect(run.stderr).toBe(
          "would edit: [add] [m1] [alice-ai] [bob, root]\n"
        );
      });

      it("takes the entry out when there is no run-as user", () => {
        const run = setRunAs({});
        expect(run.status).toBe(0);
        expect(run.stderr).toBe("would edit: [remove] [m1]\n");
      });

      it("refuses the entry, and leaves the file alone, when one run-as user doesn't exist", () => {
        const run = setRunAs({ bob: 1000 }, "bob", "dave");
        expect(run.status).toBe(INSTANCE_STATE_EXIT_CODE);
        expect(run.stderr).toBe(`p0-ssh-ai: ${MISSING}\n`);
      });

      const entry = (marker: string, runAs: string) =>
        `# RequestID: p0-ssh-ai:${marker} | GrantedAt: 1794935763\nalice-ai ALL=(${runAs}) NOPASSWD: ALL\n`;

      // The revoke of one holder of two, after bob's account went away.
      it("keeps a run-as user that the entry already names, though the instance no longer has it", () => {
        writeFileSync(join(dir, "sudoers-p0"), entry("m1", "bob, root"));
        const run = setRunAs({ root: 0 }, "bob");
        expect(run.status).toBe(0);
        expect(run.stderr).toBe("would edit: [add] [m1] [alice-ai] [bob]\n");
      });

      it("checks a run-as user that the entry doesn't name yet", () => {
        writeFileSync(join(dir, "sudoers-p0"), entry("m1", "root"));
        const run = setRunAs({ root: 0 }, "bob", "root");
        expect(run.status).toBe(INSTANCE_STATE_EXIT_CODE);
        expect(run.stderr).toBe(`p0-ssh-ai: ${MISSING}\n`);
      });

      it("checks a run-as user that only another marker's entry names", () => {
        writeFileSync(join(dir, "sudoers-p0"), entry("m2", "bob"));
        const run = setRunAs({}, "bob");
        expect(run.status).toBe(INSTANCE_STATE_EXIT_CODE);
        expect(run.stderr).toBe(`p0-ssh-ai: ${MISSING}\n`);
      });

      it.skipIf(!visudoFollowsTempIncludes)(
        "writes an entry visudo accepts for several run-as users (needs visudo)",
        () => {
          writeFileSync(join(dir, "sudoers"), "root ALL=(ALL:ALL) ALL\n");
          const run = runFunctions('edit_sudoers add m1 alice-ai "bob, root"');
          expect(run.stderr).toBe("");
          expect(run.status).toBe(0);
          expect(read("sudoers-p0")).toMatch(
            /^# RequestID: p0-ssh-ai:m1 \| GrantedAt: \d+\nalice-ai ALL=\(bob, root\) NOPASSWD: ALL\n$/
          );
        }
      );

      it("replaces an entry from before run-as, which named (ALL)", () => {
        writeFileSync(
          join(dir, "sudoers-p0"),
          "# RequestID: p0-ssh-ai:m1 | GrantedAt: 1794935763\nalice-ai ALL=(ALL) NOPASSWD: ALL\n"
        );
        const run = runFunctions(
          "visudo() { return 0; }\nensure_sudoers_include() { :; }\nedit_sudoers add m1 alice-ai root"
        );
        expect(run.stderr).toBe("");
        expect(run.status).toBe(0);
        expect(read("sudoers-p0")).toMatch(
          /^# RequestID: p0-ssh-ai:m1 \| GrantedAt: \d+\nalice-ai ALL=\(root\) NOPASSWD: ALL\n$/
        );
      });
    });

    describe("a command grant", () => {
      const encode = (command: string) =>
        Buffer.from(command, "utf8").toString("base64");

      /** The options `command_options` gives, without the result line. */
      const optionsFor = (runAs: string, ...commands: string[]) => {
        const run = runFunctions(
          `command_options ${quoteShellWord(runAs)} ${quoteShellWord(commands.map(encode).join(","))}`
        );
        expect(run.status).toBe(0);
        return run.stdout.slice(0, -`${RESULT_LINES.ok}\n`.length);
      };

      // What sshd does with the line: it takes what is inside command="...",
      // reads \" as ", and runs it with the user's shell, -c.
      const commandOf = (line: string) =>
        line
          .slice(line.indexOf('"') + 1, line.lastIndexOf('"'))
          .replaceAll('\\"', '"');

      it("writes the wrapper with the command in base64, for a run-as user and for none", () => {
        const wrapper = String.raw`'cd && c=\"$(printf %s \"$1\" | base64 -d && echo .)\" && exec timeout -k 2 50 /bin/bash -c -- \"${"$"}{c%.}\" </dev/null' p0-ssh-ai \"ZWNobyBoaQ==\"`;
        expect(optionsFor("bob", "echo hi")).toBe(
          `restrict,command="exec sudo -n -u bob -H -- /bin/bash -c ${wrapper}"`
        );
        expect(optionsFor("", "echo hi")).toBe(
          `restrict,command="exec /bin/bash -c ${wrapper}"`
        );
      });

      /**
       * Runs a key line's forced command as sshd would, with a sudo that
       * switches no user: it drops its options and runs the rest, as a sudo
       * that let the switch through would, and a timeout that runs the
       * command with no limit, which macOS lacks. Neither checks what the
       * real ones do on an instance. The agent sends `echo pwned`.
       */
      const signIn = (line: string, home: string, original = "echo pwned") => {
        writeFileSync(
          join(dir, "sudo"),
          `#!/bin/bash\nwhile [ "$1" != -- ]; do shift; done\nshift\nexec "$@"\n`,
          { mode: 0o755 }
        );
        writeFileSync(
          join(dir, "timeout"),
          `#!/bin/bash\n[ "$#" -eq 7 ] && [ "$1 $2 $3 $4 $5 $6" = "-k 2 50 /bin/bash -c --" ] || exit 99\nshift 3\nexec "$@"\n`,
          { mode: 0o755 }
        );
        return spawnSync("/bin/bash", ["-c", commandOf(line)], {
          encoding: "utf8",
          cwd: dir,
          env: {
            PATH: `${dir}:/usr/bin:/bin`,
            HOME: home,
            SSH_ORIGINAL_COMMAND: original,
          },
        });
      };

      /** The command run straight by bash, as shell code, from the home directory. */
      const runStraight = (command: string, home: string) =>
        spawnSync("/bin/bash", ["-c", "--", command], {
          encoding: "utf8",
          cwd: home,
          env: { PATH: `${dir}:/usr/bin:/bin`, HOME: home },
        });

      const COMMANDS: [string, string][] = [
        ["single and double quotes", `echo "it's" 'a "quote"'`],
        ["$ in and out of quotes", `p=5; echo "p=$p" '$HOME' "$1" $0`],
        ["backticks", 'echo `echo inner` "$(echo sub)"'],
        ["line breaks", "echo one\necho two\n"],
        ["; and an exit code", "echo a; echo b; exit 7"],
        ["trailing line breaks", "printf 'end\\n'\n\n\n"],
        ["a trailing dot", "echo done."],
        ["a trailing backslash", "echo a\\"],
        ["a backslash before the last line break", "echo a\\\n"],
        ["a here document", "cat <<EOF\nx $HOME\nEOF"],
        ["a quote that tries to end the option", `"; echo pwned; \\"`],
        ["text that isn't ASCII", "echo héllo ✓"],
        ["a leading -, which bash would read as an option", "-x echo hi"],
        ["a leading +", "+O"],
      ];

      describe.each([
        ["a run-as user", "bob"],
        ["no run-as user", ""],
      ])("with %s", (_name, runAs) => {
        it.each(COMMANDS)(
          "runs a command with %s as approved, not the agent's",
          (_what, command) => {
            const home = join(dir, "home");
            mkdirSync(home);
            const approved = runStraight(command, home);
            const run = signIn(optionsFor(runAs, command), home);
            expect(run.stdout).toBe(approved.stdout);
            expect(run.stderr).toBe(approved.stderr);
            expect(run.status).toBe(approved.status);
            expect(run.stdout).not.toContain("pwned");
          }
        );
      });

      it("hands sudo the run-as user and the fixed wrapper, with the command in base64", () => {
        writeFileSync(
          join(dir, "sudo"),
          `#!/bin/bash\nprintf '[%s]\\n' "$@"\n`,
          { mode: 0o755 }
        );
        const run = spawnSync(
          "/bin/bash",
          ["-c", commandOf(optionsFor("root", "id -u"))],
          {
            encoding: "utf8",
            env: { PATH: dir, SSH_ORIGINAL_COMMAND: "echo pwned" },
          }
        );
        expect(run.stderr).toBe("");
        expect(run.stdout).toBe(
          [
            "-n",
            "-u",
            "root",
            "-H",
            "--",
            "/bin/bash",
            "-c",
            String.raw`cd && c="$(printf %s "$1" | base64 -d && echo .)" && exec timeout -k 2 50 /bin/bash -c -- "${"$"}{c%.}" </dev/null`,
            "p0-ssh-ai",
            encode("id -u"),
          ]
            .map((arg) => `[${arg}]\n`)
            .join("")
        );
      });

      describe("a list of commands", () => {
        const LIST = [
          "echo first",
          `echo "it's" '$HOME'; echo \`id -u\` $(echo sub)`,
          "echo multi\necho line\n\n",
          "exit 7",
        ];

        /** What the gateway sends for a command: its own timeout around it. */
        const gatewayForm = (command: string, limit = 30) =>
          `timeout -k 2 ${limit} "$SHELL" -c -- '${command.replaceAll("'", `'\\''`)}' & p=$!; wait \${p:?} 2>/dev/null; s=$?; kill -s KILL -- -$p 2>/dev/null; exit $s`;

        const asApproved = (command: string) => {
          const home = join(dir, "home");
          mkdirSync(home, { recursive: true });
          return runStraight(command, home);
        };

        it("writes a line of one option that sshd can read, under its length limit", () => {
          const line = optionsFor("bob", ...LIST);
          expect(line).not.toContain("\n");
          expect(line.length).toBeLessThan(8192);
          // Every quote inside command="..." is escaped.
          const inner = line.slice(
            line.indexOf('"') + 1,
            line.lastIndexOf('"')
          );
          expect(inner.replaceAll('\\"', "")).not.toContain('"');
          for (const command of LIST) {
            expect(line).not.toContain(command);
            expect(line).toContain(encode(command));
          }
        });

        describe.each([
          ["a run-as user", "bob"],
          ["no run-as user", ""],
        ])("with %s", (_name, runAs) => {
          const line = () => optionsFor(runAs, ...LIST);

          it.each(LIST)(
            "runs the approved command %j when the agent sends it as it is",
            (command) => {
              const home = join(dir, "home");
              mkdirSync(home);
              const approved = runStraight(command, home);
              const run = signIn(line(), home, command);
              expect(run.stdout).toBe(approved.stdout);
              expect(run.stderr).toBe(approved.stderr);
              expect(run.status).toBe(approved.status);
            }
          );

          it.each(LIST)(
            "runs the approved command %j when the agent sends it in the gateway's timeout",
            (command) => {
              const home = join(dir, "home");
              mkdirSync(home);
              const approved = runStraight(command, home);
              const run = signIn(line(), home, gatewayForm(command));
              expect(run.stdout).toBe(approved.stdout);
              expect(run.stderr).toBe(approved.stderr);
              expect(run.status).toBe(approved.status);
            }
          );

          it.each([
            ["a command that isn't listed", "echo pwned"],
            ["a listed command with another argument", "echo first now"],
            ["a listed command with an argument less", "echo"],
            ["a listed command and a second command", "echo first; echo pwned"],
            ["a listed command with a trailing line break", "echo first\n"],
            ["a listed command in another case", "ECHO first"],
            ["no command", ""],
            ["a base64 of a listed command", encode("echo first")],
          ])("refuses %s, and runs nothing", (_what, original) => {
            const home = join(dir, "home");
            mkdirSync(home);
            for (const sent of [original, gatewayForm(original)]) {
              const run = signIn(line(), home, sent);
              expect(run.status).toBe(126);
              expect(run.stdout).toBe("");
              expect(run.stderr).toBe(
                "p0-ssh-ai: that command is not one P0 approved\n"
              );
            }
          });

          it("refuses a gateway timeout around an unlisted command, and around two", () => {
            const home = join(dir, "home");
            mkdirSync(home);
            for (const sent of [
              gatewayForm("echo pwned"),
              gatewayForm("echo first") + "; echo pwned",
              `echo first' & echo pwned; '`,
              gatewayForm(`echo first' & echo pwned; '`),
            ]) {
              const run = signIn(line(), home, sent);
              expect(run.status).toBe(126);
              expect(run.stdout).not.toContain("pwned");
            }
          });
        });

        it("ignores a different limit in the gateway's timeout, and runs the approved limit", () => {
          const home = join(dir, "home");
          mkdirSync(home);
          const run = signIn(
            optionsFor("", ...LIST),
            home,
            gatewayForm("echo first", 5)
          );
          expect(run.stdout).toBe(asApproved("echo first").stdout);
          expect(run.status).toBe(0);
        });

        it("hands sudo the run-as user and the same wrapper a single command gets", () => {
          writeFileSync(
            join(dir, "sudo"),
            `#!/bin/bash\nprintf '[%s]\\n' "$@"\n`,
            { mode: 0o755 }
          );
          const run = spawnSync(
            "/bin/bash",
            ["-c", commandOf(optionsFor("root", ...LIST))],
            {
              encoding: "utf8",
              env: {
                PATH: `${dir}:/usr/bin:/bin`,
                SSH_ORIGINAL_COMMAND: LIST[3],
              },
            }
          );
          expect(run.stderr).toBe("");
          expect(run.stdout).toBe(
            [
              "-n",
              "-u",
              "root",
              "-H",
              "--",
              "/bin/bash",
              "-c",
              String.raw`cd && c="$(printf %s "$1" | base64 -d && echo .)" && exec timeout -k 2 50 /bin/bash -c -- "${"$"}{c%.}" </dev/null`,
              "p0-ssh-ai",
              encode(LIST[3] as string),
            ]
              .map((arg) => `[${arg}]\n`)
              .join("")
          );
        });
      });

      const USER = "alice-c0123456789ab-ai";
      const KEYS = `home/${USER}/.ssh/authorized_keys`;

      /**
       * Runs `ensure_command_key` with the command user's homes in the temp
       * directory. The stand-ins say what they would do: no test changes
       * this machine's accounts or owners, even as root.
       */
      const ensureCommandKey = (runAs: string, command: string) => {
        mkdirSync(join(dir, "home", USER, ".ssh"), { recursive: true });
        return runFunctions(
          [
            `COMMAND_HOME_BASE=${quoteShellWord(join(dir, "home"))}`,
            "host_keys() { echo 'p0-ssh-ai-host-key: ssh-ed25519 AAAA'; }",
            'ensure_command_user() { echo "would make $1" >&2; }',
            'chown() { echo "would chown $1" >&2; }',
            `id() { case "$*" in '-u root') echo 0 ;; '-g ${USER}') echo 65537 ;; *) return 1 ;; esac; }`,
            `ensure_command_key ${USER} m1 ${quoteShellWord(KEY)} ${encode(command)} ${quoteShellWord(runAs)}`,
          ].join("\n")
        );
      };

      it("writes the command's key line as the only line, for no run-as user", () => {
        mkdirSync(join(dir, "home", USER, ".ssh"), { recursive: true });
        writeFileSync(join(dir, KEYS), `${OTHER_KEY} planted\n`);
        const run = ensureCommandKey("", "echo hi");
        expect(run.stderr).toBe(`would make ${USER}\nwould chown 0:65537\n`);
        expect(run.status).toBe(0);
        expect(run.stdout).toBe(
          `p0-ssh-ai-host-key: ssh-ed25519 AAAA\n${RESULT_LINES.ok}\n`
        );
        expect(read(KEYS)).toBe(
          `${optionsFor("", "echo hi")} ${KEY} p0-ssh-ai:m1\n`
        );
        expect(modeOf(KEYS)).toBe(0o640);
        expect(readdirSync(join(dir, "home", USER, ".ssh"))).toEqual([
          "authorized_keys",
        ]);
      });

      it("writes the key line of a list as the only line", () => {
        const list = ["echo a", "echo b; echo c"];
        mkdirSync(join(dir, "home", USER, ".ssh"), { recursive: true });
        writeFileSync(join(dir, KEYS), `${OTHER_KEY} planted\n`);
        const run = runFunctions(
          [
            `COMMAND_HOME_BASE=${quoteShellWord(join(dir, "home"))}`,
            "host_keys() { echo 'p0-ssh-ai-host-key: ssh-ed25519 AAAA'; }",
            "ensure_command_user() { :; }",
            "chown() { :; }",
            `id() { echo 65537; }`,
            `ensure_command_key ${USER} m1 ${quoteShellWord(KEY)} ${quoteShellWord(list.map(encode).join(","))} ''`,
          ].join("\n")
        );
        expect(run.status).toBe(0);
        expect(read(KEYS)).toBe(
          `${optionsFor("", ...list)} ${KEY} p0-ssh-ai:m1\n`
        );
        expect(read(KEYS).split("\n")).toHaveLength(2);
      });

      it.skipIf(!hasTool("sudo"))(
        "writes the command's key line for root (needs sudo)",
        () => {
          const run = ensureCommandKey("root", "echo hi");
          expect(run.status).toBe(0);
          expect(read(KEYS)).toBe(
            `${optionsFor("root", "echo hi")} ${KEY} p0-ssh-ai:m1\n`
          );
        }
      );

      it.each(["ensure-command-key", "remove-command-user"])(
        "refuses to %s for the agent's own user, as P0's bug",
        (action) => {
          const args =
            action === "ensure-command-key" ? [KEY, encode("echo hi")] : [];
          const run = runScript(action, "alice-ai", "m1", ...args);
          expect(run.status).toBe(P0_BUG_EXIT_CODE);
          expect(run.stderr).toBe("p0-ssh-ai: invalid command user name\n");
        }
      );

      it.each([
        ["isn't base64", "echo hi"],
        ["holds a quote", 'ZWNobw=="'],
        ["ends with a line break", "ZWNobw==\n"],
        ["is longer than 4096 bytes encode to", "A".repeat(5468)],
        ["is empty", ""],
      ])("refuses a command that %s, as P0's bug", (_what, command) => {
        const run = runScript("ensure-command-key", USER, "m1", KEY, command);
        expect(run.status).toBe(P0_BUG_EXIT_CODE);
        expect(run.stderr).toBe("p0-ssh-ai: invalid command\n");
      });

      it.each([
        ["two commands", [encode("echo a"), encode("echo b")].join(",")],
        [
          "20 commands",
          Array.from({ length: 20 }, () => encode("a")).join(","),
        ],
      ])("takes %s", (_what, commands) => {
        const run = runScript("ensure-command-key", USER, "m1", KEY, commands);
        // It gets past the checks of its arguments.
        expect(run.stderr).not.toContain("invalid");
      });

      it.each([
        [
          "21 commands",
          Array.from({ length: 21 }, () => encode("a")).join(","),
        ],
        ["an empty command in the list", `${encode("a")},,${encode("b")}`],
        ["a list that ends with a comma", `${encode("a")},`],
        ["a list with a space", `${encode("a")} ${encode("b")}`],
        [
          "a list longer than a key line holds",
          `${"A".repeat(2600)},${"A".repeat(2600)}`,
        ],
      ])("refuses %s, as P0's bug", (_what, commands) => {
        const run = runScript("ensure-command-key", USER, "m1", KEY, commands);
        expect(run.status).toBe(P0_BUG_EXIT_CODE);
        expect(run.stderr).toBe("p0-ssh-ai: invalid command\n");
      });

      it("takes the longest command the connector sends", () => {
        const run = runScript(
          "ensure-command-key",
          USER,
          "m1",
          KEY,
          encode("x".repeat(4096)),
          "root"
        );
        // It gets past the checks of its arguments.
        expect(run.stderr).not.toContain("invalid");
      });

      it("refuses an ensure-command-key with no command", () => {
        const run = runScript("ensure-command-key", USER, "m1", KEY);
        expect(run.status).toBe(P0_BUG_EXIT_CODE);
        expect(run.lastLine).toBe(RESULT_LINES.failed);
      });
    });

    describe("a command user", () => {
      const USER = "alice-c0123456789ab-ai";
      const home = () => join(dir, "home", USER);
      const OUTSIDE =
        "the command's Linux user name belongs to an account outside P0's user ids. Rename that account on the instance";

      /**
       * Runs bash lines with the command users' homes in the temp directory
       * and stand-ins that say what they would do: no test changes this
       * machine's accounts, owners or files outside the temp directory, even
       * as root. timeout's stand-in drops its own arguments, and fails a
       * userdel when `userdel_fails` is set.
       */
      const runWith = (stubs: string[], call: string) =>
        runFunctions(
          [
            `COMMAND_HOME_BASE=${quoteShellWord(join(dir, "home"))}`,
            'timeout() { shift 3; echo "would run: $*" >&2; [ "$1" != userdel ] || [ -z "${userdel_fails:-}" ]; }',
            'chown() { echo "would chown $*" >&2; }',
            ...stubs,
            call,
          ].join("\n")
        );

      const passwd = (uid: number, userHome = home()) =>
        `getent() { [ "$1" = passwd ] && echo ${quoteShellWord(`${USER}:x:${uid}:${uid}::${userHome}:/bin/bash`)}; }`;

      describe("ensure_command_user", () => {
        it("makes a missing user with no files from /etc/skel, and its home and .ssh as root's", () => {
          const run = runWith(
            [
              "id() { return 1; }",
              'command() { [ "$1" = -v ] || builtin command "$@"; }',
              "next_free_id() { echo 65537; }",
              'ensure_group() { echo "would make group $1 $2" >&2; }',
              passwd(65537),
              'is_root_dir() { [ -d "$1" ]; }',
            ],
            `mkdir -p ${quoteShellWord(join(dir, "home"))}\nensure_command_user ${USER}`
          );
          expect(run.stderr).toBe(
            [
              `would make group ${USER} 65537`,
              `would run: useradd -M -d ${home()} -u 65537 -g 65537 -s /bin/bash ${USER}`,
              `would chown 0:65537 ${home()}`,
              `would chown 0:65537 ${home()}/.ssh`,
              "",
            ].join("\n")
          );
          expect(run.status).toBe(0);
          expect(modeOf(`home/${USER}`)).toBe(0o750);
          expect(modeOf(`home/${USER}/.ssh`)).toBe(0o750);
        });

        it.each([
          ["root's", 0],
          ["a person's", 1000],
          ["just above P0's range", 90001],
        ])("refuses a user whose id is %s, before any change", (_name, uid) => {
          const run = runWith(
            [`id() { echo ${uid}; }`, passwd(uid), "is_root_dir() { :; }"],
            `ensure_command_user ${USER}`
          );
          expect(run.status).toBe(INSTANCE_STATE_EXIT_CODE);
          expect(run.stdout).toBe(failedWith(OUTSIDE));
          expect(existsSync(home())).toBe(false);
        });

        it("refuses a user whose home P0 didn't give it", () => {
          const reason =
            "the command's Linux user has a home directory that P0 didn't give it. Delete that user on the instance, then try again";
          const run = runWith(
            [
              "id() { echo 65537; }",
              passwd(65537, join(dir, "elsewhere")),
              "is_root_dir() { :; }",
            ],
            `ensure_command_user ${USER}`
          );
          expect(run.status).toBe(INSTANCE_STATE_EXIT_CODE);
          expect(run.stdout).toBe(failedWith(reason));
        });

        it("refuses a home that another user owns, which the agent could write in", () => {
          const reason =
            "the home directory of the command's Linux user is not root's alone. Delete that user and its home directory on the instance, then try again";
          mkdirSync(home(), { recursive: true });
          // The temp directory, which the user running the tests owns,
          // passes as /home, and the home itself fails as it is.
          const run = runWith(
            [
              "id() { echo 65537; }",
              passwd(65537),
              `is_root_dir() { [ "$1" != ${quoteShellWord(home())} ]; }`,
            ],
            `ensure_command_user ${USER}`
          );
          expect(run.status).toBe(INSTANCE_STATE_EXIT_CODE);
          expect(run.stdout).toBe(failedWith(reason));
          expect(run.stderr).not.toContain("would chown");
        });
      });

      describe("is_root_dir", () => {
        it.skipIf(isRoot || !hasGnuStat)(
          "takes a directory root owns that no one else can write in, and nothing else",
          () => {
            symlinkSync("/", join(dir, "link"));
            const run = runFunctions(
              [
                "is_root_dir / && echo root",
                `is_root_dir ${quoteShellWord(dir)} || echo mine`,
                `is_root_dir ${quoteShellWord(join(dir, "link"))} || echo link`,
                `is_root_dir ${quoteShellWord(join(dir, "missing"))} || echo missing`,
              ].join("\n")
            );
            expect(run.stdout).toBe(
              `root\nmine\nlink\nmissing\n${RESULT_LINES.ok}\n`
            );
          }
        );
      });

      describe("remove_command_user", () => {
        const removeWith = (stubs: string[]) =>
          runWith(
            [
              'edit_sudoers() { echo "would edit sudoers: $*" >&2; }',
              'is_root_dir() { [ -d "$1" ]; }',
              ...stubs,
            ],
            `remove_command_user ${USER} m1`
          );

        it("takes the sudo entry, key line, processes, account, group and home away, in that order", () => {
          mkdirSync(join(home(), ".ssh"), { recursive: true });
          writeFileSync(join(home(), ".ssh", "authorized_keys"), "line\n");
          const run = removeWith([
            `id() { case "$1" in -u) echo 65537 ;; -g) echo 65537 ;; esac; }`,
            `getent() { [ "$1" = group ] && echo ${USER}:x:65537:; [ "$1" = passwd ] && echo ${quoteShellWord(`${USER}:x:65537:65537::${home()}:/bin/bash`)}; return 0; }`,
            'rm() { [ "$1" = -f ] && command rm "$@"; [ "$1" = -rf ] && echo "would remove $3" >&2; return 0; }',
          ]);
          expect(run.status).toBe(0);
          const lines = run.stderr.split("\n");
          expect(lines[0]).toBe("would edit sudoers: remove m1");
          expect(lines[1]).toMatch(
            /^would run: setpriv --reuid=65537 --regid=65537 --clear-groups \S+ --noprofile --norc -c kill -KILL -1$/
          );
          expect(lines.slice(2)).toEqual([
            `would run: userdel ${USER}`,
            `would run: groupdel ${USER}`,
            `would remove ${home()}`,
            "",
          ]);
          expect(existsSync(join(home(), ".ssh", "authorized_keys"))).toBe(
            false
          );
        });

        it("skips what is already gone, so a revoke can run again", () => {
          const run = removeWith([
            "id() { return 1; }",
            "getent() { return 2; }",
          ]);
          expect(run.stderr).toBe("would edit sudoers: remove m1\n");
          expect(run.status).toBe(0);
        });

        it("fails with a retry's code when userdel keeps finding a process", () => {
          mkdirSync(home(), { recursive: true });
          const run = removeWith([
            "userdel_fails=1",
            `id() { echo 65537; }`,
            passwd(65537),
          ]);
          const reason = "could not delete the command's Linux user";
          expect(run.status).toBe(TRY_AGAIN_EXIT_CODE);
          expect(run.stdout).toBe(failedWith(reason));
          expect(run.stderr.match(/would run: userdel/g)).toHaveLength(3);
        });

        it("refuses a user whose home P0 didn't give it, such as an agent's own user, and leaves it be", () => {
          mkdirSync(home(), { recursive: true });
          const run = removeWith([
            "id() { echo 65537; }",
            passwd(65537),
            `is_root_dir() { [ "$1" != ${quoteShellWord(home())} ]; }`,
          ]);
          expect(run.status).toBe(INSTANCE_STATE_EXIT_CODE);
          expect(run.stdout).toBe(
            failedWith(
              "the command's Linux user has a home directory that P0 didn't give it, so P0 left it. Delete that user on the instance, then try again"
            )
          );
          expect(run.stderr).not.toContain("would run");
        });

        it("refuses a user outside P0's ids, and leaves it be", () => {
          const run = removeWith(["id() { echo 1000; }"]);
          expect(run.status).toBe(INSTANCE_STATE_EXIT_CODE);
          expect(run.stdout).toBe(failedWith(OUTSIDE));
          expect(run.stderr).not.toContain("would run");
        });
      });
    });

    describe("a user that already has the agent's name", () => {
      const REASON =
        "the agent's Linux user name belongs to an account outside P0's user ids. Ask your P0 admin to rename the agent, or rename that account on the instance";

      /**
       * Runs `ensure_user` for alice-ai, which exists with this id. Every
       * command that changes an account runs under timeout, so its stand-in
       * says what it would run: no test changes this machine's accounts,
       * even as root, and any change shows on stderr.
       */
      const ensureExisting = (uid: number) =>
        runFunctions(
          [
            `id() { [ "$*" = '-u alice-ai' ] && echo ${uid}; }`,
            'timeout() { echo "would run: $*" >&2; }',
            "ensure_user alice-ai",
          ].join("\n")
        );

      it.each([
        ["root's", 0],
        ["a person's", 1000],
        ["just below P0's range", 65535],
        ["just above P0's range", 90001],
      ])(
        "is refused with the instance's code, before any change, when its id is %s (%i)",
        (_name, uid) => {
          const run = ensureExisting(uid);
          expect(run.status).toBe(INSTANCE_STATE_EXIT_CODE);
          expect(run.stderr).toBe(`p0-ssh-ai: ${REASON}\n`);
          expect(run.stdout).toBe(failedWith(REASON));
        }
      );

      it.each([65536, 90000])(
        "is used as it is when its id is %i, an end of P0's range",
        (uid) => {
          const run = ensureExisting(uid);
          expect(run.stderr).toBe("");
          expect(run.status).toBe(0);
          expect(run.stdout).toBe(`${RESULT_LINES.ok}\n`);
        }
      );

      // The user has a home, so a check that came after the key edit would
      // let setpriv run under timeout, and its stand-in would say so.
      it("stops ensure-key before the key edit when its id is outside P0's range", () => {
        const home = join(dir, "alice-ai");
        mkdirSync(home);
        const entry = `alice-ai:x:1500:1500::${home}:/bin/bash`;
        const run = runFunctions(
          [
            "host_keys() { echo 'p0-ssh-ai-host-key: ssh-ed25519 AAAA'; }",
            `id() { [ "$*" = '-u alice-ai' ] && echo 1500; }`,
            `getent() { echo ${quoteShellWord(entry)}; }`,
            'timeout() { echo "would run: $*" >&2; }',
            `ensure_key alice-ai m1 ${quoteShellWord(KEY)} ''`,
          ].join("\n")
        );
        expect(run.status).toBe(INSTANCE_STATE_EXIT_CODE);
        expect(run.stderr).toBe(`p0-ssh-ai: ${REASON}\n`);
        expect(run.stdout).toBe(failedWith(REASON));
      });
    });

    describe("a group that already has the agent's name, and no user", () => {
      const REASON =
        "the agent's Linux user name is taken by a group outside P0's group ids. Ask your P0 admin to rename the agent, or rename that group on the instance";

      /**
       * Runs `ensure_group` for alice-ai, whose group exists with this id and
       * a member, with 65537 as the new user's id. Every command that changes
       * a group runs under timeout, so its stand-in says what it would run,
       * less timeout's own arguments: no test changes this machine's groups,
       * even as root.
       */
      const ensureGroup = (gid: number) =>
        runFunctions(
          [
            `getent() { [ "$*" = 'group alice-ai' ] && echo 'alice-ai:x:${gid}:bob'; }`,
            'timeout() { shift 3; echo "would run: $*" >&2; }',
            "ensure_group alice-ai 65537",
          ].join("\n")
        );

      it.each([
        ["root's", 0],
        ["a person's", 1000],
        ["just below P0's range", 65535],
        ["just above P0's range", 90001],
      ])(
        "is refused with the instance's code, before any change, when its id is %s (%i)",
        (_name, gid) => {
          const run = ensureGroup(gid);
          expect(run.status).toBe(INSTANCE_STATE_EXIT_CODE);
          expect(run.stderr).toBe(`p0-ssh-ai: ${REASON}\n`);
          expect(run.stdout).toBe(failedWith(REASON));
        }
      );

      it.each([65536, 90000])(
        "is deleted and made again with the new user's id when its id is %i, an end of P0's range",
        (gid) => {
          const run = ensureGroup(gid);
          expect(run.stderr).toBe(
            "would run: groupdel alice-ai\nwould run: groupadd -g 65537 alice-ai\n"
          );
          expect(run.status).toBe(0);
          expect(run.stdout).toBe(`${RESULT_LINES.ok}\n`);
        }
      );
    });

    it("fails with the instance's code when it can't open the lock file", () => {
      const lock = join(dir, "missing", "lock");
      const run = runFunctions(
        [`LOCK_FILE=${quoteShellWord(lock)}`, "take_lock"].join("\n")
      );
      const reason = `could not open ${lock}`;
      expect(run.status).toBe(INSTANCE_STATE_EXIT_CODE);
      expect(run.stderr).toContain(`p0-ssh-ai: ${reason}\n`);
      expect(run.stdout).toBe(failedWith(reason));
    });

    describe.skipIf(!hasFlock)("the lock (needs flock)", () => {
      it("is taken when no other change holds it", () => {
        const run = runFunctions("take_lock");
        expect(run.stderr).toBe("");
        expect(run.status).toBe(0);
        expect(modeOf("lock")).toBe(0o600);
      });

      it("ends the run with its own exit code when another change holds it", () => {
        const run = runFunctions(
          [
            // Another change, which holds the lock for longer than the wait.
            // It gets none of the test's output, so the test needn't wait
            // for it to end.
            '( flock -x 8; : >"$LOCK_FILE.held"; sleep 4 ) 8>"$LOCK_FILE" </dev/null >/dev/null 2>&1 3>&- &',
            'while [ ! -e "$LOCK_FILE.held" ]; do sleep 0.1; done',
            "LOCK_WAIT_SECONDS=2",
            "take_lock",
          ].join("\n")
        );
        expect(run.status).toBe(TRY_AGAIN_EXIT_CODE);
        expect(run.stderr).toBe(
          "p0-ssh-ai: another P0 change held the instance for 2 seconds. Try again.\n"
        );
        expect(run.lastLine).toBe(RESULT_LINES.failed);
      });
    });

    describe.skipIf(!hasTimeout)("the time limit (needs timeout)", () => {
      it.each([
        ["runs too long", "sleep 10"],
        ["stops itself, as the agent can stop the key edit", "kill -STOP $$"],
        ["ignores TERM", 'trap "" TERM; sleep 10'],
      ])("ends a command that %s, and says which", (_name, command) => {
        const run = runFunctions(
          `run_with_timeout 1 'the test command' bash -c ${quoteShellWord(command)}`
        );
        expect(run.status).toBe(TRY_AGAIN_EXIT_CODE);
        // After KILL, bash also reports the killed timeout on a line before.
        expect(run.stderr).toMatch(
          /(^|\n)p0-ssh-ai: the test command took longer than 1 seconds\n$/
        );
        expect(run.lastLine).toBe(RESULT_LINES.failed);
      });

      it("gives the command the script's stderr and none of its other files", () => {
        const check = [
          'for fd in 3 9; do [ ! -e "/proc/$$/fd/$fd" ] || exit 1; done',
          '[ "$(readlink "/proc/$$/fd/0")" = /dev/null ] || exit 1',
          '[ "$(readlink "/proc/$$/fd/1")" = /dev/null ] || exit 1',
          "echo 'only stderr' >&2",
        ].join("\n");
        const run = runFunctions(
          [
            'exec 9>"$LOCK_FILE"',
            `run_with_timeout 5 'the test command' bash -c ${quoteShellWord(check)}`,
          ].join("\n")
        );
        expect(run.stderr).toBe("only stderr\n");
        expect(run.status).toBe(0);
        expect(run.lastLine).toBe(RESULT_LINES.ok);
      });
    });
  }
);
