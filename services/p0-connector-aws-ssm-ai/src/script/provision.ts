import { ConnectorError, throwAssertNever } from "@p0security/connector-core";
import { createHash } from "node:crypto";

import type { CommandTag } from "../ssm/run-script.ts";

/** How many hex digits of a hash name a `set-run-as` command's users. */
const RUN_AS_HASH_LENGTH = 12;

// The script checks its arguments with these same patterns, in bash's
// `[[ =~ ]]`. Each one uses only what bash's extended regular expressions
// and JavaScript's agree on: literal characters, ASCII ranges in brackets
// (the script sets LC_ALL=C), counted repeats, and `^` and `$` once each.
// Neither side lets `$` match before a trailing line break: JavaScript
// because the patterns carry no `m` flag, and bash because it compiles
// them without REG_NEWLINE. A test runs the script with such an argument.

/**
 * The agent's Linux user: `^[a-z][a-z0-9_-]*-ai$`, and at most 32
 * characters, which is Linux's limit. The script acts on no user outside
 * this namespace.
 */
const USER_SOURCE = "^[a-z][a-z0-9_-]{0,28}-ai$";

/**
 * A marker names one holder group. Two groups can share one Linux user, and
 * the marker on a line says which group the line belongs to.
 */
const MARKER_SOURCE = "^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$";

/**
 * One ed25519 public key with no options and no comment. The key's first
 * 25 characters encode its type and length, so they never change.
 */
const PUBLIC_KEY_SOURCE =
  "^ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI[A-Za-z0-9+/]{43}$";

export const USER_PATTERN = new RegExp(USER_SOURCE);
export const MARKER_PATTERN = new RegExp(MARKER_SOURCE);
export const PUBLIC_KEY_PATTERN = new RegExp(PUBLIC_KEY_SOURCE);

/**
 * A run-as user: `root`, or the name of another Linux account on the
 * instance, of at most 32 characters. The script checks the account itself.
 */
const RUN_AS_SOURCE = "^[a-z_][a-z0-9_-]{0,31}$";

export const RUN_AS_PATTERN = new RegExp(RUN_AS_SOURCE);

/**
 * A command grant's own Linux user: at most 15 characters of the agent's
 * user, then `-c`, 12 hex digits of the marker and `-ai`. It is also a name
 * in the agent's namespace, and fits Linux's 32.
 */
const COMMAND_USER_SOURCE = "^[a-z][a-z0-9_-]{0,14}-c[0-9a-f]{12}-ai$";

export const COMMAND_USER_PATTERN = new RegExp(COMMAND_USER_SOURCE);

/**
 * The seconds an approved command may run, the gateway's limit for one
 * call. The gateway's own time limit rides in the command the agent sends,
 * which a command key never runs.
 */
const COMMAND_TIME_LIMIT_SECONDS = 50;

/** The most bytes of UTF-8 an approved command can take. */
export const COMMAND_MAX_BYTES = 4096;

/**
 * The most approved commands one key can choose from. A list longer than
 * this is a mistake, and a key line's size ends it sooner.
 */
export const COMMANDS_MAX_COUNT = 20;

/**
 * An approved command as the script takes it: its UTF-8 in base64, which
 * can't hold a quote, a `$` or a line break, so it can't break out of the
 * key line or the shell. bash can't count repeats that high, so the script
 * checks the length on its own. A grant of several takes them with a comma
 * between each two.
 */
const ENCODED_COMMANDS_SOURCE = `^[A-Za-z0-9+/]+={0,2}(,[A-Za-z0-9+/]+={0,2}){0,${COMMANDS_MAX_COUNT - 1}}$`;
const ENCODED_COMMAND_MAX_LENGTH = Math.ceil(COMMAND_MAX_BYTES / 3) * 4;

const ENCODED_COMMANDS_PATTERN = new RegExp(ENCODED_COMMANDS_SOURCE);

/**
 * The most characters the base64 of a list of two or more commands can
 * hold, with the commas between them. sshd skips any key line longer than
 * 8192 bytes without a word, and the key line of a list holds, besides the
 * commands, the chooser, the wrapper and the key itself. A list of one
 * keeps the line of a single command, and the limit of one command.
 */
export const COMMANDS_MAX_ENCODED_LENGTH = 5000;

/**
 * Whether the connector can pin a key to this command so that it runs
 * byte for byte as approved: 1 to 4096 bytes of UTF-8, with no NUL, which
 * no shell argument can hold. A string with half a surrogate pair has no
 * UTF-8 of its own, so it doesn't survive the trip back.
 */
export const isPinnableCommand = (command: string) => {
  const bytes = Buffer.from(command, "utf8");
  return (
    bytes.length > 0 &&
    bytes.length <= COMMAND_MAX_BYTES &&
    !command.includes("\0") &&
    bytes.toString("utf8") === command
  );
};

/** The script prints each of the instance's SSH host public keys after this. */
export const HOST_KEY_PREFIX = "p0-ssh-ai-host-key: ";

/** A host key as the script prints it: its type, then its base64. */
const HOST_KEY_PATTERN = /^[a-z0-9@.-]+ [A-Za-z0-9+/]+={0,2}$/;

/**
 * The instance's SSH host public keys, each as `<type> <key>`, from what
 * `ensure-key` printed. Its error names the request the run belongs to.
 */
export const hostKeysOf = (stdout: string, requestId: string) => {
  const keys = stdout
    .split("\n")
    .filter((line) => line.startsWith(HOST_KEY_PREFIX))
    .map((line) => line.slice(HOST_KEY_PREFIX.length));
  if (keys.length === 0 || !keys.every((key) => HOST_KEY_PATTERN.test(key))) {
    throw new ConnectorError({
      // The host key files are the instance's, not P0's, so the requester
      // reads this message as it is, and P0 records no bug of its own.
      type: "dependency_violation",
      message:
        "The instance returned no SSH host keys P0 can read. Check the host keys in /etc/ssh/ssh_host_*_key.pub on the instance.",
      payload: { nHostKeys: keys.length, requestId },
    });
  }
  return keys;
};

/**
 * The script prints its reason for a failure after this, on stdout, just
 * before the failed result line. Only root can write to the script's
 * stdout, and the agent can write anything to its stderr. So a reason that
 * P0 shows the requester comes from this line, never from stderr.
 */
export const REASON_PREFIX = "p0-ssh-ai-reason: ";

/**
 * The reason a failed run gave on its reason line, or `undefined` when it
 * gave none. The last such line counts, because the script prints its
 * reason just before the result line.
 */
export const reasonOf = (stdout: string) => {
  const reason = stdout
    .split("\n")
    .filter((line) => line.startsWith(REASON_PREFIX))
    .at(-1)
    ?.slice(REASON_PREFIX.length)
    .trim();
  return reason || undefined;
};

/**
 * The last line the script prints, whatever happens. A caller that can't
 * read an exit code reads this.
 */
export const RESULT_LINES = {
  ok: "p0-ssh-ai-result: ok",
  failed: "p0-ssh-ai-result: failed",
} as const;

/**
 * The script's exit code when P0 called it wrong: an argument it refuses, an
 * unknown action, or a run that isn't root. That is P0's own bug.
 */
export const P0_BUG_EXIT_CODE = 1;

/**
 * The script's exit code when the instance's own state stops the action: a
 * missing tool, a user or group with the agent's name whose id is outside
 * P0's range, no free user id, an unusable home or `.ssh`, no SSH host keys,
 * a run-as user it refuses, a sudoers file that visudo refuses or it can't
 * write or replace, or a lock it can't take. It is sysexits' EX_UNAVAILABLE.
 * A person with access to the instance can fix it.
 */
export const INSTANCE_STATE_EXIT_CODE = 69;

/**
 * The script's exit code when a retry can work: another P0 change held the
 * instance's lock for the whole wait, or a command ran out of time. It is
 * sysexits' EX_TEMPFAIL.
 */
export const TRY_AGAIN_EXIT_CODE = 75;

const SHEBANG = "#!/bin/bash";

/**
 * What runs one approved command, given as the wrapper's argument in base64:
 * no login shell, the time limit, and nothing on stdin. The key line of a
 * single command holds the same text, quoted for sshd.
 */
export const COMMAND_WRAPPER = [
  'cd && c="$(printf %s "$1" | base64 -d && echo .)" && exec timeout -k 2',
  String(COMMAND_TIME_LIMIT_SECONDS),
  '/bin/bash -c -- "${c%.}" </dev/null',
].join(" ");

/**
 * What a key line of two or more approved commands runs first, as a shell
 * program of one line with no single quote and no backslash but printf's
 * octal escapes, so that it fits in single quotes in the key line. Its
 * arguments are what the agent sent, the run-as user or an empty word, the
 * wrapper that runs one command, and the approved commands in base64.
 *
 * It runs as the command user, which holds nothing of the agent's, and
 * never runs anything the agent sent. It decodes each approved command and
 * compares it, byte for byte, with the command the agent sent, as sent or
 * as the gateway wraps it (`timeout -k 2 <n> "$SHELL" -c -- '<command>' ...`).
 * On a match it runs the wrapper on that approved command, as a single
 * command's key line does. Anything else it refuses with 126, so a wrapper
 * it fails to read only costs the agent a refusal.
 */
export const COMMAND_CHOOSER = [
  "o=$1; r=$2; w=$3; shift 3;",
  "q=$(printf \\\\047); d=$(printf \\\\042); v=$(printf \\\\044); bs=$(printf \\\\134);",
  'u=$o; pre="timeout -k 2 "; t=${o#"$pre"};',
  'if [ "$t" != "$o" ]; then n=${t%% *};',
  'case $n in ""|*[!0-9]*) ;; *)',
  'a="$n $d${v}SHELL$d -c -- $q";',
  'z="$q & p=${v}!; wait ${v}{p:?} 2>/dev/null; s=${v}?; kill -s KILL -- -${v}p 2>/dev/null; exit ${v}s";',
  'x=${t#"$a"};',
  'if [ "$x" != "$t" ] && [ "${x%"$z"}" != "$x" ]; then x=${x%"$z"}; u=${x//"$q$bs$q$q"/"$q"}; fi ;;',
  "esac; fi;",
  'm=; for b; do c=$(printf %s "$b" | base64 -d && echo .); c=${c%.};',
  'if [ "$c" = "$o" ] || [ "$c" = "$u" ]; then m=$b; break; fi; done;',
  '[ -n "$m" ] || { echo "p0-ssh-ai: that command is not one P0 approved" >&2; exit 126; };',
  'if [ -n "$r" ]; then exec sudo -n -u "$r" -H -- /bin/bash -c "$w" p0-ssh-ai "$m"; fi;',
  'exec /bin/bash -c "$w" p0-ssh-ai "$m"',
].join(" ");

// `String.raw` keeps every backslash for bash. JavaScript still reads `${`,
// so the script uses no bash expansion of that form.
const BODY = String.raw`# P0 SSH (AI): prepares a Linux user for an agent. It takes everything as
# arguments and calls no cloud API, so any transport that runs bash as root
# can run it.
#
#   ensure-key <user> <marker> <public key> [<run-as user>]
#   ensure-command-key <command user> <marker> <public key> <commands> [<run-as user>]
#   set-run-as <user> <marker> [<run-as user>...]
#   remove-key <user> <marker>
#   remove-command-user <command user> <marker>
#
# A marker names one holder group. An action only touches what carries its
# own marker, and running it again changes nothing.
#
# The sudoers file, its entry format, the lock and the way the script
# creates a new user are those of P0's SSH integration (the SSM document
# P0ProvisionUserAccess), which can manage the same instance.
set -euo pipefail
# [a-z] must mean ASCII, whatever the instance's locale is.
export LC_ALL=C
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
umask 077

TAG_PREFIX='p0-ssh-ai:'
SUDOERS_FILE='/etc/sudoers-p0'
SUDOERS_MAIN='/etc/sudoers'
SUDOERS_INCLUDE='#include sudoers-p0'
LOCK_DIR='/run/p0'
LOCK_FILE='/run/p0/p0-operations.lock'
# Where a command user's home goes. Root owns it.
COMMAND_HOME_BASE='/home'
MIN_ID=65536
MAX_ID=90000
# SSM's execution timeout kills the script at 30 seconds, but only the
# script's own process group, and the kill releases the lock. timeout runs
# each command in a group of its own, so every command gets at most what is
# left of this budget, and timeout's KILL, a second after its TERM, still
# comes before SSM's. No command then runs on without the lock. The
# connector never cancels the command, which would kill the script earlier.
RUN_BUDGET_SECONDS=28
LOCK_WAIT_SECONDS=10
# The key edit runs as the agent's user, so the agent can stop it while
# this script holds the lock. On a healthy instance it takes a moment.
KEY_EDIT_SECONDS=5
# The sudoers draft while one exists, so the exit trap can remove it.
sudoers_draft=''
# The same for a command user's authorized_keys.
keys_draft=''

# Each kind of failure has its own exit code, so the connector can tell
# P0's own bug from the instance's state and from a run a retry can fix. A
# reason never holds an argument, because reasons end up in logs and in
# what P0 shows the requester. The reason goes to stderr, for the run's
# output, and to the script's own stdout, which the agent can't write to.
fail_with() {
  echo "p0-ssh-ai: $2" >&2
  echo '${REASON_PREFIX}'"$2" >&3
  exit "$1"
}

fail() {
  fail_with ${P0_BUG_EXIT_CODE} "$1"
}

fail_instance() {
  fail_with ${INSTANCE_STATE_EXIT_CODE} "$1"
}

fail_try_again() {
  fail_with ${TRY_AGAIN_EXIT_CODE} "$1"
}

# A failure's reason and the result line go to the script's own stdout,
# even when the script stops inside a command whose output the script
# redirects. Only root's processes hold fd 3, and the key edit, which runs
# as the agent's user, doesn't get it.
exec 3>&1
report() {
  local code="$?"
  # A run that stops partway leaves no draft in /etc.
  if [ -n "$sudoers_draft" ]; then
    rm -f "$sudoers_draft"
  fi
  if [ -n "$keys_draft" ]; then
    rm -f "$keys_draft"
  fi
  if [ "$code" -eq 0 ]; then
    echo '${RESULT_LINES.ok}' >&3
  else
    echo '${RESULT_LINES.failed}' >&3
  fi
}
trap report EXIT
# On TERM, bash runs the exit trap with the last command's status, which can
# be 0. So the script exits with TERM's own code, and the result line says
# failed.
trap 'exit 143' TERM

check() {
  [[ "$3" =~ $2 ]] || fail "invalid $1"
}

# The seconds a wait may take: the number asked for, or what is left of the
# run's budget when that is less. SECONDS counts whole seconds since the
# script started and can be up to one behind, so one more counts as spent.
seconds_for() {
  local left=$((RUN_BUDGET_SECONDS - 1 - SECONDS))
  if [ "$1" -lt "$left" ]; then
    echo "$1"
  else
    echo "$left"
  fi
}

# Runs a command under a time limit, so nothing the script waits for can
# keep the lock until SSM stops the script, or run on after it. The agent
# can stop its own processes, and only KILL is sure to end a stopped one,
# so KILL follows TERM a second later. The command gets the script's stderr
# and none of its other open files.
run_with_timeout() {
  local seconds what="$2" code=0
  seconds="$(seconds_for "$1")"
  shift 2
  [ "$seconds" -gt 0 ] || fail_try_again "no time was left for $what"
  timeout -k 1 "$seconds" "$@" </dev/null >/dev/null 3>&- 9>&- || code="$?"
  # timeout exits 124 when TERM ended the command, and 137 when KILL did.
  if [ "$code" -eq 124 ] || [ "$code" -eq 137 ]; then
    fail_try_again "$what took longer than $seconds seconds"
  fi
  return "$code"
}

# A user or group command can wait seconds for SSSD's cache flush, and the
# agent can't stop it, so it gets all that is left of the budget.
run_account_command() {
  run_with_timeout "$RUN_BUDGET_SECONDS" 'a user or group command' "$@"
}

# The next id that is free as a user id and as a group id, because the
# user's own group gets the same id.
next_free_id() {
  local id="$MIN_ID"
  while getent passwd "$id" >/dev/null 2>&1 || getent group "$id" >/dev/null 2>&1; do
    id=$((id + 1))
    [ "$id" -le "$MAX_ID" ] || fail_instance "no user id from $MIN_ID to $MAX_ID is free"
  done
  echo "$id"
}

ensure_group() {
  local name="$1" id="$2" existing
  existing="$(getent group "$name" | cut -d: -f3 || true)"
  if [ "$existing" = "$id" ]; then
    return 0
  fi
  if [ -n "$existing" ]; then
    # A group in P0's id range counts as what is left of a user P0 made, so
    # the script deletes it, which fails while it is still an account's
    # primary group. A group outside the range is someone else's: deleting
    # it and making it again for the agent would move every rule that names
    # it, such as a %group line in sudoers, from its members to the agent.
    # The reason gives no ids, because moving the group's id into the range
    # would do just that.
    [ "$existing" -ge "$MIN_ID" ] && [ "$existing" -le "$MAX_ID" ] ||
      fail_instance "the agent's Linux user name is taken by a group outside P0's group ids. Ask your P0 admin to rename the agent, or rename that group on the instance"
    run_account_command groupdel "$name" ||
      fail_instance "could not delete the existing group named after the agent's Linux user"
  fi
  run_account_command groupadd -g "$id" "$name" ||
    fail_instance "could not create the group for the agent's Linux user"
}

create_user() {
  local name="$1" id="$2"
  run_account_command useradd -m -u "$id" -g "$id" -s /bin/bash "$name" ||
    fail_instance "could not create the agent's Linux user"
}

ensure_user() {
  local uid new_id tool
  if uid="$(id -u "$1" 2>/dev/null)"; then
    # P0 makes its users in this id range, here and in the SSH integration,
    # so a user in it counts as P0's, whoever made it. A user outside it is
    # someone else's account: the agent would get its groups and files, and
    # a sudo grant would give root to everyone else who can log in as it.
    # The reason gives no ids, because moving the account's id into the
    # range would hand the account to the agent.
    [ "$uid" -ge "$MIN_ID" ] && [ "$uid" -le "$MAX_ID" ] ||
      fail_instance "the agent's Linux user name belongs to an account outside P0's user ids. Ask your P0 admin to rename the agent, or rename that account on the instance"
    return 0
  fi
  # Checked before the script changes any account, sudoers file or home, so
  # a missing tool can't leave a group with no user.
  for tool in groupadd groupdel useradd; do
    command -v "$tool" >/dev/null 2>&1 || fail_instance "$tool is not installed"
  done
  new_id="$(next_free_id)"
  ensure_group "$1" "$new_id"
  create_user "$1" "$new_id"
}

# The user's home directory, or nothing when the user has none.
home_of() {
  local home
  home="$(getent passwd "$1" | cut -d: -f6 || true)"
  if [ -d "$home" ]; then
    echo "$home"
  fi
}

# useradd writes /etc/passwd before it makes the home, so a useradd that
# stops in between leaves a user with no home, which every later grant
# would fail on. This makes that home as useradd -m does. It acts only on
# a user in P0's id range, and only in a directory that root alone can
# write in, so nothing can swap the new home for a link while root fills
# it.
add_missing_home() {
  local uid gid home parent owner mode
  IFS=: read -r _ _ uid gid _ home _ <<<"$(getent passwd "$1")"
  [ "$uid" -ge "$MIN_ID" ] && [ "$uid" -le "$MAX_ID" ] || return 0
  case "$home" in
    /?*) ;;
    *) return 0 ;;
  esac
  if [ -e "$home" ] || [ -L "$home" ]; then
    return 0
  fi
  parent="$(dirname "$home")"
  if [ ! -d "$parent" ] || [ -L "$parent" ]; then
    return 0
  fi
  read -r owner mode <<<"$(stat -c '%u %a' "$parent")"
  if [ "$owner" != 0 ] || [ "$((8#$mode & 8#22))" -ne 0 ]; then
    return 0
  fi
  mkdir -m 0700 "$home" ||
    fail_instance "could not make the home directory of the agent's Linux user"
  if [ -d /etc/skel ]; then
    cp -a /etc/skel/. "$home" ||
      fail_instance "could not make the home directory of the agent's Linux user"
  fi
  # The copy gives the home the mode of /etc/skel, so the mode comes last.
  chown -R "$uid:$gid" "$home" && chmod 0700 "$home" ||
    fail_instance "could not make the home directory of the agent's Linux user"
}

# Runs one function of this script as the agent's user, not as root. The
# agent owns its home directory, so a link it plants there could point a
# write by root at any file on the instance.
#
# The child gets this script's stderr and none of its other open files. The
# agent can open the child's files through /proc, as it can those of any of
# its own processes, but not this script's, which runs as root. So it can't
# reopen the lock and hold it, which would stop every P0 change on the
# instance, or write to this script's stdout, which the connector reads the
# host keys and the reason from. It can write to stderr, and go on writing
# after this script's last line. So the child's own reason goes only to
# stderr, and a failed child gets a reason from this script.
as_user() {
  local user="$1" fn="$2"
  shift 2
  run_with_timeout "$KEY_EDIT_SECONDS" 'the edit of authorized_keys' \
    setpriv --reuid="$(id -u "$user")" --regid="$(id -g "$user")" --clear-groups \
    "$BASH" --noprofile --norc -c "$(declare -f fail_edit "$fn"); $fn \"\$@\"" p0-ssh-ai "$@" ||
    fail_instance "could not edit authorized_keys in the home directory of the agent's Linux user"
}

# A failure in the child, which has no stdout to give a reason on. as_user
# gives the script's own.
fail_edit() {
  echo "p0-ssh-ai: $1" >&2
  exit 1
}

# Runs as the agent's user. Puts the line in authorized_keys in place of
# the marker's old line, or only removes the old line when the line is
# empty.
edit_keys() {
  set -euo pipefail
  umask 077
  local home="$1" tag=" $2" line="$3" dir file
  dir="$home/.ssh"
  file="$dir/authorized_keys"
  # The agent owns these, and can take its own access away to keep a key
  # line in place. An owner can always give itself access back. On anything
  # the agent doesn't own the chmod fails, and the checks then refuse it:
  # "cannot look" must never read as "not there".
  chmod u+rwx "$home" 2>/dev/null || true
  [ -x "$home" ] || fail_edit 'cannot enter the home directory of the user'
  if [ -e "$dir" ] || [ -L "$dir" ]; then
    chmod u+rwx "$dir" 2>/dev/null || true
    if [ ! -d "$dir" ] || [ ! -r "$dir" ] || [ ! -w "$dir" ] || [ ! -x "$dir" ]; then
      fail_edit 'cannot use the .ssh directory'
    fi
  fi
  if [ -e "$file" ] || [ -L "$file" ]; then
    chmod u+rw "$file" 2>/dev/null || true
    if [ ! -f "$file" ] || [ ! -r "$file" ]; then
      fail_edit 'cannot read authorized_keys'
    fi
    if [ -n "$line" ] && grep -qxF -- "$line" "$file"; then
      return 0
    fi
  elif [ -z "$line" ]; then
    return 0
  fi
  mkdir -p "$dir"
  # Not local, so the trap can still read it when this shell exits.
  draft="$(mktemp "$dir/authorized_keys.XXXXXX")"
  trap 'rm -f "$draft"' EXIT
  if [ -f "$file" ]; then
    awk -v tag="$tag" '{
      n = length($0) - length(tag)
      if (n < 0 || substr($0, n + 1) != tag) print
    }' "$file" >"$draft"
  fi
  if [ -n "$line" ]; then
    printf '%s\n' "$line" >>"$draft"
  fi
  mv -f "$draft" "$file"
}

# An entry in the sudoers file is two lines, in the SSH integration's
# format, with the marker where that integration writes a request id:
#
#   # RequestID: p0-ssh-ai:<marker> | GrantedAt: <unix time>
#   <user> ALL=(<run-as users>) NOPASSWD: ALL
#
# Entries from before run-as name (ALL) instead, and read the same way.
#
# That integration's cleanup deletes every line of the file that is not
# part of such a pair. This script writes no RevokedAt line, because P0
# grants a marker again and again and that line would refuse the next
# grant.
sudoers_head() {
  echo "# RequestID: $TAG_PREFIX$1 | GrantedAt: "
}

# awk: whether a line is the first line of the entry that starts with head.
IS_HEAD='function is_head(s) {
  return index(s, head) == 1 && substr(s, length(head) + 1) ~ /^[0-9]+$/
}'

sudoers_has_head() {
  awk -v head="$1" "$IS_HEAD"'
    is_head($0) { found = 1 }
    END { exit !found }
  ' "$SUDOERS_FILE"
}

# Whether the entry is in the file with this second line.
sudoers_has_entry() {
  awk -v head="$1" -v line="$2" "$IS_HEAD"'
    after && $0 == line { found = 1 }
    { after = is_head($0) }
    END { exit !found }
  ' "$SUDOERS_FILE"
}

# The run-as users that the entry names now, one per line. An entry from
# before run-as users names ALL.
sudoers_run_as_of() {
  [ -f "$SUDOERS_FILE" ] || return 0
  awk -v head="$1" "$IS_HEAD"'
    after && match($0, / ALL=\([^)]*\) /) {
      n = split(substr($0, RSTART + 6, RLENGTH - 8), users, ", ")
      for (i = 1; i <= n; i++) print users[i]
    }
    { after = is_head($0) }
  ' "$SUDOERS_FILE"
}

# The file without the entry. The line after the first one goes too, unless
# it is a comment, which would be another entry's first line.
sudoers_without() {
  awk -v head="$1" "$IS_HEAD"'
    skip { skip = 0; if (substr($0, 1, 1) != "#") next }
    is_head($0) { skip = 1; next }
    { print }
  ' "$SUDOERS_FILE"
}

# The include line counts only as a whole line of the main sudoers file, so
# a commented-out one doesn't. Added to a file with no line break at its
# end, it would join the last line and break sudo for everyone. The main
# file includes others, so visudo checks the draft with all of them before
# the rename. The draft sits next to the main file, so the include line's
# relative name finds the same sudoers-p0.
ensure_sudoers_include() {
  if grep -qxF -- "$SUDOERS_INCLUDE" "$SUDOERS_MAIN"; then
    return 0
  fi
  sudoers_draft="$SUDOERS_MAIN.p0-ssh-ai.tmp"
  cat "$SUDOERS_MAIN" >"$sudoers_draft" ||
    fail_instance "could not copy $SUDOERS_MAIN to a draft next to it"
  { [ -z "$(tail -c 1 "$sudoers_draft")" ] || echo >>"$sudoers_draft"; } &&
    echo "$SUDOERS_INCLUDE" >>"$sudoers_draft" &&
    chmod 0440 "$sudoers_draft" ||
    fail_instance "could not write a draft of $SUDOERS_MAIN next to it"
  if ! visudo -cf "$sudoers_draft" >/dev/null; then
    fail_instance "visudo refused $SUDOERS_MAIN with P0's include line added, so the script left it as it was. Fix the line visudo names."
  fi
  mv -f "$sudoers_draft" "$SUDOERS_MAIN" ||
    fail_instance "could not replace $SUDOERS_MAIN with its draft"
  sudoers_draft=''
}

# Puts the marker's entry in the sudoers file, letting the user run
# commands as the run-as users, or takes the marker's entry out.
edit_sudoers() {
  local change="$1" head line
  head="$(sudoers_head "$2")"
  if [ "$change" = add ]; then
    line="$3 ALL=($4) NOPASSWD: ALL"
    command -v visudo >/dev/null 2>&1 || fail_instance 'sudo is not installed'
    if [ -f "$SUDOERS_FILE" ] && sudoers_has_entry "$head" "$line"; then
      ensure_sudoers_include
      return 0
    fi
  else
    [ -f "$SUDOERS_FILE" ] || return 0
    sudoers_has_head "$head" || return 0
  fi
  # sudo reads the draft only after the rename.
  sudoers_draft="$SUDOERS_FILE.p0-ssh-ai.tmp"
  : >"$sudoers_draft" &&
    { [ ! -f "$SUDOERS_FILE" ] || sudoers_without "$head" >"$sudoers_draft"; } &&
    { [ "$change" != add ] ||
      printf '%s%s\n%s\n' "$head" "$(date +%s)" "$line" >>"$sudoers_draft"; } &&
    chmod 0440 "$sudoers_draft" ||
    fail_instance "could not write a draft of $SUDOERS_FILE next to it"
  # The script checks only an addition. Taking this script's own two lines
  # out can't break the file, and a revoke must not fail on a line someone
  # else got wrong. visudo names the line it refuses on stderr, and that
  # line is never one of this script's.
  if [ "$change" = add ] && ! visudo -cf "$sudoers_draft" >/dev/null; then
    fail_instance "visudo refused $SUDOERS_FILE with the agent's sudo entry added, so the script left it as it was. Fix the line visudo names."
  fi
  # The file stays even when it is empty: /etc/sudoers includes it by name.
  mv -f "$sudoers_draft" "$SUDOERS_FILE" ||
    fail_instance "could not replace $SUDOERS_FILE with its draft"
  sudoers_draft=''
  if [ "$change" = add ]; then
    ensure_sudoers_include
  fi
}

host_keys() {
  local file found=0
  for file in /etc/ssh/ssh_host_*_key.pub; do
    [ -f "$file" ] || continue
    awk '{ print "${HOST_KEY_PREFIX}" $1 " " $2 }' "$file"
    found=1
  done
  [ "$found" -eq 1 ] || fail_instance 'no SSH host keys in /etc/ssh'
}

# A run-as user can be any account on the instance: P0's access policies
# decide who may switch to which. sudo can't switch to one that doesn't
# exist. The reason names no user, as no reason holds an argument.
check_run_as() {
  id -u "$1" >/dev/null 2>&1 ||
    fail_instance "a run-as user doesn't exist on the instance. Create it there, or request a run-as user that exists"
}

# The options before the key on a run-as grant's key line. The agent signs
# in as its own user, and sshd runs only this, which switches to the run-as
# user with sudo, so the instance's logs show both. restrict turns off the
# terminal, forwarding and ~/.ssh/rc. sshd reads \" inside the quotes as a
# quote, and \047 is printf's single quote.
#
# Not sudo -i: it hands the command to the login shell with every character
# but letters, digits, _, - and $ escaped, so that shell expands the
# command's $ before bash sees it. A login bash with the command as an
# argument reads the same profile and starts in the same home, and runs the
# command as the agent sent it.
forced_command() {
  printf 'restrict,command="exec sudo -n -u %s -H -- /bin/bash -l -c \047cd && exec /bin/bash -c \\"$1\\"\047 p0-ssh-ai \\"$SSH_ORIGINAL_COMMAND\\""' "$1"
}

ensure_key() {
  local user="$1" tag="$TAG_PREFIX$2" key="$3" run_as="$4" keys home line
  # Read before the script changes any account, sudoers file or home: a
  # grant is no use without the host keys.
  keys="$(host_keys)"
  line="$key $tag"
  if [ -n "$run_as" ]; then
    command -v sudo >/dev/null 2>&1 || fail_instance 'sudo is not installed'
    check_run_as "$run_as"
    line="$(forced_command "$run_as") $line"
  fi
  ensure_user "$user"
  home="$(home_of "$user")"
  if [ -z "$home" ]; then
    add_missing_home "$user"
    home="$(home_of "$user")"
  fi
  [ -n "$home" ] || fail_instance "the agent's Linux user has no home directory"
  as_user "$user" edit_keys "$home" "$tag" "$line"
  printf '%s\n' "$keys"
}

# Gives the marker's entry the run-as users, or takes the entry out when
# there are none.
set_run_as() {
  local user="$1" marker="$2" current target targets='' separator=''
  shift 2
  if [ "$#" -eq 0 ]; then
    edit_sudoers remove "$marker"
    return 0
  fi
  id -u "$user" >/dev/null 2>&1 || fail_instance "the agent's Linux user does not exist"
  current="$(sudoers_run_as_of "$(sudoers_head "$marker")")"
  for target in "$@"; do
    # A user the entry already names passed the check when it went in. A
    # revoke that only narrows the entry must work even when one of them
    # has changed since.
    printf '%s\n' "$current" | grep -qxF -- "$target" || check_run_as "$target"
    targets="$targets$separator$target"
    separator=', '
  done
  edit_sudoers add "$marker" "$user" "$targets"
}

remove_key() {
  local user="$1" marker="$2" home
  # sudo goes first, so a failure in the user's home can't keep it.
  edit_sudoers remove "$marker"
  # No user, or a user with no home directory, has no key line to remove.
  home="$(home_of "$user")"
  if [ -n "$home" ]; then
    as_user "$user" edit_keys "$home" "$TAG_PREFIX$marker" ''
  fi
}

# Whether a directory is a real one, not a link, that root owns and no
# other user can write in.
is_root_dir() {
  local owner mode
  [ -d "$1" ] && [ ! -L "$1" ] || return 1
  read -r owner mode <<<"$(stat -c '%u %a' "$1")"
  [ "$owner" = 0 ] && [ "$((8#$mode & 8#22))" -eq 0 ]
}

# Makes one of the command user's directories, or takes over the one there
# when root owns it, so that root owns it and the user can only read it.
ensure_command_dir() {
  local dir="$1" gid="$2"
  if [ ! -e "$dir" ] && [ ! -L "$dir" ]; then
    mkdir -m 0750 "$dir" ||
      fail_instance "could not make the home directory of the command's Linux user"
  fi
  is_root_dir "$dir" ||
    fail_instance "the home directory of the command's Linux user is not root's alone. Delete that user and its home directory on the instance, then try again"
  chown "0:$gid" "$dir" && chmod 0750 "$dir" ||
    fail_instance "could not set the owner of the home directory of the command's Linux user"
}

# A command grant's Linux user is one of its own, for its one holder group.
# Root owns its home and everything in it, so nothing the agent wrote can
# run before the approved command: not a ~/.bashrc, not a key line of its
# own. And no other grant's sudo entry names it.
ensure_command_user() {
  local user="$1" home="$COMMAND_HOME_BASE/$1" tool new_id uid gid passwd_home
  # Root writes in the home, so no other user may swap what is in it.
  # Checked before the script changes any account.
  is_root_dir "$(readlink -f "$COMMAND_HOME_BASE")" ||
    fail_instance "$COMMAND_HOME_BASE is not root's alone"
  if ! id -u "$user" >/dev/null 2>&1; then
    for tool in groupadd groupdel useradd; do
      command -v "$tool" >/dev/null 2>&1 || fail_instance "$tool is not installed"
    done
    new_id="$(next_free_id)"
    ensure_group "$user" "$new_id"
    # -M: the script makes the home itself, with nothing from /etc/skel.
    run_account_command useradd -M -d "$home" -u "$new_id" -g "$new_id" -s /bin/bash "$user" ||
      fail_instance "could not create the command's Linux user"
  fi
  IFS=: read -r _ _ uid gid _ passwd_home _ <<<"$(getent passwd "$user")"
  # As for the agent's user: a user outside the range is someone else's.
  # Its group may read the key line, so the group must be P0's too.
  [ "$uid" -ge "$MIN_ID" ] && [ "$uid" -le "$MAX_ID" ] &&
    [ "$gid" -ge "$MIN_ID" ] && [ "$gid" -le "$MAX_ID" ] ||
    fail_instance "the command's Linux user name belongs to an account outside P0's user ids. Rename that account on the instance"
  [ "$passwd_home" = "$home" ] ||
    fail_instance "the command's Linux user has a home directory that P0 didn't give it. Delete that user on the instance, then try again"
  ensure_command_dir "$home" "$gid"
  ensure_command_dir "$home/.ssh" "$gid"
}

# The options before the key on a command grant's key line. sshd runs only
# this, so the agent's own command never reaches the shell. The approved
# command sits in the line as base64, which holds no character that sshd or
# the shell reads, and the last shell decodes it.
# $(...) drops a command's trailing line breaks, so the decoder adds a dot
# and the shell takes it off again: \044 is printf's $. The -- keeps bash
# from reading a command that starts with - or + as its own options. The
# command reads nothing the agent sends on stdin. It gets the same time limit as a session's, which rides in the
# command the agent sends. With a run-as user sudo switches to it, and with
# none the wrapper runs as the command user. Unlike a session's, the shell
# is no login shell: the run-as user's profile could hold what the agent
# wrote, as its own user's does, and nothing may run before the command.
#
# A grant of one command ignores $SSH_ORIGINAL_COMMAND and runs that
# command whatever the agent sends. A grant of several gives the key a
# chooser first. The agent's command picks one of the approved ones when it
# equals that one, and the chooser then runs the same wrapper on the
# approved command. Anything else is refused. sshd reads \" inside the
# quotes as a quote, so the line's own quotes are escaped when it is whole.
command_options() {
  local run_as="$1" encoded="$2" wrapper chooser line each
  case "$encoded" in
    *,*) ;;
    *)
      wrapper="$(printf '\047cd && c=\\"$(printf %%s \\"$1\\" | base64 -d && echo .)\\" && exec timeout -k 2 ${COMMAND_TIME_LIMIT_SECONDS} /bin/bash -c -- \\"\044{c%%.}\\" </dev/null\047 p0-ssh-ai \\"%s\\"' "$encoded")"
      if [ -n "$run_as" ]; then
        printf 'restrict,command="exec sudo -n -u %s -H -- /bin/bash -c %s"' "$run_as" "$wrapper"
      else
        printf 'restrict,command="exec /bin/bash -c %s"' "$wrapper"
      fi
      return 0
      ;;
  esac
  wrapper='${COMMAND_WRAPPER}'
  chooser='${COMMAND_CHOOSER}'
  line="exec /bin/bash -c '$chooser' p0-ssh-ai \"\$SSH_ORIGINAL_COMMAND\" '$run_as' '$wrapper'"
  for each in $(printf %s "$encoded" | tr , ' '); do
    line="$line '$each'"
  done
  printf 'restrict,command="%s"' "$(printf %s "$line" | sed 's/"/\\"/g')"
}

# Root writes the line, as the only one in the file, so a second try
# replaces the first.
ensure_command_key() {
  local user="$1" tag="$TAG_PREFIX$2" key="$3" command="$4" run_as="$5" keys dir
  # Read before the script changes any account, sudoers file or home: a
  # grant is no use without the host keys.
  keys="$(host_keys)"
  if [ -n "$run_as" ]; then
    command -v sudo >/dev/null 2>&1 || fail_instance 'sudo is not installed'
    check_run_as "$run_as"
  fi
  command -v base64 >/dev/null 2>&1 || fail_instance 'base64 is not installed'
  ensure_command_user "$user"
  dir="$COMMAND_HOME_BASE/$user/.ssh"
  keys_draft="$dir/authorized_keys.p0-ssh-ai.tmp"
  printf '%s %s %s\n' "$(command_options "$run_as" "$command")" "$key" "$tag" >"$keys_draft" &&
    chown "0:$(id -g "$user")" "$keys_draft" && chmod 0640 "$keys_draft" &&
    mv -f "$keys_draft" "$dir/authorized_keys" ||
    fail_instance "could not write authorized_keys for the command's Linux user"
  keys_draft=''
  printf '%s\n' "$keys"
}

# Ends every process of the command user's. kill -1 reaches every process
# its sender may signal but the sender itself, so it runs as that user. A
# command that runs as a run-as user ends at its own time limit.
stop_processes() {
  run_with_timeout "$KEY_EDIT_SECONDS" "stopping the processes of the command's Linux user" \
    setpriv --reuid="$1" --regid="$2" --clear-groups "$BASH" --noprofile --norc -c 'kill -KILL -1' ||
    true
}

# Takes away the command user's sudo entry, key line, processes, account,
# group and home, in that order, so it can't sign in again while the rest
# goes. Each step skips what is already gone, so a revoke can run again.
remove_command_user() {
  local user="$1" marker="$2" home="$COMMAND_HOME_BASE/$1" uid gid tries=0
  edit_sudoers remove "$marker"
  if uid="$(id -u "$user" 2>/dev/null)"; then
    [ "$uid" -ge "$MIN_ID" ] && [ "$uid" -le "$MAX_ID" ] ||
      fail_instance "the command's Linux user name belongs to an account outside P0's user ids. Rename that account on the instance"
    # An agent's own user can have a command user's name. Only a user with
    # the home P0 gives a command user, which root owns, is one.
    [ "$(getent passwd "$user" | cut -d: -f6)" = "$home" ] && is_root_dir "$home" ||
      fail_instance "the command's Linux user has a home directory that P0 didn't give it, so P0 left it. Delete that user on the instance, then try again"
    gid="$(id -g "$user")"
    if is_root_dir "$home/.ssh"; then
      rm -f "$home/.ssh/authorized_keys"
    fi
    # userdel refuses a user with a process left, and a process can start
    # until the key line is gone. A killed process keeps the user's id until
    # its parent reaps it, so each try waits a second first.
    until stop_processes "$uid" "$gid" && sleep 1 && run_account_command userdel "$user"; do
      tries=$((tries + 1))
      [ "$tries" -lt 3 ] || fail_try_again "could not delete the command's Linux user"
    done
  fi
  gid="$(getent group "$user" | cut -d: -f3 || true)"
  if [ -n "$gid" ] && [ "$gid" -ge "$MIN_ID" ] && [ "$gid" -le "$MAX_ID" ]; then
    run_account_command groupdel "$user" ||
      fail_instance "could not delete the group of the command's Linux user"
  fi
  if is_root_dir "$home"; then
    rm -rf -- "$home" ||
      fail_instance "could not delete the home directory of the command's Linux user"
  fi
}

# The SSH integration's lock, so the two scripts never rewrite the sudoers
# file at once.
take_lock() {
  local seconds code=0
  seconds="$(seconds_for "$LOCK_WAIT_SECONDS")"
  [ "$seconds" -gt 0 ] || fail_try_again 'no time was left to wait for the lock'
  exec 9>"$LOCK_FILE" || fail_instance "could not open $LOCK_FILE"
  chmod 600 "$LOCK_FILE" || fail_instance "could not set the mode of $LOCK_FILE"
  flock -x -w "$seconds" 9 || code="$?"
  # flock exits 1 when the wait runs out, and a retry can work then. Any
  # other code means flock can't run.
  if [ "$code" -eq 1 ]; then
    fail_try_again "another P0 change held the instance for $seconds seconds. Try again."
  fi
  [ "$code" -eq 0 ] || fail_instance "could not lock $LOCK_FILE with flock"
}

main() {
  [ "$#" -ge 3 ] || fail 'expected an action, a user and a marker'
  local action="$1" user="$2" marker="$3" run_as='' command='' target
  check 'user name' '${USER_SOURCE}' "$user"
  check 'marker' '${MARKER_SOURCE}' "$marker"
  # What is left is the action's own arguments.
  shift 3
  case "$action" in
    ensure-key)
      [ "$#" -eq 1 ] || [ "$#" -eq 2 ] ||
        fail 'ensure-key takes a user, a marker, a public key and at most one run-as user'
      check 'public key' '${PUBLIC_KEY_SOURCE}' "$1"
      if [ "$#" -eq 2 ]; then
        check 'run-as user' '${RUN_AS_SOURCE}' "$2"
        run_as="$2"
      fi
      ;;
    ensure-command-key)
      [ "$#" -eq 2 ] || [ "$#" -eq 3 ] ||
        fail 'ensure-command-key takes a command user, a marker, a public key, a command and at most one run-as user'
      check 'command user name' '${COMMAND_USER_SOURCE}' "$user"
      check 'public key' '${PUBLIC_KEY_SOURCE}' "$1"
      # One command in base64, or several with a comma between each two.
      check 'command' '${ENCODED_COMMANDS_SOURCE}' "$2"
      case "$2" in
        *,*) [ "$(printf %s "$2" | wc -c)" -le ${COMMANDS_MAX_ENCODED_LENGTH} ] || fail 'invalid command' ;;
        *) [ "$(printf %s "$2" | wc -c)" -le ${ENCODED_COMMAND_MAX_LENGTH} ] || fail 'invalid command' ;;
      esac
      command="$2"
      if [ "$#" -eq 3 ]; then
        check 'run-as user' '${RUN_AS_SOURCE}' "$3"
        run_as="$3"
      fi
      ;;
    set-run-as)
      for target in "$@"; do
        check 'run-as user' '${RUN_AS_SOURCE}' "$target"
      done
      ;;
    remove-key)
      [ "$#" -eq 0 ] || fail 'remove-key takes a user and a marker'
      ;;
    remove-command-user)
      [ "$#" -eq 0 ] || fail 'remove-command-user takes a command user and a marker'
      check 'command user name' '${COMMAND_USER_SOURCE}' "$user"
      ;;
    *)
      fail 'unknown action'
      ;;
  esac
  [ "$(id -u)" -eq 0 ] || fail 'must run as root'
  # Without one of these a command exits 127, and its step's own reason
  # would point at the wrong fix.
  local tools='flock timeout'
  case "$action" in
    ensure-key | remove-key | remove-command-user) tools="$tools setpriv" ;;
  esac
  [ "$action" != remove-command-user ] || tools="$tools userdel groupdel"
  for tool in $tools; do
    command -v "$tool" >/dev/null 2>&1 || fail_instance "$tool is not installed"
  done

  # One change at a time on the instance.
  mkdir -p "$LOCK_DIR" && chown root:root "$LOCK_DIR" && chmod 700 "$LOCK_DIR" ||
    fail_instance "could not set up $LOCK_DIR for the lock"
  take_lock

  case "$action" in
    ensure-key) ensure_key "$user" "$marker" "$1" "$run_as" ;;
    ensure-command-key) ensure_command_key "$user" "$marker" "$1" "$command" "$run_as" ;;
    set-run-as) set_run_as "$user" "$marker" "$@" ;;
    remove-key) remove_key "$user" "$marker" ;;
    remove-command-user) remove_command_user "$user" "$marker" ;;
  esac
}

main "$@"
`;

/**
 * The provisioning script as a program that reads its arguments. It is one
 * string because the Lambda image ships only the bundle.
 */
export const PROVISION_SCRIPT = `${SHEBANG}\n${BODY}`;

export type ProvisionAction =
  | {
      action: "ensure-command-key";
      /** The group's own command user, which the script makes. */
      user: string;
      marker: string;
      publicKey: string;
      /**
       * The approved command, the only one the key line runs, or the list
       * the agent's command chooses from. A list of one is the command.
       */
      command: string | readonly string[];
      /** The user the command runs as. Absent runs it as `user` itself. */
      runAs?: string;
    }
  | {
      action: "ensure-key";
      user: string;
      marker: string;
      publicKey: string;
      /** The user the key line switches to. Absent signs in as `user` itself. */
      runAs?: string;
    }
  | {
      action: "set-run-as";
      user: string;
      marker: string;
      /** The users the entry lets `user` switch to. None removes it. */
      runAs: readonly string[];
    }
  | { action: "remove-command-user"; user: string; marker: string }
  | { action: "remove-key"; user: string; marker: string };

const invalid = (what: string) =>
  new ConnectorError({
    // Not `validation_error`, which P0 shows the user as their own mistake.
    // P0 builds every argument, so a bad one is P0's bug. Like the script,
    // the error never holds the value.
    type: "unknown",
    message: `P0 built an invalid ${what} for the provisioning script. Contact P0 support.`,
    payload: { argument: what },
  });

const validateArgument = (what: string, pattern: RegExp, value: string) => {
  if (!pattern.test(value)) throw invalid(what);
  return value;
};

/**
 * The run-as users once each, sorted, so that one set always gives the
 * same arguments and the same command tag.
 */
const toRunAsUsers = (runAs: readonly string[]) =>
  [...new Set(runAs)]
    .sort()
    .map((each) => validateArgument("run-as user", RUN_AS_PATTERN, each));

/** The approved commands once each, in the order P0 sent them. */
export const toCommandList = (command: string | readonly string[]) => [
  ...new Set(typeof command === "string" ? [command] : command),
];

/**
 * The approved commands as the script takes them: each in base64, with a
 * comma between each two. One command is the single argument it always was.
 */
const toEncodedCommands = (command: string | readonly string[]) => {
  const commands = toCommandList(command);
  if (commands.length === 0 || commands.length > COMMANDS_MAX_COUNT) {
    throw invalid("command");
  }
  const encoded = commands.map((each) => {
    if (!isPinnableCommand(each)) throw invalid("command");
    return Buffer.from(each, "utf8").toString("base64");
  });
  const joined = encoded.join(",");
  const maxLength =
    commands.length === 1
      ? ENCODED_COMMAND_MAX_LENGTH
      : COMMANDS_MAX_ENCODED_LENGTH;
  if (joined.length > maxLength) throw invalid("command");
  return validateArgument("command", ENCODED_COMMANDS_PATTERN, joined);
};

const toRunAsArguments = (runAs: string | undefined) =>
  runAs === undefined
    ? []
    : [validateArgument("run-as user", RUN_AS_PATTERN, runAs)];

const toArguments = (input: ProvisionAction): string[] => {
  const common = [
    input.action,
    validateArgument("user name", USER_PATTERN, input.user),
    validateArgument("holder group id", MARKER_PATTERN, input.marker),
  ];
  switch (input.action) {
    case "ensure-key":
      return [
        ...common,
        validateArgument("public key", PUBLIC_KEY_PATTERN, input.publicKey),
        ...toRunAsArguments(input.runAs),
      ];
    case "ensure-command-key":
      validateArgument("command user name", COMMAND_USER_PATTERN, input.user);
      return [
        ...common,
        validateArgument("public key", PUBLIC_KEY_PATTERN, input.publicKey),
        toEncodedCommands(input.command),
        ...toRunAsArguments(input.runAs),
      ];
    case "set-run-as":
      return [...common, ...toRunAsUsers(input.runAs)];
    case "remove-command-user":
      validateArgument("command user name", COMMAND_USER_PATTERN, input.user);
      return common;
    case "remove-key":
      return common;
    default:
      throw throwAssertNever(input);
  }
};

/**
 * What SSM keeps on the command for an action, so that a try P0 makes again
 * finds it. The group is the marker's, so a grant's and a revoke's commands
 * land in the order P0 sent them. Only the two key actions differ between
 * tries, by their new key, so a try never takes them over. A `set-run-as`
 * names its users by a hash, which fits SSM's comment and its characters,
 * so a try takes over only the command for the same users.
 */
export const commandTagFor = (input: ProvisionAction): CommandTag => {
  const group = `p0-ssh-ai:${validateArgument("holder group id", MARKER_PATTERN, input.marker)}`;
  switch (input.action) {
    case "ensure-key":
    case "ensure-command-key":
      return { group, action: input.action, reusable: false };
    case "set-run-as": {
      const users = toRunAsUsers(input.runAs);
      const hash = createHash("sha256")
        .update(users.join("\n"))
        .digest("hex")
        .slice(0, RUN_AS_HASH_LENGTH);
      return {
        group,
        action: users.length ? `set-run-as-${hash}` : "set-run-as-none",
        reusable: true,
      };
    }
    case "remove-command-user":
    case "remove-key":
      return { group, action: input.action, reusable: true };
    default:
      throw throwAssertNever(input);
  }
};

/**
 * Quotes one word for bash. Inside single quotes bash reads every character
 * as itself, so only a single quote needs care: it closes the string, adds
 * an escaped quote, and opens the string again.
 */
export const quoteShellWord = (value: string) =>
  `'${value.replace(/'/g, `'\\''`)}'`;

/**
 * The script with one action's arguments set, as the text to send in the
 * `commands` parameter of `AWS-RunShellScript`. This checks the arguments,
 * and the script checks them again. The check alone makes them safe to
 * place, and the quoting keeps them safe if someone ever widens a pattern.
 */
export const buildProvisionScript = (input: ProvisionAction): string =>
  [
    SHEBANG,
    `set -- ${toArguments(input).map(quoteShellWord).join(" ")}`,
    BODY,
  ].join("\n");
