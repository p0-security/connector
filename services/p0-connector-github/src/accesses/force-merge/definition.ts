import { z } from "zod";

import {
  appCredentials,
  login,
  newAccessSpec,
  newGitHubId,
  repo,
  userQueries,
} from "../common/definition.ts";

/**
 * Whether `name` is a name `git check-ref-format --branch` accepts: no control
 * characters, spaces or any of `~^:?*[\`, no `..` or `@{`, not `@` alone, no
 * leading `-`, and every `/`-separated component non-empty, not starting with
 * `.` and not ending in `.lock`, with no trailing `.`.
 */
const isBranchName = (name: string) =>
  // eslint-disable-next-line no-control-regex
  !/[\x00-\x20\x7f~^:?*[\\]/.test(name) &&
  !name.includes("..") &&
  !name.includes("@{") &&
  name !== "@" &&
  !name.startsWith("-") &&
  !name.endsWith(".") &&
  name
    .split("/")
    .every(
      (component) =>
        component !== "" &&
        !component.startsWith(".") &&
        !component.endsWith(".lock")
    );

// A branch's name. It may hold `/`, which the request helpers encode, so it
// stays one path segment, and none of the wildcard characters a protection
// rule's pattern can use.
export const branch = z
  .string()
  .refine(isBranchName, "must be a Git branch name");

/** The bypass list of the branch's own protection rule. Every other list is a ruleset's, by the ruleset's id. */
export const RULE_LIST = "rule";

const bypassListId = z.union([
  z.literal(RULE_LIST),
  newGitHubId("must be a GitHub ruleset id"),
]);

export type BypassListId = z.infer<typeof bypassListId>;

// The end state of the user's bypass of one branch's requirements, on each of
// `lists`: `onLists` puts them on every one, and `false` takes them off. P0
// names the lists the user wasn't on when it staged the request, and sends the
// same ones on the grant and on the revoke, so a place they already had is
// never touched.
//
// The second shape is what P0 sent before the connector covered rulesets: the
// end state on the list of the branch's own protection rule alone. A grant
// sends `true`, and a revoke what the user had before the grant, so `false`
// unless they were already on the list. The shapes share no field that says
// what to change, so a connector that only knows the older one refuses the
// newer one, rather than leaving a ruleset's list as it was.
const policy = z.union([
  z.object({
    repo,
    branch,
    lists: z.array(bypassListId).min(1),
    onLists: z.boolean(),
  }),
  z.object({ repo, branch, allowed: z.boolean() }),
]);

// Like the `team` access's lister, with the lookups in `userQueries`.
//
// `bypass-list` returns the bypass lists that guard merging into one branch,
// `{ key: <list id>, value: "true" | "false" }`, where the value says whether
// the user is on it. `guarded-branch` lists the branches of one repo that
// force-merge access can be granted on, `{ key: <branch>, value: <branch> }`.
// `typed` is what the requestor has typed, which is listed too when it's such
// a branch: a ruleset's wildcard pattern doesn't say which branches it covers.
// `ruleset-branch` lists what a grant on one branch reaches: all that the
// repository's rulesets on it cover, `{ key: <branch or pattern>, value:
// <ruleset's name> }`, where `*` is every branch.
//
// `bypass-allowance` and `protected-branch` are what P0 asked before the
// connector covered rulesets, for the branch's own protection rule alone:
// `[]` or one item for whether the user is on its list, and the branches with
// such a rule.
const listerQuery = z.discriminatedUnion("type", [
  z.object({
    type: z.literal("bypass-list"),
    context: appCredentials,
    repo,
    branch,
    login,
  }),
  z.object({
    type: z.literal("guarded-branch"),
    context: appCredentials,
    repo,
    typed: z.string().optional(),
  }),
  z.object({
    type: z.literal("ruleset-branch"),
    context: appCredentials,
    repo,
    branch,
  }),
  z.object({
    type: z.literal("bypass-allowance"),
    context: appCredentials,
    repo,
    branch,
    login,
  }),
  z.object({
    type: z.literal("protected-branch"),
    context: appCredentials,
    repo,
  }),
  ...userQueries,
]);

export const spec = newAccessSpec(policy, listerQuery);
