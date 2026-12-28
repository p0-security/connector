import type { BypassActor, BypassAllowances } from "../../github/api.ts";
import type { GitHubClient } from "../../github/client.ts";
import {
  BranchNotProtectedError,
  OrgRulesetError,
  ReviewsNotRequiredError,
  WildcardRuleError,
} from "../../github/errors.ts";
import {
  type BypassListId,
  RULE_LIST,
  branch as branchName,
} from "./definition.ts";

type Branch = { repo: string; branch: string };

/** One of the bypass lists that guard a branch, and whether the user is on it. */
type BypassList = { id: BypassListId; allowed: boolean };

/** Whether the branch protection rule's list has `login`. */
export const hasAllowance = ({ users }: BypassAllowances, login: string) =>
  users.some((user) => user.toLowerCase() === login.toLowerCase());

/**
 * Whether a ruleset's list entry is for the account itself. A team or role
 * that lets them bypass the ruleset is a separate entry, which P0 leaves alone.
 */
export const isActorFor =
  (githubUserId: string) =>
  ({ actor_type, actor_id }: BypassActor) =>
    actor_type === "User" && String(actor_id) === githubUserId;

/**
 * What guards merging into the branch: the bypass list of a protection rule of
 * its own, when that requires reviews, and the repository's rulesets.
 *
 * Refuses a branch where P0's access wouldn't let a pull request in without
 * its reviews: one with neither, one that doesn't exist, and one that also
 * requires reviews through a wildcard rule or a ruleset set above the
 * repository, whose bypass lists P0 doesn't change.
 */
const fetchGuards = async (
  github: GitHubClient,
  { repo, branch }: Branch
): Promise<{
  allowances: BypassAllowances | undefined;
  rulesetIds: string[];
}> => {
  const rulesets = await github.fetchBranchRulesets({ repo, branch });
  if (
    rulesets.some(
      ({ isRepositoryOwned, requiresReviews }) =>
        !isRepositoryOwned && requiresReviews
    )
  ) {
    throw new OrgRulesetError({ repo, branch });
  }
  const rulesetIds = rulesets
    .filter(({ isRepositoryOwned }) => isRepositoryOwned)
    .map(({ rulesetId }) => rulesetId);
  try {
    const allowances = await github.fetchBypassAllowances({ repo, branch });
    return { allowances, rulesetIds };
  } catch (error) {
    const hasNoList =
      error instanceof ReviewsNotRequiredError ||
      (error instanceof BranchNotProtectedError && !error.branchMissing);
    if (!hasNoList || rulesetIds.length === 0) throw error;
    return { allowances: undefined, rulesetIds };
  }
};

/** The bypass lists that guard merging into the branch, and whether `login` is on each. */
export const fetchBypassLists = async (
  github: GitHubClient,
  target: Branch & { login: string }
): Promise<BypassList[]> => {
  const { repo, branch, login } = target;
  const { allowances, rulesetIds } = await fetchGuards(github, {
    repo,
    branch,
  });
  const account =
    rulesetIds.length > 0 ? await github.fetchAccount(login) : null;
  const rulesetLists = await Promise.all(
    rulesetIds.map(async (rulesetId) => {
      const bypass = await github.fetchRulesetBypass({ repo, rulesetId });
      const allowed =
        account !== null &&
        (bypass?.actors ?? []).some(isActorFor(account.githubUserId));
      return { id: rulesetId, allowed };
    })
  );
  return [
    ...(allowances
      ? [{ id: RULE_LIST, allowed: hasAllowance(allowances, login) }]
      : []),
    ...rulesetLists,
  ];
};

/** Whether P0 can give force-merge access to the branch. */
const verifyGrantable = async (
  github: GitHubClient,
  target: Branch
): Promise<boolean> => {
  try {
    await fetchGuards(github, target);
    return true;
  } catch (error) {
    if (
      error instanceof BranchNotProtectedError ||
      error instanceof OrgRulesetError ||
      error instanceof ReviewsNotRequiredError ||
      error instanceof WildcardRuleError
    ) {
      return false;
    }
    throw error;
  }
};

/**
 * The branches of `repo` that a protection rule or a ruleset names, and
 * `typed` too when it's a branch that P0 can give force-merge access to.
 *
 * A ruleset can cover branches by a wildcard pattern alone, and the app can't
 * list the branches that match one, so those are found by typing their name.
 */
export const listGuardedBranches = async (
  github: GitHubClient,
  { repo, typed }: { repo: string; typed?: string }
): Promise<string[]> => {
  const isBranch = (name: string) => branchName.safeParse(name).success;
  const [patterns, rulesetBranches, isTypedGrantable] = await Promise.all([
    github.listProtectionPatterns({ repo }),
    github.listRulesetBranches({ repo }),
    typed !== undefined &&
      isBranch(typed) &&
      verifyGrantable(github, { repo, branch: typed }),
  ]);
  const named = [...patterns, ...rulesetBranches].filter(isBranch);
  return [...new Set(isTypedGrantable && typed ? [...named, typed] : named)];
};
