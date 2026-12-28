import { beforeEach, describe, expect, it, vi } from "vitest";

import {
  CONTEXT,
  CREDENTIALS,
  GITHUB_USER_ID,
  LOGIN,
  connectorError,
  newGitHub,
  newRecordingLogger,
} from "../../../github/__tests__/doubles.ts";
import type { BypassActor, BypassAllowances } from "../../../github/api.ts";
import type { BranchRuleset, ConnectGitHub } from "../../../github/client.ts";
import {
  BranchNotProtectedError,
  BypassChangeRefusedError,
  MissingPermissionsError,
  ReviewsNotRequiredError,
  RulesetChangeRefusedError,
  WildcardRuleError,
} from "../../../github/errors.ts";
import { newForceMergePrimitives } from "../handler.ts";

const BRANCH = { repo: "api", branch: "main" };

/** Two rulesets' ids. */
const RULESET = "10000001";
const OTHER_RULESET = "10000002";

/** The entry P0 adds to a ruleset's bypass list. */
const USER_ACTOR: BypassActor = {
  actor_id: Number(GITHUB_USER_ID),
  actor_type: "User",
  bypass_mode: "pull_request",
};

/** A ruleset's bypass list without the user, though one of its entries is a
 * team with the same id. */
const OTHER_ACTORS: BypassActor[] = [
  { actor_id: 1, actor_type: "OrganizationAdmin", bypass_mode: "always" },
  {
    actor_id: Number(GITHUB_USER_ID),
    actor_type: "Team",
    bypass_mode: "always",
  },
  { actor_id: null, actor_type: "DeployKey", bypass_mode: "always" },
];

const newRuleset = (
  rulesetId: string,
  overrides: Partial<BranchRuleset> = {}
): BranchRuleset => ({
  rulesetId,
  isRepositoryOwned: true,
  requiresReviews: true,
  ...overrides,
});

/** A bypass list with someone else's entries on it. */
const OTHERS: BypassAllowances = {
  users: ["hubot"],
  teams: ["release-managers"],
  apps: ["deploy-bot"],
};

let github: ReturnType<typeof newGitHub>;
let connect: ReturnType<typeof vi.fn<ConnectGitHub>>;
let logs: ReturnType<typeof newRecordingLogger>;
let perimeter: ReturnType<typeof newForceMergePrimitives>;

const set = (allowed: boolean) =>
  perimeter.setPoliciesForUser(CONTEXT, LOGIN, LOGIN, [{ ...BRANCH, allowed }]);

const setLists = (onLists: boolean, lists: string[]) =>
  perimeter.setPoliciesForUser(CONTEXT, LOGIN, LOGIN, [
    { ...BRANCH, lists, onLists },
  ]);

/** Has each ruleset keep its bypass list, starting from `lists`, and returns
 * them to read back. */
const keepRulesets = (lists: Record<string, BypassActor[]>) => {
  const kept = new Map(Object.entries(lists));
  github.fetchRulesetBypass.mockImplementation(async ({ rulesetId }) => {
    const actors = kept.get(rulesetId);
    return actors ? { name: `ruleset ${rulesetId}`, actors } : null;
  });
  github.setRulesetBypass.mockImplementation(async ({ rulesetId, actors }) => {
    kept.set(rulesetId, actors);
  });
  return kept;
};

/** The bypass list `read` returns, one per read, the last one from then on. */
const readsInTurn = (...reads: BypassAllowances[]) => {
  for (const read of reads) {
    github.fetchBypassAllowances.mockResolvedValueOnce(read);
  }
  github.fetchBypassAllowances.mockResolvedValue(reads[reads.length - 1]);
};

const withLogin = (list: BypassAllowances, login = LOGIN) => ({
  ...list,
  users: [...list.users, login],
});

beforeEach(() => {
  github = newGitHub();
  connect = vi.fn<ConnectGitHub>(async () => github);
  logs = newRecordingLogger();
  perimeter = newForceMergePrimitives(logs.log, connect);
});

// The user primitives are shared with the `role` access, whose tests cover
// them. Only what the access passes them is checked here.
it("createUser refuses the grant, naming what it would have given", async () => {
  const data = await connectorError(() => perimeter.createUser(CONTEXT, LOGIN));

  expect(data.payload.reason).toBe("user_not_found");
  expect(data.message).toBe(
    "GitHub user octocat doesn't exist any more, so P0 can't give them force-merge access in acme. Request access again with their current GitHub account."
  );
});

describe("setPoliciesForUser: a grant", () => {
  it("adds the login to an empty list", async () => {
    readsInTurn(
      { users: [], teams: [], apps: [] },
      withLogin({ users: [], teams: [], apps: [] })
    );

    await set(true);

    expect(github.fetchBypassAllowances).toHaveBeenCalledWith(BRANCH);
    expect(github.setBypassAllowances).toHaveBeenCalledTimes(1);
    expect(github.setBypassAllowances).toHaveBeenCalledWith({
      ...BRANCH,
      allowances: { users: [LOGIN], teams: [], apps: [] },
    });
  });

  it("keeps everyone else's entries, users, teams and apps", async () => {
    readsInTurn(OTHERS, withLogin(OTHERS));

    await set(true);

    expect(github.setBypassAllowances).toHaveBeenCalledWith({
      ...BRANCH,
      allowances: withLogin(OTHERS),
    });
  });

  it("changes nothing when the login is already listed, in any case", async () => {
    readsInTurn(withLogin(OTHERS, "OctoCat"));

    await set(true);

    expect(github.setBypassAllowances).not.toHaveBeenCalled();
  });

  // Someone else's write between the read and P0's can drop P0's entry.
  it("writes again when the list read back doesn't have the login", async () => {
    readsInTurn(OTHERS, OTHERS, withLogin(OTHERS));

    await set(true);

    expect(github.setBypassAllowances).toHaveBeenCalledTimes(2);
  });

  it("gives up after three writes GitHub didn't keep", async () => {
    readsInTurn(OTHERS);

    const data = await connectorError(() => set(true));

    expect(github.setBypassAllowances).toHaveBeenCalledTimes(3);
    expect(github.fetchBypassAllowances).toHaveBeenCalledTimes(4);
    expect(data.type).toBe("validation_error");
    expect(data.payload.reason).toBe("change_not_kept");
    expect(data.message).toBe(
      "GitHub didn't keep P0's change to who can bypass reviews on api's main branch, so octocat may not be able to force-merge there. Something else may be changing the branch's protection rule at the same time. Retry, or check the rule's bypass list in api's branch settings."
    );
  });

  it("refuses a non-member, changing nothing", async () => {
    github.verifyOrgMembership.mockResolvedValue(false);

    const data = await connectorError(() => set(true));

    expect(github.verifyOrgMembership).toHaveBeenCalledWith(LOGIN);
    expect(data.type).toBe("validation_error");
    expect(data.payload).toEqual({
      reason: "not_org_member",
      org: "acme",
      repo: "api",
      branch: "main",
      login: LOGIN,
    });
    expect(data.message).toBe(
      "octocat isn't a member of acme, so P0 can't let them bypass reviews on api's main branch. Add them to the org first."
    );
    expect(github.fetchBypassAllowances).not.toHaveBeenCalled();
    expect(github.setBypassAllowances).not.toHaveBeenCalled();
  });

  it.each([
    [
      "isn't protected",
      new BranchNotProtectedError(BRANCH),
      "branch_not_protected",
      "api's main branch isn't protected, or doesn't exist. Force-merge access needs a repository ruleset that covers main, or a branch protection rule for exactly main that requires pull request reviews.",
    ],
    [
      "doesn't require reviews",
      new ReviewsNotRequiredError(BRANCH),
      "reviews_not_required",
      `api's main branch doesn't require pull request reviews, so there are none to bypass. Turn on "Require a pull request before merging" in the branch's protection rule.`,
    ],
    [
      "is protected by a wildcard rule only",
      new WildcardRuleError(BRANCH),
      "wildcard_rule",
      "api's main branch is protected by a wildcard rule, which other branches can share, so P0 won't change who can bypass it. Ask a repo admin to add a branch protection rule for exactly main.",
    ],
  ])(
    "refuses a branch that %s, changing nothing",
    async (_case, error, reason, message) => {
      github.fetchBypassAllowances.mockRejectedValue(error);

      const data = await connectorError(() => set(true));

      expect(data.type).toBe("validation_error");
      expect(data.payload).toEqual({
        reason,
        org: "acme",
        repo: "api",
        branch: "main",
      });
      expect(data.message).toBe(message);
      expect(github.setBypassAllowances).not.toHaveBeenCalled();
    }
  );

  // No write access to the repo, or a full list.
  it("reports GitHub refusing the change, keeping GitHub's words", async () => {
    github.setBypassAllowances.mockRejectedValue(
      new BypassChangeRefusedError(BRANCH, ["Validation Failed"])
    );

    const data = await connectorError(() => set(true));

    expect(data.type).toBe("validation_error");
    expect(data.payload).toEqual({
      reason: "bypass_change_refused",
      org: "acme",
      repo: "api",
      branch: "main",
      login: LOGIN,
    });
    expect(data.message).toBe(
      "GitHub refused to change who can bypass reviews on api's main branch (Validation Failed). Check that octocat has write access to api, and that the bypass list has room: GitHub allows 100 users, teams and apps in all."
    );
  });

  it("reports a missing permission as GitHub's", async () => {
    github.fetchBypassAllowances.mockRejectedValue(
      new MissingPermissionsError(["administration=read"])
    );

    const data = await connectorError(() => set(true));

    expect(data.type).toBe("insufficient_privileges");
  });
});

describe("setPoliciesForUser: a revoke", () => {
  it("removes the login and keeps everyone else's entries", async () => {
    readsInTurn(withLogin(OTHERS, "OctoCat"), OTHERS);

    await set(false);

    expect(github.setBypassAllowances).toHaveBeenCalledWith({
      ...BRANCH,
      allowances: OTHERS,
    });
  });

  it("changes nothing when the login isn't listed", async () => {
    readsInTurn(OTHERS);

    await set(false);

    expect(github.setBypassAllowances).not.toHaveBeenCalled();
  });

  it("works for someone who has left the org", async () => {
    github.verifyOrgMembership.mockResolvedValue(false);
    readsInTurn(withLogin(OTHERS), OTHERS);

    await set(false);

    expect(github.setBypassAllowances).toHaveBeenCalledTimes(1);
  });

  it("gives up after three writes GitHub didn't keep", async () => {
    readsInTurn(withLogin(OTHERS));

    const data = await connectorError(() => set(false));

    expect(github.setBypassAllowances).toHaveBeenCalledTimes(3);
    expect(data.message).toBe(
      "GitHub didn't keep P0's change to who can bypass reviews on api's main branch, so octocat may still be able to force-merge there. Something else may be changing the branch's protection rule at the same time. Retry, or check the rule's bypass list in api's branch settings."
    );
  });

  // The list P0 added to went with the rule, or with the required reviews.
  it.each([
    ["a wildcard rule only", new WildcardRuleError(BRANCH)],
    ["no required reviews", new ReviewsNotRequiredError(BRANCH)],
  ])("succeeds on a branch with %s", async (_case, error) => {
    github.fetchBypassAllowances.mockRejectedValue(error);

    await expect(set(false)).resolves.toBeUndefined();

    expect(github.setBypassAllowances).not.toHaveBeenCalled();
  });

  it("succeeds on a branch with no protection rule for it", async () => {
    github.fetchBypassAllowances.mockRejectedValue(
      new BranchNotProtectedError(BRANCH)
    );
    github.listProtectionPatterns.mockResolvedValue(["release/*"]);

    await expect(set(false)).resolves.toBeUndefined();

    expect(github.listProtectionPatterns).toHaveBeenCalledWith({ repo: "api" });
  });

  // GitHub can't show a branch that's gone, but its rule can still name the
  // user.
  it("fails when the branch is gone but its rule is still there", async () => {
    github.fetchBypassAllowances.mockRejectedValue(
      new BranchNotProtectedError(BRANCH)
    );
    github.listProtectionPatterns.mockResolvedValue(["main"]);

    const data = await connectorError(() => set(false));

    expect(data.type).toBe("validation_error");
    expect(data.payload.reason).toBe("rule_outlived_branch");
    expect(data.message).toBe(
      "api has no main branch any more, but its protection rule for main is still there, so P0 couldn't take octocat off the rule's bypass list. Remove them from the rule in api's branch settings."
    );
  });
});

describe("setPoliciesForUser: a grant on rulesets", () => {
  it("adds the user to each ruleset, on pull requests only, keeping everyone else", async () => {
    const kept = keepRulesets({
      [RULESET]: OTHER_ACTORS,
      [OTHER_RULESET]: [],
    });

    await setLists(true, [RULESET, OTHER_RULESET]);

    expect(kept.get(RULESET)).toEqual([...OTHER_ACTORS, USER_ACTOR]);
    expect(kept.get(OTHER_RULESET)).toEqual([USER_ACTOR]);
    // The branch has no protection rule of its own to change.
    expect(github.fetchBypassAllowances).not.toHaveBeenCalled();
    expect(github.setBypassAllowances).not.toHaveBeenCalled();
  });

  it("adds the user to the protection rule's list too when it's named", async () => {
    const kept = keepRulesets({ [RULESET]: [] });
    readsInTurn(OTHERS, withLogin(OTHERS));

    await setLists(true, ["rule", RULESET]);

    expect(github.setBypassAllowances).toHaveBeenCalledWith({
      ...BRANCH,
      allowances: withLogin(OTHERS),
    });
    expect(kept.get(RULESET)).toEqual([USER_ACTOR]);
  });

  it("changes nothing when the user already has an entry", async () => {
    keepRulesets({
      [RULESET]: [{ ...USER_ACTOR, bypass_mode: "always" }],
    });

    await setLists(true, [RULESET]);

    expect(github.setRulesetBypass).not.toHaveBeenCalled();
  });

  it("refuses a non-member, changing nothing", async () => {
    keepRulesets({ [RULESET]: [] });
    github.verifyOrgMembership.mockResolvedValue(false);

    const data = await connectorError(() => setLists(true, [RULESET]));

    expect(data.payload.reason).toBe("not_org_member");
    expect(github.setRulesetBypass).not.toHaveBeenCalled();
  });

  it("gives up after three writes GitHub didn't keep", async () => {
    github.fetchRulesetBypass.mockResolvedValue({
      name: "releases",
      actors: OTHER_ACTORS,
    });

    const data = await connectorError(() => setLists(true, [RULESET]));

    expect(github.setRulesetBypass).toHaveBeenCalledTimes(3);
    expect(data.payload).toEqual({
      reason: "change_not_kept",
      org: "acme",
      repo: "api",
      ruleset: "releases",
      login: LOGIN,
    });
    expect(data.message).toBe(
      `GitHub didn't keep P0's change to who can bypass api's "releases" ruleset, so octocat may not be able to bypass it. Something else may be changing the ruleset at the same time. Retry, or check the ruleset's bypass list in api's settings.`
    );
  });

  it("fails when the ruleset was deleted after the request", async () => {
    keepRulesets({});

    const data = await connectorError(() => setLists(true, [RULESET]));

    expect(data.payload.reason).toBe("ruleset_gone");
    expect(data.message).toBe(
      "A ruleset on api's main branch was deleted after octocat requested access, so P0 can't let them bypass it. Request access again."
    );
    expect(github.setRulesetBypass).not.toHaveBeenCalled();
  });

  it("stops at the first ruleset GitHub refuses to change", async () => {
    keepRulesets({ [RULESET]: [], [OTHER_RULESET]: [] });
    github.setRulesetBypass.mockRejectedValue(
      new RulesetChangeRefusedError({ repo: "api", rulesetName: "releases" }, [
        "Validation Failed",
      ])
    );

    const data = await connectorError(() =>
      setLists(true, [RULESET, OTHER_RULESET])
    );

    expect(github.setRulesetBypass).toHaveBeenCalledTimes(1);
    expect(data.type).toBe("validation_error");
    expect(data.payload.reason).toBe("ruleset_change_refused");
    expect(data.message).toBe(
      `GitHub refused to change who can bypass api's "releases" ruleset (Validation Failed). Check that octocat has write access to api, and check the ruleset in api's settings.`
    );
  });
});

describe("setPoliciesForUser: a revoke on rulesets", () => {
  it("takes the user off each ruleset, keeping everyone else", async () => {
    const kept = keepRulesets({
      [RULESET]: [...OTHER_ACTORS, USER_ACTOR],
      [OTHER_RULESET]: [USER_ACTOR],
    });

    await setLists(false, [RULESET, OTHER_RULESET]);

    expect(kept.get(RULESET)).toEqual(OTHER_ACTORS);
    expect(kept.get(OTHER_RULESET)).toEqual([]);
  });

  it("works for someone who has left the org", async () => {
    github.verifyOrgMembership.mockResolvedValue(false);
    const kept = keepRulesets({ [RULESET]: [USER_ACTOR] });

    await setLists(false, [RULESET]);

    expect(kept.get(RULESET)).toEqual([]);
  });

  // The ruleset may no longer cover the branch, or be enforced, and still
  // have the user on its list, so the branch's rules aren't asked.
  it("goes by the ruleset, not by what covers the branch now", async () => {
    const kept = keepRulesets({ [RULESET]: [USER_ACTOR] });

    await setLists(false, [RULESET]);

    expect(kept.get(RULESET)).toEqual([]);
    expect(github.fetchBranchRulesets).not.toHaveBeenCalled();
  });

  it("succeeds when the ruleset is gone", async () => {
    keepRulesets({});

    await expect(setLists(false, [RULESET])).resolves.toBeUndefined();

    expect(github.setRulesetBypass).not.toHaveBeenCalled();
  });

  it("gives up after three writes GitHub didn't keep", async () => {
    github.fetchRulesetBypass.mockResolvedValue({
      name: "releases",
      actors: [USER_ACTOR],
    });

    const data = await connectorError(() => setLists(false, [RULESET]));

    expect(github.setRulesetBypass).toHaveBeenCalledTimes(3);
    expect(data.payload.reason).toBe("change_not_kept");
    expect(data.message).toContain("octocat may still be able to bypass it");
  });

  it("takes the user off the other lists before failing on one", async () => {
    const kept = keepRulesets({ [RULESET]: [USER_ACTOR] });
    github.fetchBypassAllowances.mockRejectedValue(
      new BranchNotProtectedError(BRANCH)
    );
    github.listProtectionPatterns.mockResolvedValue(["main"]);

    const data = await connectorError(() => setLists(false, ["rule", RULESET]));

    expect(data.payload.reason).toBe("rule_outlived_branch");
    expect(kept.get(RULESET)).toEqual([]);
  });
});

describe("list: bypass-list", () => {
  const listBypassLists = () =>
    perimeter.list({
      type: "bypass-list",
      context: CREDENTIALS,
      ...BRANCH,
      login: LOGIN,
    });

  beforeEach(() => {
    github.fetchAccount.mockResolvedValue({
      githubUserId: GITHUB_USER_ID,
      login: LOGIN,
    });
  });

  it("reads the rule's list and each ruleset's, and whether the user is on it", async () => {
    readsInTurn(withLogin(OTHERS, "OctoCat"));
    github.fetchBranchRulesets.mockResolvedValue([
      newRuleset(RULESET),
      newRuleset(OTHER_RULESET, { requiresReviews: false }),
    ]);
    keepRulesets({ [RULESET]: OTHER_ACTORS, [OTHER_RULESET]: [USER_ACTOR] });

    await expect(listBypassLists()).resolves.toEqual([
      { key: "rule", value: "true" },
      { key: RULESET, value: "false" },
      { key: OTHER_RULESET, value: "true" },
    ]);
  });

  it("reads an account GitHub doesn't show as on no ruleset's list", async () => {
    github.fetchAccount.mockResolvedValue(null);
    readsInTurn(OTHERS);
    github.fetchBranchRulesets.mockResolvedValue([newRuleset(RULESET)]);
    keepRulesets({ [RULESET]: [USER_ACTOR] });

    await expect(listBypassLists()).resolves.toEqual([
      { key: "rule", value: "false" },
      { key: RULESET, value: "false" },
    ]);
  });

  it("reads the rule's list alone on a branch with no ruleset", async () => {
    readsInTurn(OTHERS);

    await expect(listBypassLists()).resolves.toEqual([
      { key: "rule", value: "false" },
    ]);
  });

  it.each([
    ["no protection rule", new BranchNotProtectedError(BRANCH)],
    ["a rule without required reviews", new ReviewsNotRequiredError(BRANCH)],
  ])("reads the rulesets alone on a branch with %s", async (_case, error) => {
    github.fetchBypassAllowances.mockRejectedValue(error);
    github.fetchBranchRulesets.mockResolvedValue([newRuleset(RULESET)]);
    keepRulesets({ [RULESET]: [] });

    await expect(listBypassLists()).resolves.toEqual([
      { key: RULESET, value: "false" },
    ]);
  });

  // Rules apply to a name whether or not there's a branch with it.
  it("refuses a branch that doesn't exist, whatever ruleset its name matches", async () => {
    github.fetchBypassAllowances.mockRejectedValue(
      new BranchNotProtectedError(BRANCH, true)
    );
    github.fetchBranchRulesets.mockResolvedValue([newRuleset(RULESET)]);

    const data = await connectorError(listBypassLists);

    expect(data.payload.reason).toBe("branch_not_protected");
  });

  it("refuses a branch with neither a rule nor a ruleset", async () => {
    github.fetchBypassAllowances.mockRejectedValue(
      new BranchNotProtectedError(BRANCH)
    );

    const data = await connectorError(listBypassLists);

    expect(data.payload.reason).toBe("branch_not_protected");
  });

  // The wildcard rule would still ask for reviews.
  it("refuses a branch that a wildcard rule also requires reviews on", async () => {
    github.fetchBypassAllowances.mockRejectedValue(
      new WildcardRuleError(BRANCH)
    );
    github.fetchBranchRulesets.mockResolvedValue([newRuleset(RULESET)]);

    const data = await connectorError(listBypassLists);

    expect(data.payload.reason).toBe("wildcard_rule");
  });

  it("refuses a branch whose reviews the organization's ruleset requires", async () => {
    github.fetchBranchRulesets.mockResolvedValue([
      newRuleset(RULESET),
      newRuleset(OTHER_RULESET, { isRepositoryOwned: false }),
    ]);

    const data = await connectorError(listBypassLists);

    expect(data.type).toBe("validation_error");
    expect(data.payload).toEqual({
      reason: "org_ruleset",
      org: "acme",
      repo: "api",
      branch: "main",
    });
    expect(data.message).toBe(
      "api's main branch requires reviews through a ruleset set above the repository, by its organization or enterprise. P0's GitHub App can't change who can bypass that one, so P0 can't give force-merge access to main. Ask an owner of acme to set the ruleset on api instead."
    );
  });

  it("leaves out the organization's ruleset when it doesn't require reviews", async () => {
    readsInTurn(OTHERS);
    github.fetchBranchRulesets.mockResolvedValue([
      newRuleset(RULESET, {
        isRepositoryOwned: false,
        requiresReviews: false,
      }),
    ]);

    await expect(listBypassLists()).resolves.toEqual([
      { key: "rule", value: "false" },
    ]);
  });
});

describe("list: ruleset-branch", () => {
  const listReach = async () =>
    await perimeter.list({
      type: "ruleset-branch",
      context: CREDENTIALS,
      ...BRANCH,
    });

  it("lists what each of the repository's rulesets on the branch covers", async () => {
    github.fetchBranchRulesets.mockResolvedValue([
      newRuleset(RULESET),
      newRuleset(OTHER_RULESET),
    ]);
    github.fetchRulesetReach.mockImplementation(async ({ rulesetId }) =>
      rulesetId === RULESET
        ? { name: "releases", branches: ["main", "release/*"] }
        : { name: "everything", branches: ["main", "*"] }
    );

    await expect(listReach()).resolves.toEqual([
      { key: "main", value: "releases" },
      { key: "release/*", value: "releases" },
      { key: "main", value: "everything" },
      { key: "*", value: "everything" },
    ]);
    expect(github.fetchBranchRulesets).toHaveBeenCalledWith(BRANCH);
  });

  // A grant doesn't change the list of a ruleset set above the repository.
  it("leaves out the organization's rulesets, and ones that are gone", async () => {
    github.fetchBranchRulesets.mockResolvedValue([
      newRuleset(RULESET),
      newRuleset(OTHER_RULESET, { isRepositoryOwned: false }),
    ]);

    await expect(listReach()).resolves.toEqual([]);
    expect(github.fetchRulesetReach).toHaveBeenCalledTimes(1);
    expect(github.fetchRulesetReach).toHaveBeenCalledWith({
      repo: "api",
      rulesetId: RULESET,
    });
  });
});

describe("list: guarded-branch", () => {
  const listBranches = async (typed?: string) =>
    (
      await perimeter.list({
        type: "guarded-branch",
        context: CREDENTIALS,
        repo: "api",
        typed,
      })
    ).map(({ key }) => key);

  beforeEach(() => {
    github.listProtectionPatterns.mockResolvedValue(["main", "hotfix/*"]);
    github.listRulesetBranches.mockResolvedValue([
      "main",
      "develop",
      "release/*",
    ]);
    // What `release/*` covers.
    github.fetchBranchRulesets.mockImplementation(async ({ branch }) =>
      branch.startsWith("release/") ? [newRuleset(RULESET)] : []
    );
    github.fetchBypassAllowances.mockImplementation(async (ref) => {
      throw new BranchNotProtectedError(ref, ref.branch !== "release/2026.10");
    });
  });

  it("lists the branches that rules and rulesets name, once each", async () => {
    await expect(listBranches()).resolves.toEqual(["main", "develop"]);
  });

  it("lists a typed branch that a ruleset's wildcard pattern covers", async () => {
    await expect(listBranches("release/2026.10")).resolves.toEqual([
      "main",
      "develop",
      "release/2026.10",
    ]);
  });

  it.each([
    ["part of a branch's name", "release/2026"],
    ["a branch nothing guards", "feature/login"],
    ["what can't be a branch", "release/"],
    ["nothing yet", ""],
  ])("doesn't list %s", async (_case, typed) => {
    await expect(listBranches(typed)).resolves.toEqual(["main", "develop"]);
  });

  it("doesn't list a typed branch whose reviews the organization's ruleset requires", async () => {
    github.fetchBranchRulesets.mockResolvedValue([
      newRuleset(RULESET),
      newRuleset(OTHER_RULESET, { isRepositoryOwned: false }),
    ]);

    await expect(listBranches("release/2026.10")).resolves.toEqual([
      "main",
      "develop",
    ]);
  });

  it.each([
    ["a wildcard rule also guards", new WildcardRuleError(BRANCH)],
    ["requires no reviews", new ReviewsNotRequiredError(BRANCH)],
  ])("doesn't list a typed branch that %s", async (_case, error) => {
    github.fetchBranchRulesets.mockResolvedValue([]);
    github.fetchBypassAllowances.mockRejectedValue(error);

    await expect(listBranches("release/2026.10")).resolves.toEqual([
      "main",
      "develop",
    ]);
  });

  it("fails when GitHub can't be asked about the typed branch", async () => {
    github.fetchBranchRulesets.mockRejectedValue(
      new MissingPermissionsError(["metadata=read"])
    );

    const data = await connectorError(() => listBranches("release/2026.10"));

    expect(data.type).toBe("insufficient_privileges");
  });
});

describe("list", () => {
  const bypassAllowance = {
    type: "bypass-allowance" as const,
    context: CREDENTIALS,
    ...BRANCH,
    login: LOGIN,
  };

  it("reads a listed user as one item", async () => {
    readsInTurn(withLogin(OTHERS, "OctoCat"));

    await expect(perimeter.list(bypassAllowance)).resolves.toEqual([
      { key: LOGIN, value: LOGIN },
    ]);
    expect(github.fetchBypassAllowances).toHaveBeenCalledWith(BRANCH);
  });

  it("reads a user who isn't listed as none", async () => {
    readsInTurn(OTHERS);

    await expect(perimeter.list(bypassAllowance)).resolves.toEqual([]);
  });

  it("refuses to read a branch it couldn't grant on", async () => {
    github.fetchBypassAllowances.mockRejectedValue(
      new WildcardRuleError(BRANCH)
    );

    const data = await connectorError(() => perimeter.list(bypassAllowance));

    expect(data.payload.reason).toBe("wildcard_rule");
  });

  it("lists the branches with a rule of their own, leaving out wildcard rules", async () => {
    github.listProtectionPatterns.mockResolvedValue([
      "main",
      "release/*",
      "release/2026.10",
      "[ab]*",
    ]);

    await expect(
      perimeter.list({
        type: "protected-branch",
        context: CREDENTIALS,
        repo: "api",
      })
    ).resolves.toEqual([
      { key: "main", value: "main" },
      { key: "release/2026.10", value: "release/2026.10" },
    ]);
    expect(github.listProtectionPatterns).toHaveBeenCalledWith({ repo: "api" });
  });
});
