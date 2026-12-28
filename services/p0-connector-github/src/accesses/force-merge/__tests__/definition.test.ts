import { describe, expect, it } from "vitest";

import { spec } from "../definition.ts";

const CREDENTIALS = {
  org: "acme",
  appId: "123456",
  privateKey: {
    manager: "aws",
    secretId: "arn:aws:secretsmanager:us-west-2:123456789012:secret:gh-app-key",
    region: "us-west-2",
  },
};

describe("policy", () => {
  it.each([true, false])(
    "is a repo, a branch, and whether the user can bypass its reviews (%s)",
    (allowed) => {
      const policy = { repo: "api", branch: "main", allowed };
      expect(spec.policy(policy)).toEqual(policy);
    }
  );

  it.each(["release/2026.10", "feature/a/b", "v1.2", "user_name-x"])(
    "takes the branch %s",
    (branch) => {
      expect(spec.policy({ repo: "api", branch, allowed: true }).branch).toBe(
        branch
      );
    }
  );

  // What `git check-ref-format --branch` refuses, and the wildcard characters
  // a protection rule's pattern uses.
  it.each([
    "",
    "release/*",
    "main?",
    "[ab]",
    "a..b",
    "a b",
    "a\tb",
    "a~1",
    "a^1",
    "a:b",
    "a\\b",
    "a@{1}",
    "@",
    "-main",
    "main.",
    "main.lock",
    "release/.hidden",
    "release/v1.lock",
    "/main",
    "main/",
    "a//b",
    ".",
    "..",
  ])("refuses the branch %j", (branch) => {
    expect(() => spec.policy({ repo: "api", branch, allowed: true })).toThrow();
  });

  it("refuses a repo name that could change the URL", () => {
    expect(() =>
      spec.policy({ repo: "..", branch: "main", allowed: true })
    ).toThrow();
  });

  it("requires `allowed` or `lists`", () => {
    expect(() => spec.policy({ repo: "api", branch: "main" })).toThrow();
  });

  it.each([true, false])(
    "is a repo, a branch, its bypass lists, and whether the user is on them (%s)",
    (onLists) => {
      const policy = {
        repo: "api",
        branch: "main",
        lists: ["rule", "10000001"],
        onLists,
      };
      expect(spec.policy(policy)).toEqual(policy);
    }
  );

  it.each([[[]], [["rules"]], [["../1"]], [["012"]]])(
    "refuses the lists %j",
    (lists) => {
      expect(() =>
        spec.policy({ repo: "api", branch: "main", lists, onLists: true })
      ).toThrow();
    }
  );

  // A connector from before rulesets has only the `allowed` shape. It has to
  // refuse this one, or a revoke would leave the user on a ruleset's list.
  it("has no `allowed` beside `lists`", () => {
    expect(
      spec.policy({
        repo: "api",
        branch: "main",
        lists: ["rule"],
        onLists: false,
        allowed: true,
      })
    ).not.toHaveProperty("allowed");
  });
});

describe("listerQuery", () => {
  it("reads one user's bypass of one branch", () => {
    const query = {
      type: "bypass-allowance",
      context: CREDENTIALS,
      repo: "api",
      branch: "release/2026.10",
      login: "octocat",
    };
    expect(spec.listerQuery(query)).toEqual(query);
  });

  it("lists one repo's protected branches", () => {
    const query = {
      type: "protected-branch",
      context: CREDENTIALS,
      repo: "api",
    };
    expect(spec.listerQuery(query)).toEqual(query);
  });

  it("reads the bypass lists that guard one branch", () => {
    const query = {
      type: "bypass-list",
      context: CREDENTIALS,
      repo: "api",
      branch: "release/2026.10",
      login: "octocat",
    };
    expect(spec.listerQuery(query)).toEqual(query);
  });

  it("lists what one branch's rulesets cover", () => {
    const query = {
      type: "ruleset-branch",
      context: CREDENTIALS,
      repo: "api",
      branch: "release/2026.10",
    };
    expect(spec.listerQuery(query)).toEqual(query);
  });

  // It's what someone is typing, so it doesn't have to be a branch's name.
  it.each([undefined, "", "release/", "a b"])(
    "lists one repo's guarded branches, having typed %j",
    (typed) => {
      const query = {
        type: "guarded-branch",
        context: CREDENTIALS,
        repo: "api",
        typed,
      };
      expect(spec.listerQuery(query)).toEqual(query);
    }
  );

  it("answers the shared user lookups", () => {
    const query = { type: "account", context: CREDENTIALS, login: "octocat" };
    expect(spec.listerQuery(query)).toEqual(query);
  });

  it("refuses a wildcard branch", () => {
    expect(() =>
      spec.listerQuery({
        type: "bypass-allowance",
        context: CREDENTIALS,
        repo: "api",
        branch: "release/*",
        login: "octocat",
      })
    ).toThrow();
  });
});
