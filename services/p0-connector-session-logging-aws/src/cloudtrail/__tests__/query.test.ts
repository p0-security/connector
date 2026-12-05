import type { CloudTrailLogQuery } from "@p0security/connector-core";
import { ConnectorError } from "@p0security/connector-core";
import { describe, expect, it } from "vitest";

import {
  ACCOUNT,
  federatedQuery,
  iamUserQuery,
  idcQuery,
} from "../../__tests__/fixtures.ts";
import { composeInsightsQuery } from "../query.ts";
import { pushdownEventSources } from "../services.ts";

describe("composeInsightsQuery", () => {
  it("matches an Identity Center session by role pattern and session name", () => {
    expect(composeInsightsQuery(idcQuery)).toBe(
      [
        "fields @timestamp, @message",
        `| filter recipientAccountId = "${ACCOUNT}"`,
        `| filter userIdentity.arn =~ /(?i)^arn:aws[a-z-]*:sts::${ACCOUNT}:assumed-role\\/AWSReservedSSO_P0Grant_7f3a9c_[^\\/]*\\/alice@example\\.com$/`,
        '| filter eventSource in ["s3.amazonaws.com"]',
        "| limit 10000",
      ].join("\n")
    );
  });

  it("matches an exact role name with any session", () => {
    const query = composeInsightsQuery({
      ...idcQuery,
      identity: { kind: "assumed-role", roleName: "P0Role.v2" },
      actions: undefined,
    });
    expect(query).toContain(`assumed-role\\/P0Role\\.v2\\/[^\\/]+$/`);
    expect(query).not.toContain("eventSource");
  });

  it("matches a pooled role by source identity", () => {
    const query = composeInsightsQuery(federatedQuery);
    expect(query).toContain(
      'userIdentity.sessionContext.sourceIdentity = "bob@example.com"'
    );
    expect(query).toContain(`assumed-role\\/P0GrantPool\\/[^\\/]+$/`);
    expect(query).toContain('eventSource in ["ec2.amazonaws.com"]');
  });

  it("matches an IAM user by name and account", () => {
    expect(composeInsightsQuery(iamUserQuery)).toBe(
      [
        "fields @timestamp, @message",
        `| filter recipientAccountId = "${ACCOUNT}"`,
        '| filter userIdentity.type = "IAMUser"',
        `| filter userIdentity.accountId = "${ACCOUNT}"`,
        '| filter userIdentity.userName = "p0-carol"',
        "| limit 10000",
      ].join("\n")
    );
  });

  it("escapes quotes and regex syntax and refuses line breaks", () => {
    const query = composeInsightsQuery({
      ...federatedQuery,
      identity: { kind: "source-identity", value: 'a"b\\c' },
    });
    expect(query).toContain(
      'userIdentity.sessionContext.sourceIdentity = "a\\"b\\\\c"'
    );
    expect(() =>
      composeInsightsQuery({
        ...federatedQuery,
        identity: { kind: "source-identity", value: "a\n| limit 1" },
      })
    ).toThrow(ConnectorError);
    expect(
      composeInsightsQuery({
        ...idcQuery,
        identity: {
          kind: "assumed-role",
          roleName: "r",
          sessionName: "x/.*",
        },
      })
    ).toContain("\\/r\\/x\\/\\.\\*$/");
  });
});

/**
 * The regex literals of a query's `=~` filters, delimiters excluded. Logs
 * Insights ends a literal at the first unescaped `/`, character class or not.
 */
const regexLiterals = (query: string) =>
  query.split("\n").flatMap((line): { body: string; rest?: string }[] => {
    const start = line.indexOf("=~ /");
    if (start < 0) return [];
    const body = line.slice(start + 4);
    for (let i = 0; i < body.length; i++) {
      if (body[i] === "\\") i++;
      else if (body[i] === "/")
        return [{ body: body.slice(0, i), rest: body.slice(i + 1) }];
    }
    return [{ body }];
  });

describe("composeInsightsQuery regex literals", () => {
  const identities: CloudTrailLogQuery["identity"][] = [
    { kind: "assumed-role", roleName: "P0Role/x", sessionName: "a/b" },
    { kind: "assumed-role", roleName: "P0Role" },
    {
      kind: "assumed-role",
      roleNamePattern: "AWSReservedSSO_*/?",
      sessionName: "s",
    },
    { kind: "assumed-role", roleNamePattern: "P0*" },
    {
      kind: "source-identity",
      roleName: "Billing/x",
      value: "bob@example.com",
    },
  ];

  it.each(identities)(
    "holds no unescaped / inside the literal: %o",
    (identity) => {
      const query = composeInsightsQuery({ ...idcQuery, identity });
      const literals = regexLiterals(query);
      // One literal to check, so that the loop below can't pass on none.
      expect(literals).toHaveLength(1);
      for (const { body, rest } of literals) {
        // The first unescaped `/` is the closing delimiter, the line's last.
        expect(rest).toBe("");
        expect(body.endsWith("$")).toBe(true);
      }
    }
  );

  it("writes no regex literal for a source identity without a role", () => {
    const query = composeInsightsQuery({
      ...idcQuery,
      identity: { kind: "source-identity", value: "bob@example.com" },
    });
    expect(regexLiterals(query)).toEqual([]);
    expect(query).not.toContain("=~");
    expect(query).toContain(
      '| filter userIdentity.sessionContext.sourceIdentity = "bob@example.com"'
    );
  });

  it("scans for the closing delimiter the way Logs Insights does", () => {
    expect(regexLiterals("| filter a =~ /(?i)^x[^/]+$/")[0]?.rest).toBe("]+$/");
  });
});

describe("pushdownEventSources", () => {
  it("names each service once, and gives up on wildcards and unknown services", () => {
    expect(
      pushdownEventSources(["s3:GetObject", "s3:Put*", "cloudwatch:Get*"])
    ).toEqual(["monitoring.amazonaws.com", "s3.amazonaws.com"]);
    expect(pushdownEventSources(["*"])).toBeUndefined();
    expect(pushdownEventSources(["s3*:Get*"])).toBeUndefined();
    expect(pushdownEventSources(["execute-api:Invoke"])).toBeUndefined();
  });
});
