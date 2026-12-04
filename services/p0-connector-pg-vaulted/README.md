# p0-connector-pg-vaulted

> **Not usable yet.** Install validation is a stub that throws, and the `role` and `sql` accesses
> can't sign in to a database yet. See [Not implemented yet](#not-implemented-yet).

Vaulted PostgreSQL connector, for PostgreSQL on AWS RDS that does not use IAM database
authentication. For each access grant, the connector is to create a PostgreSQL login of the
grant's own and store its password in the customer's AWS Secrets Manager.

It will ship only as an AWS Lambda container image. Each connector belongs to one VPC, whose id
scopes the secrets it can write.

## Terms

- **Target**: one PostgreSQL instance or cluster P0 manages. Its id in P0 is the target id.
- **Manager**: the database login the connector uses for management operations. Its credential
  never reaches P0.
- **Manager secret**: the AWS Secrets Manager secret that holds one target's manager username,
  password and host. The connector only reads it.
- **Grantable role**: a role the manager can grant, so one a grant can be approved for. From
  PostgreSQL 16 that is a role it holds `ADMIN OPTION` on. Before 16, `CREATEROLE` also lets it
  grant any role that is not superuser.
- **Grant key**: 32 lowercase hex digits, derived by P0 from the target and the principal.
- **Grant login**: a login role named `p0v_<grant key>`, shared by one principal's active grants
  on one target.
- **Grant secret**: the AWS Secrets Manager secret that holds one grant login's password, named
  `<grantSecretPrefix>/<grant login>`. The connector writes it and never reads it back.

## Contract

The router namespace is `pg-vaulted`. The P0 control plane imports the contract from
`@p0security/p0-connector-pg-vaulted/connector`, which loads no handler.

### Install validation

`pg-vaulted.install.validation.get` takes `{ target }` and is to write nothing. The target is
`{ host, port, database, managerSecret }`: the target, the database the manager connects to,
and the target's manager secret.

The manager secret is in one of two forms:

- A secret P0 names. `managerSecret` is its name, with no ARN:
  `p0/install/postgres/<vpc id>/<target id>/p0manager` (`MANAGER_SECRET_NAME_PATTERN`). The
  `<vpc id>` is `vpc-` and 8 to 17 lowercase hex digits, and the `<target id>` is P0's id of the
  target, `^[A-Za-z0-9][A-Za-z0-9-]{0,62}$`. The customer creates this secret.
- A secret RDS manages. `managerSecret` is its full ARN, in the `aws`, `aws-cn` or `aws-us-gov`
  partition: `arn:<partition>:secretsmanager:<region>:<account>:secret:rds!db-<uuid>-<suffix>`,
  or `rds!cluster-` in place of `rds!db-` (`RDS_MANAGER_SECRET_ARN_PATTERN`). The `<uuid>` is
  lowercase, and the `<suffix>` is the 6 letters and digits Secrets Manager adds.

Anything else is refused: the ARN of any other secret, any other name, and a name without its
`p0manager` leaf. The connector's IAM, which the install's Terraform writes, limits which
secrets the connector can read, so a request can name only a secret the customer gave the
connector.

The secret's value is a JSON object with a `username`, a `password` and a `host`. The connector
signs in only when the secret's `host` is the request's host, ignoring case, and its `username`
is the request's manager. A request names the secret and the host separately, so without this
it could send the manager's password to a host the secret is not for. A secret RDS manages
holds no `host`, so for one the connector asks RDS, before it reads the secret, whether the
host is an endpoint of the instance or cluster the secret belongs to. It finds that instance or
cluster by the host's first label, so the host must be RDS's own endpoint, not another DNS name.
This takes `rds:DescribeDBInstances` and `rds:DescribeDBClusters`. The connector reads the
secret in the region its ARN names, or else in its own region.

The operation is to run these checks in order, and a failure names its check in `payload.step`
(`PG_VAULTED_INSTALL_STEPS`):

1. `manager_secret`: the connector reads the manager secret, and its value parses.
2. `sign_in`: the manager authenticates to the target.
3. `create_role`: the manager can create roles (`CREATEROLE`).
4. `signal_backend`: the manager can end other logins' sessions (`pg_signal_backend`).
5. `reassign_owned`: the manager can hand a grant login's objects to a grantable role.

Once every check has passed it returns `{ grantableRoles }`.

### Role and SQL access

The `role` and `sql` accesses are copied from `p0-connector-pg`, with its IAM sign-in and Cloud
SQL support left out. Both run on the resource-hierarchy perimeter: P0 creates an access role that
can't log in, grants it the approved roles (`role`) or schema and table privileges (`sql`), then
grants it to the user's login. They act only on names that start with `p0`, and never on the
manager or a role the manager inherits.

### Shared login

One grant login serves every active grant of one principal on one target. Each grant still gets
its own access role, so only the login is shared. P0 holds a lock on the login for all
the steps of a grant or a revoke, and the connector keeps no state about grants.

- Every request to the `role` and `sql` accesses must carry `grantEndsAt` in its context: the
  latest end among the login's active grants, as an ISO 8601 timestamp with an offset. A request
  without it is refused before the connector connects. A login with no end is never created.
- `identifyUser` only reads. `provisionUser` writes only when it creates the login, or sets a new
  password on a login whose secret is missing.
- Binding moves the login's end. P0 sends the other grants' latest end as `grantEndsAt`, so the
  end follows the latest active grant.
  - `bindAccessResource` sets `LOGIN` and `VALID UNTIL`, so a grant can sign in again with a login
    that a failed `deleteUser` left `NOLOGIN`.
  - `unbindAccessResource` sets only `VALID UNTIL`. Revoke never sets `LOGIN`.
- Every revoke step does nothing if its work is already done, so P0 can retry a failed revoke. It
  revokes a role only if the link is still in place, and a privilege only if its role, schema or
  table still exists.
- P0 calls `deleteUser` only after the last grant leaves. The connector:
  1. Sets the login to `NOLOGIN`.
  2. Ends its open sessions with `pg_terminate_backend`. Install validation checks that the
     manager can do this (`signal_backend`), so `deleteUser` does not check again. If a
     session does not end, the connector still drops the login, then the call fails.
  3. Drops the login.

  `VALID UNTIL` and `REVOKE` act only at the next sign-in or statement, so step 2 is what ends
  access.

### Grant secret

- Every request to the `role` and `sql` accesses must also carry `grantSecretPrefix`:
  `p0/secrets/postgres/<vpc id>/<target id>` (`GRANT_SECRET_PREFIX_PATTERN`). The connector
  names the login's secret `<grantSecretPrefix>/<grant login>`, so a secret can hold only its own
  login's password. P0 gives the requester read access to that secret. The secret is in the
  manager secret's region: the one an RDS-managed secret's ARN names, or else the connector's own.
- `createUser` generates a 256-bit password, writes it to the grant secret as a binary value, then
  creates the login with it. It sends PostgreSQL the SCRAM-SHA-256 verifier, not the password, so
  the password never reaches the server's statement log. If either step fails, the connector
  deletes the secret. Secrets Manager finishes a delete a few seconds after it returns and
  refuses the name until then, so `createUser` retries for up to 15 seconds.
- A login whose secret is missing counts as missing: `provisionUser` sets a new password and
  writes a new secret. Nobody can have read the old password. A login whose secret exists keeps its
  password, so other grants that share it are not cut off.
- `deleteUser` deletes the secret after it drops the login, even when a session did not end.
- The connector's IAM, which the install's Terraform writes, needs `CreateSecret`,
  `PutSecretValue`, `DescribeSecret` and `DeleteSecret` on `p0/secrets/postgres/<vpc id>/*`, and
  nothing that reads a value there.

## Not implemented yet

- `install.validation.get` parses its input and then throws
  `pg-vaulted install.validation.get is not implemented`.
- The manager can't sign in on RDS. The client throws
  `pg-vaulted manager sign-in is not implemented`, because nothing reads the manager secret yet.
- The manager secret's value has no format yet.
- The package depends on no Secrets Manager client.
- No image is built: the service is not in `.github/workflows/docker.yaml`.
