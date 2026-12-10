import { ConnectorError, createLogger } from "@p0security/connector-core";
import {
  SecretNotFoundError,
  type SecretRef,
  UnauthorizedError,
  createSecretManagerClient,
} from "@p0security/connector-secret-manager-client";
import awsCaBundle from "aws-ssl-profiles";
import z from "zod";

import { RDS_MANAGER_SECRET_ARN_PATTERN } from "../accesses/common/definition.ts";
import type { PoolConfig, SslConfig } from "../dbclient.ts";
import type { CloudConfig, Endpoint } from "./index.ts";

const logger = createLogger();

/** An error's name, for the log: never its message, which could quote the
 * secret's value. */
const errorName = (error: unknown) =>
  error instanceof Error ? error.name : typeof error;

const managerCredential = z.object({
  username: z.string().min(1),
  password: z.string().min(1),
  host: z.string().min(1),
});

/** The secret's region: the one its ARN names, or else the connector's own,
 * where a secret P0 names lives. */
const secretRegion = (managerSecret: string) => {
  const region =
    RDS_MANAGER_SECRET_ARN_PATTERN.exec(managerSecret)?.groups?.region ??
    process.env.AWS_REGION;
  if (!region) {
    throw new Error("pg-vaulted could not tell the manager secret's region");
  }
  return region;
};

/** The manager secret holds the wrong value: a person must fix it. */
const invalidManagerSecret = (managerSecret: string, problem: string) =>
  new ConnectorError({
    type: "validation_error",
    message: `The manager secret ${managerSecret} ${problem}.`,
    payload: { managerSecret },
  });

/**
 * Reads the manager's username and password from `managerSecret`, in the
 * secret's region, once the secret's host is `host`: a request names the
 * secret and the host apart, so it could otherwise send the password to a
 * host it is not for. Errors leave out the value and the SDK's cause, since
 * either could hold the password.
 */
export const readManagerCredential = async (
  managerSecret: string,
  host: string
) => {
  const secrets = await createSecretManagerClient({
    provider: "aws",
    region: secretRegion(managerSecret),
  });
  const { value } = await secrets
    .getSecretValue({ ref: managerSecret as SecretRef })
    .catch((error: unknown) => {
      if (error instanceof SecretNotFoundError) {
        throw new ConnectorError({
          type: "object_not_found",
          message: `The connector could not find the manager secret ${managerSecret}. Check the manager secret in the P0 install, and that the secret still exists.`,
          // `query` is the field P0 reads off an `object_not_found`
          payload: { query: managerSecret },
        });
      }
      if (error instanceof UnauthorizedError) {
        // A missing permission and bad credentials both arrive here
        logger.warn(
          { managerSecret, reason: errorName(error.cause) },
          "manager secret read refused"
        );
        throw new ConnectorError({
          type: "insufficient_privileges",
          message: `The connector may not read the manager secret ${managerSecret}. Grant the connector's identity secretsmanager:GetSecretValue on that secret, and kms:Decrypt on its KMS key if it uses a customer-managed key.`,
          payload: { managerSecret },
        });
      }
      logger.warn(
        { managerSecret, reason: errorName(error) },
        "manager secret read failed"
      );
      throw new Error("pg-vaulted could not read the manager secret");
    });
  const text = typeof value === "string" ? value : value.toString("utf8");
  let json: unknown;
  try {
    json = JSON.parse(text);
  } catch {
    json = undefined;
  }
  const credential = managerCredential.safeParse(json);
  if (!credential.success) {
    throw invalidManagerSecret(
      managerSecret,
      "must be a JSON object with a username, a password and a host"
    );
  }
  if (credential.data.host.toLowerCase() !== host.toLowerCase()) {
    throw invalidManagerSecret(managerSecret, "is not for the target's host");
  }
  const { username, password } = credential.data;
  return { username, password };
};

/** Returns the manager's password, once the secret's username is the
 * request's too. */
const fetchDbPassword = async (
  endpoint: Pick<Endpoint, "host" | "managerSecret" | "user">
) => {
  const { username, password } = await readManagerCredential(
    endpoint.managerSecret,
    endpoint.host
  );
  if (username !== endpoint.user) {
    throw invalidManagerSecret(
      endpoint.managerSecret,
      "is not for the target's manager username"
    );
  }
  return password;
};

const sslConfig = async (): Promise<SslConfig> => {
  return {
    rejectUnauthorized: true,
    ca: awsCaBundle.ca,
  };
};

const poolEnvSchema = z.object({
  DB_POOL_MIN: z.coerce.number().optional().default(1),
  DB_POOL_MAX: z.coerce.number().optional(),
  // Unless there are many databases on the same VPC there is no reason to terminate the connections quickly,
  // so we go for 10 minutes. Gives much quicker responses when db connections can be reused.
  DB_POOL_IDLE_TIMEOUT: z.coerce
    .number()
    .optional()
    .default(10 * 60 * 1000),
  // We've observed particularly on (VPC) cold starts that these times can be
  // a quite a bit longer than originally anticipated, so we sacrifice some time to error
  // to avoid the frequent false negatives we were getting.
  DB_CONNECTION_TIMEOUT: z.coerce
    .number()
    .optional()
    .default(10 * 1000),
});

const poolConfig = async (): Promise<PoolConfig> => {
  const { data, error } = poolEnvSchema.safeParse(process.env);
  if (error) {
    throw new Error("Invalid aws.poolConfig env vars", { cause: error });
  }

  return {
    min: data.DB_POOL_MIN,
    max: data.DB_POOL_MAX,
    idleTimeoutMillis: data.DB_POOL_IDLE_TIMEOUT,
    acquireTimeoutMillis: data.DB_CONNECTION_TIMEOUT,
  };
};

/** Grant secrets live in the manager secret's region. */
const secretManager = async (managerSecret: string) =>
  await createSecretManagerClient({
    provider: "aws",
    region: secretRegion(managerSecret),
  });

export const awsRdsConfig: CloudConfig = {
  fetchDbPassword,
  poolConfig,
  sslConfig,
  secretManager,
};
