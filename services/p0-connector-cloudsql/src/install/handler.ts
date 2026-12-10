import {
  type AnyConnectorTRPCInstance,
  ConnectorError,
  withRouteLogging,
} from "@p0security/connector-core";

import { loadClients } from "../clients.ts";
import { toSqlAdminError } from "../util.ts";
import {
  type CloudSqlHostname,
  type HostnameInput,
  hostnameInput,
} from "./definition.ts";

type DatabaseInstance = {
  dnsNames?: { connectionType?: string | null; name?: string | null }[];
  ipAddresses?: { type?: string | null; ipAddress?: string | null }[];
};

/**
 * Picks the address P0 connects to: the Private Service Connect DNS name, else
 * the private IP.
 */
export const toCloudSqlHostname = (instance: DatabaseInstance) => {
  // The PSC DNS name is canonical across consumer VPCs.
  const pscDnsName = instance.dnsNames?.find(
    (dns) => dns.connectionType === "PRIVATE_SERVICE_CONNECT"
  )?.name;
  if (pscDnsName) return pscDnsName.replace(/\.$/, "");

  // PSA peers to a single VPC, so there is at most one PRIVATE entry.
  return instance.ipAddresses?.find((address) => address.type === "PRIVATE")
    ?.ipAddress;
};

export const fetchCloudSqlHostname = async (
  input: HostnameInput
): Promise<CloudSqlHostname> => {
  const { projectId, instanceId } = input;
  const clients = await loadClients();
  const instance = await clients.sqladmin.instances
    .get({ project: projectId, instance: instanceId })
    .then(({ data }) => data)
    .catch((error: unknown) => {
      throw toSqlAdminError(
        error,
        `instance '${instanceId}' in project '${projectId}'`,
        { projectId, instanceId }
      );
    });

  const hostname = toCloudSqlHostname(instance);
  if (!hostname) {
    throw new ConnectorError({
      type: "validation_error",
      message: `CloudSQL instance '${instanceId}' in project '${projectId}' has no reachable endpoint: no Private Service Connect DNS name and no private IP address.`,
      payload: { projectId, instanceId },
    });
  }
  return { hostname };
};

/**
 * Lets P0 look up an instance's hostname with the connector's own sqladmin
 * access, so P0's service account needs no Cloud SQL permission.
 */
export const router = (t: AnyConnectorTRPCInstance) => {
  const procedure = withRouteLogging(t.procedure);
  return t.router({
    get: procedure
      .input(hostnameInput.parse)
      .query(async ({ input, ctx }): Promise<CloudSqlHostname> => {
        const result = await fetchCloudSqlHostname(input);
        ctx.logger.info(
          { ...input, ...result },
          "resolved the CloudSQL instance hostname"
        );
        return result;
      }),
  });
};
