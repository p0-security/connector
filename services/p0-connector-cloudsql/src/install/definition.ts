import { z } from "zod";

export const hostnameInput = z.strictObject({
  projectId: z.string().min(1),
  instanceId: z.string().min(1),
});

export type HostnameInput = z.infer<typeof hostnameInput>;

export type CloudSqlHostname = { hostname: string };
