import { createClients } from "@p0security/connector-gcloud-common";

import { memoizeAsync } from "./util.ts";

// Created once per process and reused: GoogleAuth refreshes its own token.
export const loadClients = memoizeAsync(createClients);
