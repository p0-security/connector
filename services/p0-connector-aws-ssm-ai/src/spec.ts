import { spec as commandSpec } from "./accesses/command/definition.ts";
import { spec as sessionSpec } from "./accesses/session/definition.ts";

export const connectorSpec = {
  session: sessionSpec,
  command: commandSpec,
};
