import { config } from "dotenv";
import { fileURLToPath } from "node:url";

export function rootEnvPath(moduleUrl = import.meta.url): string {
  return fileURLToPath(new URL("../../../.env", moduleUrl));
}

export function loadRootEnvironment(envPath = rootEnvPath()): void {
  config({ path: envPath, override: false });
}

loadRootEnvironment();
