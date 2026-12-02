import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { loadRootEnvironment, rootEnvPath } from "./env.js";

const originalEnv = new Map<string, string | undefined>();

afterEach(() => {
  for (const [key, value] of originalEnv) {
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
  originalEnv.clear();
});

describe("root environment loading", () => {
  it("resolves the repository root from source and production module locations", () => {
    expect(rootEnvPath("file:///repo/apps/api/src/env.js")).toBe("/repo/.env");
    expect(rootEnvPath("file:///repo/apps/api/dist/env.js")).toBe("/repo/.env");
  });

  it("loads dotenv values without overriding deployment environment variables", () => {
    const directory = mkdtempSync(join(tmpdir(), "crytex-env-"));
    const file = join(directory, ".env");
    const suffix = crypto.randomUUID().replaceAll("-", "");
    const fileKey = `CRYPTEX_ENV_FILE_${suffix}`;
    const existingKey = `CRYPTEX_ENV_EXISTING_${suffix}`;

    originalEnv.set(fileKey, process.env[fileKey]);
    originalEnv.set(existingKey, process.env[existingKey]);
    process.env[existingKey] = "deployment-value";
    writeFileSync(file, `${fileKey}=loaded-from-file\n${existingKey}=file-value\n`);

    try {
      loadRootEnvironment(file);
      expect(process.env[fileKey]).toBe("loaded-from-file");
      expect(process.env[existingKey]).toBe("deployment-value");
    } finally {
      rmSync(directory, { recursive: true, force: true });
    }
  });
});
