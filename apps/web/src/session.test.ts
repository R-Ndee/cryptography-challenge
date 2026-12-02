import { beforeEach, describe, expect, it, vi } from "vitest";
import { createAesKeyWraps, createKeyBackup, exportPublicSpki, generateRsaKeyPair, unwrapAesKey } from "./crypto";
import { requireGroupPublicKey, restoreAccountKeys, type AccountProfile } from "./session";
import { api } from "./api";

vi.mock("./api", () => ({
  api: vi.fn(),
  refreshAccessToken: vi.fn(),
  setAccessToken: vi.fn()
}));

const mockedApi = vi.mocked(api);

describe("account key recovery", () => {
  beforeEach(() => mockedApi.mockReset());

  it("restores the private key and imports the account public key from API data", async () => {
    const pair = await generateRsaKeyPair();
    const publicSpki = await exportPublicSpki(pair.publicKey);
    const backup = await createKeyBackup(pair.privateKey, "valid backup passphrase");
    const account: AccountProfile = {
      id: "user-1",
      email: "alice@example.test",
      username: "alice",
      displayName: "Alice",
      publicKey: { id: "public-key-1", spkiBase64Url: publicSpki, algorithm: "RSA-OAEP-3072-SHA256" }
    };
    mockedApi.mockImplementation(async (path) => path === "/users/me" ? account : backup);

    const restored = await restoreAccountKeys("valid backup passphrase");
    const { key: aesKey, wraps } = await createAesKeyWraps([{ userId: "user-1", publicKey: restored.publicKey }]);
    const unwrapped = await unwrapAesKey(restored.privateKey, wraps[0].wrappedKey);

    expect(restored.account.id).toBe(account.id);
    expect(unwrapped.algorithm.name).toBe("AES-GCM");
    expect(mockedApi).toHaveBeenCalledWith("/users/me");
    expect(mockedApi).toHaveBeenCalledWith("/users/me/key-backup");
  }, 15000);

  it("requires both private and public keys before allowing group creation", async () => {
    const publicKey = ({} as CryptoKey);
    expect(() => requireGroupPublicKey(null, publicKey)).toThrow("Unlock your private key");
    expect(() => requireGroupPublicKey(publicKey, null)).toThrow("Unlock your private key");
    expect(requireGroupPublicKey(publicKey, publicKey)).toBe(publicKey);
  });
});
