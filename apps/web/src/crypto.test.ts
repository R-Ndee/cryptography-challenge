import { describe, expect, it } from "vitest";
import { aesDecrypt, aesEncrypt, createAesKeyWraps, createKeyBackup, decodeBase64Url, generateAesKey, generateRsaKeyPair, rewrapAesKey, restoreKeyBackup, unwrapAesKey, wrapAesKey } from "./crypto";
import { isValidUsername } from "./registration";

describe("CRYPTEX Web Crypto", () => {
  it("encrypts and decrypts a real AES-256-GCM message", async () => {
    const key = await generateAesKey();
    const encrypted = await aesEncrypt(key, "hello CRYPTEX", "CRYPTEX/test");
    const decrypted = await aesDecrypt(key, encrypted.ciphertext, encrypted.iv, "CRYPTEX/test");
    expect(decrypted).toBe("hello CRYPTEX");
  });

  it("rejects modified AES-GCM ciphertext", async () => {
    const key = await generateAesKey();
    const encrypted = await aesEncrypt(key, "integrity test", "CRYPTEX/test");
    const bytes = Uint8Array.from(atob(encrypted.ciphertext.replaceAll("-", "+").replaceAll("_", "/")), (c) => c.charCodeAt(0));
    bytes[0] ^= 1;
    const modified = btoa(String.fromCharCode(...bytes)).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
    await expect(aesDecrypt(key, modified, encrypted.iv, "CRYPTEX/test")).rejects.toBeDefined();
  });

  it("creates a non-extractable AES key and wraps it for authorized recipients", async () => {
    const owner = await generateRsaKeyPair();
    const member = await generateRsaKeyPair();
    const removed = await generateRsaKeyPair();
    const { key, wraps } = await createAesKeyWraps([
      { userId: "owner", publicKey: owner.publicKey },
      { userId: "member", publicKey: member.publicKey }
    ]);
    expect(key.extractable).toBe(false);
    const restored = await unwrapAesKey(member.privateKey, wraps[1].wrappedKey);
    const encrypted = await aesEncrypt(restored, "wrapped key", "CRYPTEX/wrap");
    expect(await aesDecrypt(restored, encrypted.ciphertext, encrypted.iv, "CRYPTEX/wrap")).toBe("wrapped key");
    await expect(unwrapAesKey(removed.privateKey, wraps[1].wrappedKey)).rejects.toBeDefined();
    await expect(wrapAesKey(member.publicKey, key)).rejects.toThrow("Non-extractable AES keys");
  }, 15000);

  it("re-wraps a non-extractable group key from its owner's RSA wrap", async () => {
    const owner = await generateRsaKeyPair();
    const memberB = await generateRsaKeyPair();
    const memberC = await generateRsaKeyPair();
    const { key, wraps } = await createAesKeyWraps([{ userId: "owner", publicKey: owner.publicKey }]);
    expect(key.extractable).toBe(false);
    const wrapB = await rewrapAesKey(owner.privateKey, wraps[0].wrappedKey, memberB.publicKey);
    const wrapC = await rewrapAesKey(owner.privateKey, wraps[0].wrappedKey, memberC.publicKey);
    const aad = "CRYPTEX/group-epoch/new";
    const encrypted = await aesEncrypt(key, "active members only", aad);

    for (const [privateKey, wrap] of [[memberB.privateKey, wrapB], [memberC.privateKey, wrapC]] as const) {
      const restoredKey = await unwrapAesKey(privateKey, wrap);
      expect(await aesDecrypt(restoredKey, encrypted.ciphertext, encrypted.iv, aad)).toBe("active members only");
    }
  }, 15000);

  it("keeps historical messages readable to active members but denies a revoked member the new epoch key", async () => {
    const owner = await generateRsaKeyPair();
    const revokedMember = await generateRsaKeyPair();
    const oldEpoch = await createAesKeyWraps([
      { userId: "owner", publicKey: owner.publicKey },
      { userId: "revoked", publicKey: revokedMember.publicKey }
    ]);
    const newEpoch = await createAesKeyWraps([{ userId: "owner", publicKey: owner.publicKey }]);
    const oldAad = "CRYPTEX/group/epoch-1/history";
    const newAad = "CRYPTEX/group/epoch-2/new-message";
    const oldMessage = await aesEncrypt(oldEpoch.key, "historical message", oldAad);
    const newMessage = await aesEncrypt(newEpoch.key, "new epoch message", newAad);

    const ownerOldKey = await unwrapAesKey(owner.privateKey, oldEpoch.wraps[0].wrappedKey);
    const ownerNewKey = await unwrapAesKey(owner.privateKey, newEpoch.wraps[0].wrappedKey);
    expect(await aesDecrypt(ownerOldKey, oldMessage.ciphertext, oldMessage.iv, oldAad)).toBe("historical message");
    expect(await aesDecrypt(ownerNewKey, newMessage.ciphertext, newMessage.iv, newAad)).toBe("new epoch message");
    await expect(unwrapAesKey(revokedMember.privateKey, newEpoch.wraps[0].wrappedKey)).rejects.toBeDefined();
    await expect(aesDecrypt(ownerOldKey, newMessage.ciphertext, newMessage.iv, newAad)).rejects.toBeDefined();
  }, 15000);

  it("uses a distinct random 12-byte IV and ciphertext for repeated plaintext", async () => {
    const key = await generateAesKey();
    const first = await aesEncrypt(key, "same message", "CRYPTEX/nonce");
    const second = await aesEncrypt(key, "same message", "CRYPTEX/nonce");
    expect(first.iv).not.toBe(second.iv);
    expect(first.ciphertext).not.toBe(second.ciphertext);
  });

  it("rejects modified additional authenticated data", async () => {
    const key = await generateAesKey();
    const encrypted = await aesEncrypt(key, "AAD test", "CRYPTEX/valid-aad");
    await expect(aesDecrypt(key, encrypted.ciphertext, encrypted.iv, "CRYPTEX/changed-aad")).rejects.toBeDefined();
  });

  it("creates a 24-character Base64URL salt and recovers the private key from the backup", async () => {
    const pair = await generateRsaKeyPair();
    const backup = await createKeyBackup(pair.privateKey, "test backup passphrase");

    expect(backup.salt).toMatch(/^[A-Za-z0-9_-]{24}$/);
    expect(decodeBase64Url(backup.salt)).toHaveLength(18);
    expect(backup.iterations).toBe(600000);

    const restoredPrivateKey = await restoreKeyBackup(
      backup.encryptedPkcs8,
      backup.salt,
      backup.iv,
      backup.iterations,
      "test backup passphrase"
    );
    const { wraps } = await createAesKeyWraps([{ userId: "owner", publicKey: pair.publicKey }]);
    const restoredAesKey = await unwrapAesKey(restoredPrivateKey, wraps[0].wrappedKey);
    const encrypted = await aesEncrypt(restoredAesKey, "backup recovery", "CRYPTEX/backup-test");
    expect(await aesDecrypt(restoredAesKey, encrypted.ciphertext, encrypted.iv, "CRYPTEX/backup-test")).toBe("backup recovery");
  }, 15000);

  it.each(["abc", "A_b.9", "a".repeat(32)])("accepts valid username %s", (username) => {
    expect(isValidUsername(username)).toBe(true);
  });

  it.each(["ab", "a".repeat(33), "has space", "bad-name", "åbc", "abc\n"])("rejects invalid username %s", (username) => {
    expect(isValidUsername(username)).toBe(false);
  });
});
