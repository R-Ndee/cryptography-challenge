import { api, refreshAccessToken, setAccessToken } from "./api";
import { importPublicRsa, restoreKeyBackup } from "./crypto";

export type AccountProfile = {
  id: string;
  email: string;
  username: string;
  displayName: string;
  publicKey: { id: string; spkiBase64Url: string; algorithm: string } | null;
};

type KeyBackup = {
  encryptedPkcs8: string;
  salt: string;
  iv: string;
  iterations: number;
  cipherVersion: string;
};

export async function loginSession(login: string, password: string): Promise<AccountProfile> {
  const result = await api<{ accessToken: string }>("/auth/login", {
    method: "POST",
    body: JSON.stringify({ login, password })
  });
  setAccessToken(result.accessToken);
  return api<AccountProfile>("/users/me");
}

export async function bootstrapSession(): Promise<AccountProfile> {
  await refreshAccessToken();
  return api<AccountProfile>("/users/me");
}

export async function restoreAccountKeys(passphrase: string): Promise<{
  account: AccountProfile;
  privateKey: CryptoKey;
  publicKey: CryptoKey;
}> {
  const [account, backup] = await Promise.all([
    api<AccountProfile>("/users/me"),
    api<KeyBackup>("/users/me/key-backup")
  ]);
  if (!account.publicKey?.spkiBase64Url) throw new Error("Account public key is unavailable");
  const [privateKey, publicKey] = await Promise.all([
    restoreKeyBackup(backup.encryptedPkcs8, backup.salt, backup.iv, backup.iterations, passphrase),
    importPublicRsa(account.publicKey.spkiBase64Url)
  ]);
  return { account, privateKey, publicKey };
}

export function requireGroupPublicKey(privateKey: CryptoKey | null, publicKey: CryptoKey | null): CryptoKey {
  if (!privateKey || !publicKey) throw new Error("Unlock your private key before creating a group.");
  return publicKey;
}
