export type RsaKeyPair = CryptoKeyPair;

export function base64Url(bytes: ArrayBuffer | Uint8Array): string {
  const data = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let binary = "";
  data.forEach((byte) => { binary += String.fromCharCode(byte); });
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

export function decodeBase64Url(value: string): Uint8Array {
  const base64 = value.replaceAll("-", "+").replaceAll("_", "/") + "=".repeat((4 - value.length % 4) % 4);
  const binary = atob(base64);
  return Uint8Array.from(binary, (character) => character.charCodeAt(0));
}

function asArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

export async function generateRsaKeyPair(): Promise<RsaKeyPair> {
  return crypto.subtle.generateKey(
    { name: "RSA-OAEP", modulusLength: 3072, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
    true,
    ["encrypt", "decrypt"]
  ) as Promise<CryptoKeyPair>;
}

export async function exportPublicSpki(publicKey: CryptoKey): Promise<string> {
  return base64Url(await crypto.subtle.exportKey("spki", publicKey));
}

export async function importPublicRsa(spki: string): Promise<CryptoKey> {
  return crypto.subtle.importKey("spki", asArrayBuffer(decodeBase64Url(spki)), { name: "RSA-OAEP", hash: "SHA-256" }, false, ["encrypt"]);
}

export async function importPrivateRsa(pkcs8: ArrayBuffer): Promise<CryptoKey> {
  return crypto.subtle.importKey("pkcs8", pkcs8, { name: "RSA-OAEP", hash: "SHA-256" }, true, ["decrypt"]);
}

export async function generateAesKey(): Promise<CryptoKey> {
  return crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}

export async function generateInspectorAesKey(): Promise<CryptoKey> {
  return crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);
}

export async function aesEncrypt(key: CryptoKey, plaintext: string, aadText: string): Promise<{ ciphertext: string; iv: string }> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const aad = asArrayBuffer(new TextEncoder().encode(aadText));
  const plaintextBytes = asArrayBuffer(new TextEncoder().encode(plaintext));
  const encrypted = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: aad, tagLength: 128 }, key, plaintextBytes);
  return { ciphertext: base64Url(encrypted), iv: base64Url(iv) };
}

export async function aesDecrypt(key: CryptoKey, ciphertext: string, iv: string, aadText: string): Promise<string> {
  const decrypted = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: asArrayBuffer(decodeBase64Url(iv)), additionalData: asArrayBuffer(new TextEncoder().encode(aadText)), tagLength: 128 },
    key,
    asArrayBuffer(decodeBase64Url(ciphertext))
  );
  return new TextDecoder().decode(decrypted);
}

export async function exportAesRaw(key: CryptoKey): Promise<ArrayBuffer> {
  return crypto.subtle.exportKey("raw", key);
}

export async function importAesRaw(raw: ArrayBuffer): Promise<CryptoKey> {
  return crypto.subtle.importKey("raw", raw, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}

export async function createAesKeyWraps(recipients: Array<{ userId: string; publicKey: CryptoKey }>): Promise<{
  key: CryptoKey;
  wraps: Array<{ userId: string; wrappedKey: string }>;
}> {
  if (recipients.length === 0) throw new Error("At least one key recipient is required");
  const raw = crypto.getRandomValues(new Uint8Array(32));
  const rawBuffer = asArrayBuffer(raw);
  try {
    const key = await importAesRaw(rawBuffer);
    const wraps = await Promise.all(recipients.map(async ({ userId, publicKey }) => ({
      userId,
      wrappedKey: base64Url(await crypto.subtle.encrypt({ name: "RSA-OAEP" }, publicKey, rawBuffer))
    })));
    return { key, wraps };
  } finally {
    raw.fill(0);
    new Uint8Array(rawBuffer).fill(0);
  }
}

export async function wrapAesKey(publicKey: CryptoKey, aesKey: CryptoKey): Promise<string> {
  if (!aesKey.extractable) {
    throw new Error("Non-extractable AES keys must be re-wrapped from an authorized RSA key wrap");
  }
  const raw = await exportAesRaw(aesKey);
  try {
    return base64Url(await crypto.subtle.encrypt({ name: "RSA-OAEP" }, publicKey, raw));
  } finally {
    new Uint8Array(raw).fill(0);
  }
}

export async function rewrapAesKey(privateKey: CryptoKey, ownWrappedKey: string, recipientPublicKey: CryptoKey): Promise<string> {
  const raw = new Uint8Array(await crypto.subtle.decrypt(
    { name: "RSA-OAEP" },
    privateKey,
    asArrayBuffer(decodeBase64Url(ownWrappedKey))
  ));
  try {
    if (raw.byteLength !== 32) throw new Error("Wrapped group key has an invalid length");
    return base64Url(await crypto.subtle.encrypt({ name: "RSA-OAEP" }, recipientPublicKey, asArrayBuffer(raw)));
  } finally {
    raw.fill(0);
  }
}

export async function unwrapAesKey(privateKey: CryptoKey, wrappedKey: string): Promise<CryptoKey> {
  const raw = await crypto.subtle.decrypt({ name: "RSA-OAEP" }, privateKey, asArrayBuffer(decodeBase64Url(wrappedKey)));
  return importAesRaw(raw);
}

export async function createKeyBackup(privateKey: CryptoKey, passphrase: string): Promise<{ encryptedPkcs8: string; salt: string; iv: string; iterations: number; cipherVersion: string }> {
  const saltBytes = crypto.getRandomValues(new Uint8Array(18));
  const iterations = 600000;
  const baseKey = await crypto.subtle.importKey("raw", asArrayBuffer(new TextEncoder().encode(passphrase)), "PBKDF2", false, ["deriveKey"]);
  const backupKey = await crypto.subtle.deriveKey({ name: "PBKDF2", salt: asArrayBuffer(saltBytes), iterations, hash: "SHA-256" }, baseKey, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  const pkcs8 = await crypto.subtle.exportKey("pkcs8", privateKey);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const encrypted = await crypto.subtle.encrypt({ name: "AES-GCM", iv: asArrayBuffer(iv), tagLength: 128 }, backupKey, pkcs8);
  return { encryptedPkcs8: base64Url(encrypted), salt: base64Url(saltBytes), iv: base64Url(iv), iterations, cipherVersion: "AES-GCM-PBKDF2-SHA256-v1" };
}

export async function restoreKeyBackup(encryptedPkcs8: string, salt: string, iv: string, iterations: number, passphrase: string): Promise<CryptoKey> {
  const baseKey = await crypto.subtle.importKey("raw", asArrayBuffer(new TextEncoder().encode(passphrase)), "PBKDF2", false, ["deriveKey"]);
  const backupKey = await crypto.subtle.deriveKey({ name: "PBKDF2", salt: asArrayBuffer(decodeBase64Url(salt)), iterations, hash: "SHA-256" }, baseKey, { name: "AES-GCM", length: 256 }, false, ["decrypt"]);
  const decrypted = await crypto.subtle.decrypt({ name: "AES-GCM", iv: asArrayBuffer(decodeBase64Url(iv)), tagLength: 128 }, backupKey, asArrayBuffer(decodeBase64Url(encryptedPkcs8)));
  return importPrivateRsa(decrypted);
}

export async function fingerprintSpki(spki: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", asArrayBuffer(decodeBase64Url(spki)));
  return Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, "0")).join("");
}
