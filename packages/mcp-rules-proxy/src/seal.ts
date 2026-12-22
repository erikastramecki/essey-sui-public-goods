// Sealed-at-rest storage for the owner's limits and running totals: XChaCha20-Poly1305 (24-byte nonce),
// XChaCha20-Poly1305 AEAD for sealing local policy limits. The key is generated locally by `init` (mode 0600).
import { xchacha20poly1305 } from "@noble/ciphers/chacha.js";
import { randomBytes } from "node:crypto";
import { readFileSync, writeFileSync, existsSync, chmodSync } from "node:fs";

export function loadKey(path: string): Uint8Array {
  return Uint8Array.from(Buffer.from(readFileSync(path, "utf8").trim(), "hex"));
}
export function newKey(path: string) {
  if (existsSync(path)) throw new Error(`${path} exists; refusing to overwrite`);
  writeFileSync(path, Buffer.from(randomBytes(32)).toString("hex") + "\n", { mode: 0o600 });
  chmodSync(path, 0o600);
}
export function seal(key: Uint8Array, obj: unknown, aad: string): string {
  const nonce = randomBytes(24);
  const ct = xchacha20poly1305(key, nonce, new TextEncoder().encode(aad)).encrypt(
    new TextEncoder().encode(JSON.stringify(obj)),
  );
  return Buffer.concat([nonce, Buffer.from(ct)]).toString("base64");
}
export function open<T = any>(key: Uint8Array, b64: string, aad: string): T {
  const b = Buffer.from(b64, "base64");
  const pt = xchacha20poly1305(key, b.subarray(0, 24), new TextEncoder().encode(aad)).decrypt(b.subarray(24));
  return JSON.parse(new TextDecoder().decode(pt));
}
