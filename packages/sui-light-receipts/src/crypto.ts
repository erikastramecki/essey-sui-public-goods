import { blake2b } from "@noble/hashes/blake2.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { bls12_381 } from "@noble/curves/bls12-381.js";
import bs58 from "./bs58.js";

export const hex = (b: Uint8Array): string => Buffer.from(b).toString("hex");
export const sha256hex = (b: Uint8Array): string => hex(sha256(b));
export const blake = (b: Uint8Array): Uint8Array => blake2b(b, { dkLen: 32 });

/** Sui digest: blake2b-256 over "<TypeName>::" || bcs, encoded in Base58. */
export function suiDigest(typeName: string, bcsBytes: Uint8Array): string {
  const pre = new TextEncoder().encode(typeName + "::");
  const buf = new Uint8Array(pre.length + bcsBytes.length);
  buf.set(pre);
  buf.set(bcsBytes, pre.length);
  return bs58.encode(blake(buf));
}

/** BLS12-381 min-sig verification (signature in G1, public keys in G2) matching Sui authority signatures. */
export function blsVerifyAggregate(sig: Uint8Array, msg: Uint8Array, pubkeys: Uint8Array[]): boolean {
  const ss = bls12_381.shortSignatures;
  const agg = ss.aggregatePublicKeys(pubkeys.map((p) => bls12_381.G2.Point.fromBytes(p)));
  const h = ss.hash(msg);
  return ss.verify(bls12_381.G1.Point.fromBytes(sig), h, agg);
}
