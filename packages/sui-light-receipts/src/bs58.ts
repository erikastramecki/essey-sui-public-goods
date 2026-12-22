const A = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
export default {
  encode(b: Uint8Array): string {
    let x = 0n;
    for (const v of b) x = (x << 8n) | BigInt(v);
    let s = "";
    while (x > 0n) {
      s = A[Number(x % 58n)] + s;
      x /= 58n;
    }
    for (const v of b) {
      if (v !== 0) break;
      s = "1" + s;
    }
    return s;
  },
  decode(s: string): Uint8Array {
    let x = 0n;
    for (const c of s) {
      const i = A.indexOf(c);
      if (i < 0) throw new Error("bad base58");
      x = x * 58n + BigInt(i);
    }
    const out: number[] = [];
    while (x > 0n) {
      out.unshift(Number(x & 0xffn));
      x >>= 8n;
    }
    for (const c of s) {
      if (c !== "1") break;
      out.unshift(0);
    }
    return Uint8Array.from(out);
  },
};
