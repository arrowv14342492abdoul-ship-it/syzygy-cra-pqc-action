// packages/syzygy-cra-pqc-action/src/actionEntry.mjs
import fs2 from "node:fs";
import path2 from "node:path";

// packages/syzygy-cra-pqc-action/src/index.mjs
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

// packages/syzygy-cra-pqc-action/node_modules/@noble/hashes/utils.js
function isBytes(a) {
  return a instanceof Uint8Array || ArrayBuffer.isView(a) && a.constructor.name === "Uint8Array" && "BYTES_PER_ELEMENT" in a && a.BYTES_PER_ELEMENT === 1;
}
var atitle = (title) => title ? `"${title}" ` : "";
function anumber(n, title = "") {
  if (typeof n !== "number")
    throw new TypeError(atitle(title) + "expected number, got " + typeof n);
  if (!Number.isSafeInteger(n) || n < 0)
    throw new RangeError(atitle(title) + "expected integer >= 0, got " + n);
  return n;
}
function abool(value, title = "") {
  if (typeof value !== "boolean")
    throw new TypeError(atitle(title) + "expected boolean, got type=" + typeof value);
  return value;
}
function abytes(value, length, title = "") {
  if (isBytes(value) && (length === void 0 || value.length === length))
    return value;
  if (length !== void 0)
    anumber(length, "length");
  const bytes = isBytes(value);
  const ofLen = length !== void 0 ? ` of length ${length}` : "";
  const got = bytes ? `length=${value.length}` : `type=${typeof value}`;
  const message = atitle(title) + "expected Uint8Array" + ofLen + ", got " + got;
  if (!bytes)
    throw new TypeError(message);
  throw new RangeError(message);
}
function ahash(h) {
  if (typeof h !== "function" || typeof h.create !== "function")
    throw new TypeError("expected hash wrapped by utils.createHasher");
  if (Object.prototype.hasOwnProperty.call(h, "tupleMode") && h.tupleMode)
    throw new TypeError("expected a byte-stream hash");
  anumber(h.outputLen);
  anumber(h.blockLen);
  if (h.outputLen < 1 || h.blockLen < 1)
    throw new Error("hash blockLen / outputLen must be >= 1");
}
var hasHexBuiltin = /* @__PURE__ */ (() => (
  // @ts-ignore
  typeof Uint8Array.from([]).toHex === "function" && typeof Uint8Array.fromHex === "function"
))();
var hexes = /* @__PURE__ */ Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, "0"));
function bytesToHex(bytes) {
  abytes(bytes);
  if (hasHexBuiltin)
    return bytes.toHex();
  const batch = [];
  let hex = "";
  for (const byte of bytes) {
    batch.push(hexes[byte]);
    if (batch.length === 4096) {
      hex += batch.join("");
      batch.length = 0;
    }
  }
  return hex + batch.join("");
}
function concatBytes(...arrays) {
  let sum = 0;
  for (let i = 0; i < arrays.length; i++) {
    const a = arrays[i];
    abytes(a);
    sum += a.length;
  }
  const res = new Uint8Array(sum);
  for (let i = 0, pad = 0; i < arrays.length; i++) {
    const a = arrays[i];
    res.set(a, pad);
    pad += a.length;
  }
  return res;
}
function randomBytes(bytesLength = 32) {
  anumber(bytesLength, "bytesLength");
  const cr = typeof globalThis === "object" ? globalThis.crypto : null;
  if (typeof cr?.getRandomValues !== "function")
    throw new Error("crypto.getRandomValues must be defined");
  if (bytesLength > 65536)
    throw new RangeError(`"bytesLength" expected <= 65536, got ${bytesLength}`);
  return cr.getRandomValues(new Uint8Array(bytesLength));
}

// packages/syzygy-cra-pqc-action/node_modules/@noble/hashes/sha3.js
var SHA3_IOTA = /* @__PURE__ */ (() => {
  const t = new Int32Array(48);
  for (let round = 0, R = 1; round < 24; round++) {
    for (let j = 0; j < 7; j++) {
      R = (R << 1 ^ (R >> 7) * 113) & 255;
      if (R & 2) {
        if (j === 0)
          t[round] ^= 1;
        else
          t[round + 24] ^= 1 << (1 << j - 1) - 1;
      }
    }
  }
  return t;
})();
var rotl = (x, s) => x << s | x >>> 32 - s;
function _keccakP1600BI(s, t, rounds = 24) {
  let v;
  let c0, c1, c2, c3, c4;
  let c5, c6, c7, c8, c9;
  let d0, d1, d2, d3, d4;
  let d5, d6, d7, d8, d9;
  let e0, e1, e2, e3, e4;
  c0 = s[0] ^ s[10] ^ s[20] ^ s[30] ^ s[40];
  c1 = s[1] ^ s[11] ^ s[21] ^ s[31] ^ s[41];
  c2 = s[2] ^ s[12] ^ s[22] ^ s[32] ^ s[42];
  c3 = s[3] ^ s[13] ^ s[23] ^ s[33] ^ s[43];
  c4 = s[4] ^ s[14] ^ s[24] ^ s[34] ^ s[44];
  c5 = s[5] ^ s[15] ^ s[25] ^ s[35] ^ s[45];
  c6 = s[6] ^ s[16] ^ s[26] ^ s[36] ^ s[46];
  c7 = s[7] ^ s[17] ^ s[27] ^ s[37] ^ s[47];
  c8 = s[8] ^ s[18] ^ s[28] ^ s[38] ^ s[48];
  c9 = s[9] ^ s[19] ^ s[29] ^ s[39] ^ s[49];
  const start = 24 - rounds;
  for (let round = start & ~1; round < 24; round++) {
    if (round < start)
      t.set(s);
    else {
      const a = s, b = t;
      d0 = rotl(c3, 1) ^ c8;
      d1 = c2 ^ c9;
      d2 = rotl(c5, 1) ^ c0;
      d3 = c4 ^ c1;
      d4 = rotl(c7, 1) ^ c2;
      d5 = c6 ^ c3;
      d6 = rotl(c9, 1) ^ c4;
      d7 = c8 ^ c5;
      d8 = rotl(c1, 1) ^ c6;
      d9 = c0 ^ c7;
      e0 = a[0] ^ d0;
      e1 = rotl(a[12] ^ d2, 22);
      e2 = rotl(a[25] ^ d5, 22);
      e3 = rotl(a[37] ^ d7, 11);
      e4 = rotl(a[48] ^ d8, 7);
      v = e0 ^ e1 & e2 ^ SHA3_IOTA[round];
      b[0] = v;
      c0 = v;
      v = e1 ^ ~e2 & e3;
      b[2] = v;
      c2 = v;
      v = ~e2 ^ (e3 | e4);
      b[4] = v;
      c4 = v;
      v = e3 ^ e4 & e0;
      b[6] = v;
      c6 = v;
      v = e4 ^ (e0 | e1);
      b[8] = v;
      c8 = v;
      e0 = rotl(a[6] ^ d6, 14);
      e1 = rotl(a[18] ^ d8, 10);
      e2 = rotl(a[21] ^ d1, 2);
      e3 = rotl(a[33] ^ d3, 23);
      e4 = rotl(a[45] ^ d5, 31);
      v = e0 ^ e1 & e2;
      b[10] = v;
      c0 ^= v;
      v = e1 ^ (e2 | e3);
      b[12] = v;
      c2 ^= v;
      v = e2 ^ (~e3 | e4);
      b[14] = v;
      c4 ^= v;
      v = e3 ^ e4 & e0;
      b[16] = v;
      c6 ^= v;
      v = e4 ^ (e0 | e1);
      b[18] = v;
      c8 ^= v;
      e0 = rotl(a[3] ^ d3, 1);
      e1 = rotl(a[14] ^ d4, 3);
      e2 = rotl(a[27] ^ d7, 13);
      e3 = rotl(a[38] ^ d8, 4);
      e4 = rotl(a[40] ^ d0, 9);
      v = e0 ^ e1 & e2;
      b[20] = v;
      c0 ^= v;
      v = e1 ^ (e2 | e3);
      b[22] = v;
      c2 ^= v;
      v = e2 ^ e3 & e4;
      b[24] = v;
      c4 ^= v;
      v = e3 ^ (e4 | ~e0);
      b[26] = v;
      c6 ^= v;
      v = e4 ^ (e0 | e1);
      b[28] = v;
      c8 ^= v;
      e0 = rotl(a[9] ^ d9, 14);
      e1 = rotl(a[10] ^ d0, 18);
      e2 = rotl(a[22] ^ d2, 5);
      e3 = rotl(a[35] ^ d5, 8);
      e4 = rotl(a[46] ^ d6, 28);
      v = e0 ^ (e1 | e2);
      b[30] = v;
      c0 ^= v;
      v = e1 ^ e2 & ~e3;
      b[32] = v;
      c2 ^= v;
      v = e2 ^ e3 & e4;
      b[34] = v;
      c4 ^= v;
      v = e3 ^ (e4 | e0);
      b[36] = v;
      c6 ^= v;
      v = e4 ^ e0 & e1;
      b[38] = v;
      c8 ^= v;
      e0 = rotl(a[4] ^ d4, 31);
      e1 = rotl(a[17] ^ d7, 28);
      e2 = rotl(a[29] ^ d9, 20);
      e3 = rotl(a[31] ^ d1, 21);
      e4 = rotl(a[42] ^ d2, 1);
      v = e0 ^ e1 & e2;
      b[40] = v;
      c0 ^= v;
      v = e1 ^ (e2 | ~e3);
      b[42] = v;
      c2 ^= v;
      v = e2 ^ (e3 | e4);
      b[44] = v;
      c4 ^= v;
      v = e3 ^ e4 & e0;
      b[46] = v;
      c6 ^= v;
      v = e4 ^ (e0 | e1);
      b[48] = v;
      c8 ^= v;
      e0 = a[1] ^ d1;
      e1 = rotl(a[13] ^ d3, 22);
      e2 = rotl(a[24] ^ d4, 21);
      e3 = rotl(a[36] ^ d6, 10);
      e4 = rotl(a[49] ^ d9, 7);
      v = e0 ^ e1 & e2 ^ SHA3_IOTA[round + 24];
      b[1] = v;
      c1 = v;
      v = e1 ^ ~e2 & e3;
      b[3] = v;
      c3 = v;
      v = ~e2 ^ (e3 | e4);
      b[5] = v;
      c5 = v;
      v = e3 ^ e4 & e0;
      b[7] = v;
      c7 = v;
      v = e4 ^ (e0 | e1);
      b[9] = v;
      c9 = v;
      e0 = rotl(a[7] ^ d7, 14);
      e1 = rotl(a[19] ^ d9, 10);
      e2 = rotl(a[20] ^ d0, 1);
      e3 = rotl(a[32] ^ d2, 22);
      e4 = rotl(a[44] ^ d4, 30);
      v = e0 ^ e1 & e2;
      b[11] = v;
      c1 ^= v;
      v = e1 ^ (e2 | e3);
      b[13] = v;
      c3 ^= v;
      v = e2 ^ (~e3 | e4);
      b[15] = v;
      c5 ^= v;
      v = e3 ^ e4 & e0;
      b[17] = v;
      c7 ^= v;
      v = e4 ^ (e0 | e1);
      b[19] = v;
      c9 ^= v;
      e0 = a[2] ^ d2;
      e1 = rotl(a[15] ^ d5, 3);
      e2 = rotl(a[26] ^ d6, 12);
      e3 = rotl(a[39] ^ d9, 4);
      e4 = rotl(a[41] ^ d1, 9);
      v = e0 ^ e1 & e2;
      b[21] = v;
      c1 ^= v;
      v = e1 ^ (e2 | e3);
      b[23] = v;
      c3 ^= v;
      v = e2 ^ e3 & e4;
      b[25] = v;
      c5 ^= v;
      v = e3 ^ (e4 | ~e0);
      b[27] = v;
      c7 ^= v;
      v = e4 ^ (e0 | e1);
      b[29] = v;
      c9 ^= v;
      e0 = rotl(a[8] ^ d8, 13);
      e1 = rotl(a[11] ^ d1, 18);
      e2 = rotl(a[23] ^ d3, 5);
      e3 = rotl(a[34] ^ d4, 7);
      e4 = rotl(a[47] ^ d7, 28);
      v = e0 ^ (e1 | e2);
      b[31] = v;
      c1 ^= v;
      v = e1 ^ e2 & ~e3;
      b[33] = v;
      c3 ^= v;
      v = e2 ^ e3 & e4;
      b[35] = v;
      c5 ^= v;
      v = e3 ^ (e4 | e0);
      b[37] = v;
      c7 ^= v;
      v = e4 ^ e0 & e1;
      b[39] = v;
      c9 ^= v;
      e0 = rotl(a[5] ^ d5, 31);
      e1 = rotl(a[16] ^ d6, 27);
      e2 = rotl(a[28] ^ d8, 19);
      e3 = rotl(a[30] ^ d0, 20);
      e4 = rotl(a[43] ^ d3, 1);
      v = e0 ^ e1 & e2;
      b[41] = v;
      c1 ^= v;
      v = e1 ^ (e2 | ~e3);
      b[43] = v;
      c3 ^= v;
      v = e2 ^ (e3 | e4);
      b[45] = v;
      c5 ^= v;
      v = e3 ^ e4 & e0;
      b[47] = v;
      c7 ^= v;
      v = e4 ^ (e0 | e1);
      b[49] = v;
      c9 ^= v;
    }
    round++;
    {
      const a = t, b = s;
      d0 = rotl(c3, 1) ^ c8;
      d1 = c2 ^ c9;
      d2 = rotl(c5, 1) ^ c0;
      d3 = c4 ^ c1;
      d4 = rotl(c7, 1) ^ c2;
      d5 = c6 ^ c3;
      d6 = rotl(c9, 1) ^ c4;
      d7 = c8 ^ c5;
      d8 = rotl(c1, 1) ^ c6;
      d9 = c0 ^ c7;
      e0 = a[0] ^ d0;
      e1 = rotl(a[12] ^ d2, 22);
      e2 = rotl(a[25] ^ d5, 22);
      e3 = rotl(a[37] ^ d7, 11);
      e4 = rotl(a[48] ^ d8, 7);
      v = e0 ^ e1 & e2 ^ SHA3_IOTA[round];
      b[0] = v;
      c0 = v;
      v = e1 ^ ~e2 & e3;
      b[2] = v;
      c2 = v;
      v = ~e2 ^ (e3 | e4);
      b[4] = v;
      c4 = v;
      v = e3 ^ e4 & e0;
      b[6] = v;
      c6 = v;
      v = e4 ^ (e0 | e1);
      b[8] = v;
      c8 = v;
      e0 = rotl(a[6] ^ d6, 14);
      e1 = rotl(a[18] ^ d8, 10);
      e2 = rotl(a[21] ^ d1, 2);
      e3 = rotl(a[33] ^ d3, 23);
      e4 = rotl(a[45] ^ d5, 31);
      v = e0 ^ e1 & e2;
      b[10] = v;
      c0 ^= v;
      v = e1 ^ (e2 | e3);
      b[12] = v;
      c2 ^= v;
      v = e2 ^ (~e3 | e4);
      b[14] = v;
      c4 ^= v;
      v = e3 ^ e4 & e0;
      b[16] = v;
      c6 ^= v;
      v = e4 ^ (e0 | e1);
      b[18] = v;
      c8 ^= v;
      e0 = rotl(a[3] ^ d3, 1);
      e1 = rotl(a[14] ^ d4, 3);
      e2 = rotl(a[27] ^ d7, 13);
      e3 = rotl(a[38] ^ d8, 4);
      e4 = rotl(a[40] ^ d0, 9);
      v = e0 ^ e1 & e2;
      b[20] = v;
      c0 ^= v;
      v = e1 ^ (e2 | e3);
      b[22] = v;
      c2 ^= v;
      v = e2 ^ e3 & e4;
      b[24] = v;
      c4 ^= v;
      v = e3 ^ (e4 | ~e0);
      b[26] = v;
      c6 ^= v;
      v = e4 ^ (e0 | e1);
      b[28] = v;
      c8 ^= v;
      e0 = rotl(a[9] ^ d9, 14);
      e1 = rotl(a[10] ^ d0, 18);
      e2 = rotl(a[22] ^ d2, 5);
      e3 = rotl(a[35] ^ d5, 8);
      e4 = rotl(a[46] ^ d6, 28);
      v = e0 ^ (e1 | e2);
      b[30] = v;
      c0 ^= v;
      v = e1 ^ e2 & ~e3;
      b[32] = v;
      c2 ^= v;
      v = e2 ^ e3 & e4;
      b[34] = v;
      c4 ^= v;
      v = e3 ^ (e4 | e0);
      b[36] = v;
      c6 ^= v;
      v = e4 ^ e0 & e1;
      b[38] = v;
      c8 ^= v;
      e0 = rotl(a[4] ^ d4, 31);
      e1 = rotl(a[17] ^ d7, 28);
      e2 = rotl(a[29] ^ d9, 20);
      e3 = rotl(a[31] ^ d1, 21);
      e4 = rotl(a[42] ^ d2, 1);
      v = e0 ^ e1 & e2;
      b[40] = v;
      c0 ^= v;
      v = e1 ^ (e2 | ~e3);
      b[42] = v;
      c2 ^= v;
      v = e2 ^ (e3 | e4);
      b[44] = v;
      c4 ^= v;
      v = e3 ^ e4 & e0;
      b[46] = v;
      c6 ^= v;
      v = e4 ^ (e0 | e1);
      b[48] = v;
      c8 ^= v;
      e0 = a[1] ^ d1;
      e1 = rotl(a[13] ^ d3, 22);
      e2 = rotl(a[24] ^ d4, 21);
      e3 = rotl(a[36] ^ d6, 10);
      e4 = rotl(a[49] ^ d9, 7);
      v = e0 ^ e1 & e2 ^ SHA3_IOTA[round + 24];
      b[1] = v;
      c1 = v;
      v = e1 ^ ~e2 & e3;
      b[3] = v;
      c3 = v;
      v = ~e2 ^ (e3 | e4);
      b[5] = v;
      c5 = v;
      v = e3 ^ e4 & e0;
      b[7] = v;
      c7 = v;
      v = e4 ^ (e0 | e1);
      b[9] = v;
      c9 = v;
      e0 = rotl(a[7] ^ d7, 14);
      e1 = rotl(a[19] ^ d9, 10);
      e2 = rotl(a[20] ^ d0, 1);
      e3 = rotl(a[32] ^ d2, 22);
      e4 = rotl(a[44] ^ d4, 30);
      v = e0 ^ e1 & e2;
      b[11] = v;
      c1 ^= v;
      v = e1 ^ (e2 | e3);
      b[13] = v;
      c3 ^= v;
      v = e2 ^ (~e3 | e4);
      b[15] = v;
      c5 ^= v;
      v = e3 ^ e4 & e0;
      b[17] = v;
      c7 ^= v;
      v = e4 ^ (e0 | e1);
      b[19] = v;
      c9 ^= v;
      e0 = a[2] ^ d2;
      e1 = rotl(a[15] ^ d5, 3);
      e2 = rotl(a[26] ^ d6, 12);
      e3 = rotl(a[39] ^ d9, 4);
      e4 = rotl(a[41] ^ d1, 9);
      v = e0 ^ e1 & e2;
      b[21] = v;
      c1 ^= v;
      v = e1 ^ (e2 | e3);
      b[23] = v;
      c3 ^= v;
      v = e2 ^ e3 & e4;
      b[25] = v;
      c5 ^= v;
      v = e3 ^ (e4 | ~e0);
      b[27] = v;
      c7 ^= v;
      v = e4 ^ (e0 | e1);
      b[29] = v;
      c9 ^= v;
      e0 = rotl(a[8] ^ d8, 13);
      e1 = rotl(a[11] ^ d1, 18);
      e2 = rotl(a[23] ^ d3, 5);
      e3 = rotl(a[34] ^ d4, 7);
      e4 = rotl(a[47] ^ d7, 28);
      v = e0 ^ (e1 | e2);
      b[31] = v;
      c1 ^= v;
      v = e1 ^ e2 & ~e3;
      b[33] = v;
      c3 ^= v;
      v = e2 ^ e3 & e4;
      b[35] = v;
      c5 ^= v;
      v = e3 ^ (e4 | e0);
      b[37] = v;
      c7 ^= v;
      v = e4 ^ e0 & e1;
      b[39] = v;
      c9 ^= v;
      e0 = rotl(a[5] ^ d5, 31);
      e1 = rotl(a[16] ^ d6, 27);
      e2 = rotl(a[28] ^ d8, 19);
      e3 = rotl(a[30] ^ d0, 20);
      e4 = rotl(a[43] ^ d3, 1);
      v = e0 ^ e1 & e2;
      b[41] = v;
      c1 ^= v;
      v = e1 ^ (e2 | ~e3);
      b[43] = v;
      c3 ^= v;
      v = e2 ^ (e3 | e4);
      b[45] = v;
      c5 ^= v;
      v = e3 ^ e4 & e0;
      b[47] = v;
      c7 ^= v;
      v = e4 ^ (e0 | e1);
      b[49] = v;
      c9 ^= v;
    }
  }
}
var setBytes = Uint8Array.prototype.set;

// packages/syzygy-cra-pqc-action/node_modules/@noble/post-quantum/_hashes.js
var KECCAK_LC_MASK = 4342146;
function unshuffle32(x) {
  let t = (x ^ x >>> 1) & 572662306;
  x ^= t ^ t << 1;
  t = (x ^ x >>> 2) & 202116108;
  x ^= t ^ t << 2;
  t = (x ^ x >>> 4) & 15728880;
  x ^= t ^ t << 4;
  t = (x ^ x >>> 8) & 65280;
  return x ^ t ^ t << 8;
}
function shuffle32(x) {
  let t = (x ^ x >>> 8) & 65280;
  x ^= t ^ t << 8;
  t = (x ^ x >>> 4) & 15728880;
  x ^= t ^ t << 4;
  t = (x ^ x >>> 2) & 202116108;
  x ^= t ^ t << 2;
  t = (x ^ x >>> 1) & 572662306;
  return x ^ t ^ t << 1;
}
function initLCState(s) {
  s.fill(0);
  s[2] = -1;
  s[3] = -1;
  s[14] = -1;
  s[15] = -1;
  s[16] = -1;
  s[17] = -1;
  s[28] = -1;
  s[29] = -1;
  s[34] = -1;
  s[35] = -1;
  s[44] = -1;
  s[45] = -1;
}
function xorBytesBI(s, dstWord, src, srcOff, lanes) {
  for (let i = 0; i < lanes; i++, dstWord += 2, srcOff += 8) {
    const lo = unshuffle32(src[srcOff] | src[srcOff + 1] << 8 | src[srcOff + 2] << 16 | src[srcOff + 3] << 24);
    const hi = unshuffle32(src[srcOff + 4] | src[srcOff + 5] << 8 | src[srcOff + 6] << 16 | src[srcOff + 7] << 24);
    s[dstWord] ^= lo & 65535 | hi << 16;
    s[dstWord + 1] ^= lo >>> 16 | hi & 4294901760;
  }
}
function writeBILane(dst, dstOff, ev, od) {
  const lo = shuffle32(ev & 65535 | od << 16);
  const hi = shuffle32(ev >>> 16 | od & 4294901760);
  dst[dstOff] = lo;
  dst[dstOff + 1] = lo >>> 8;
  dst[dstOff + 2] = lo >>> 16;
  dst[dstOff + 3] = lo >>> 24;
  dst[dstOff + 4] = hi;
  dst[dstOff + 5] = hi >>> 8;
  dst[dstOff + 6] = hi >>> 16;
  dst[dstOff + 7] = hi >>> 24;
}
function unpackBILanes(dst, dstOff, s, lanes) {
  for (let lane = 0; lane < lanes; lane++) {
    const m = KECCAK_LC_MASK >>> lane & 1 ? -1 : 0;
    writeBILane(dst, dstOff + (lane << 3), s[lane << 1] ^ m, s[(lane << 1) + 1] ^ m);
  }
}
function keccakAbsorbBI(s, t, buf, rate, ds, in1, in2 = null, in3 = null) {
  const rateLanes = rate >>> 3;
  initLCState(s);
  let pos = 0;
  const absorb = (src) => {
    let off = 0;
    const len = src.length;
    if (pos > 0) {
      const need = rate - pos;
      if (len < need) {
        buf.set(src, pos);
        pos += len;
        return;
      }
      buf.set(src.subarray(0, need), pos);
      xorBytesBI(s, 0, buf, 0, rateLanes);
      _keccakP1600BI(s, t);
      off = need;
      pos = 0;
    }
    while (off + rate <= len) {
      xorBytesBI(s, 0, src, off, rateLanes);
      _keccakP1600BI(s, t);
      off += rate;
    }
    if (off < len) {
      buf.set(src.subarray(off), 0);
      pos = len - off;
    }
  };
  absorb(in1);
  if (in2 !== null)
    absorb(in2);
  if (in3 !== null)
    absorb(in3);
  const tailLanes = pos + 8 >>> 3;
  buf.fill(0, pos, tailLanes << 3);
  buf[pos] = pos === rate - 1 ? ds | 128 : ds;
  xorBytesBI(s, 0, buf, 0, tailLanes);
  if (pos < rate - 1)
    s[(rateLanes << 1) - 1] ^= 2147483648 | 0;
  _keccakP1600BI(s, t);
}
function keccakSqueezeBytesBI(s, t, rateLanes, out) {
  let pos = 0;
  const len = out.length;
  while (pos < len) {
    if (pos > 0)
      _keccakP1600BI(s, t);
    for (let lane = 0; lane < rateLanes && pos < len; lane++) {
      const m = KECCAK_LC_MASK >>> lane & 1 ? -1 : 0;
      const ev = s[lane << 1] ^ m;
      const od = s[(lane << 1) + 1] ^ m;
      if (len - pos >= 8) {
        writeBILane(out, pos, ev, od);
        pos += 8;
      } else {
        const lo = shuffle32(ev & 65535 | od << 16);
        const hi = shuffle32(ev >>> 16 | od & 4294901760);
        for (let b = 0; pos < len; b++, pos++) {
          out[pos] = b < 4 ? lo >>> (b << 3) : hi >>> (b - 4 << 3);
        }
      }
    }
  }
}

// packages/syzygy-cra-pqc-action/node_modules/@noble/post-quantum/utils.js
var abytesDoc = abytes;
var randomBytes2 = randomBytes;
function aobject(value, title = "object") {
  if (value === null || typeof value !== "object" || Array.isArray(value) || Object.prototype.toString.call(value) !== "[object Object]")
    throw new TypeError(title === "object" ? "expected valid options object" : `"${title}" expected object, got type=${typeof value}`);
  return value;
}
function equalBytes(a, b) {
  a = abytes(a);
  b = abytes(b);
  if (a.length !== b.length)
    return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++)
    diff |= a[i] ^ b[i];
  return diff === 0;
}
function copyBytes(bytes) {
  return new Uint8Array(abytes(bytes));
}
function validateOpts(opts) {
  if (isBytes(opts))
    throw new TypeError('"opts" expected object, got Uint8Array');
  if (ArrayBuffer.isView(opts))
    throw new TypeError('"opts" expected object, got ArrayBuffer view');
  aobject(opts, "opts");
}
var hasOwn = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
function getOwnOption(opts, key) {
  if (hasOwn(opts, key))
    return opts[key];
  if (!(key in opts))
    return void 0;
  for (let p = Object.getPrototypeOf(opts); p !== null; p = Object.getPrototypeOf(p)) {
    if (!hasOwn(p, key))
      continue;
    if (p === Object.prototype)
      return void 0;
    throw new TypeError(`"${key}" option must be an own property`);
  }
  return void 0;
}
var VER_OPT_KEYS = /* @__PURE__ */ Object.freeze([
  "context"
]);
var SIG_OPT_KEYS = /* @__PURE__ */ Object.freeze([
  "context",
  "extraEntropy"
]);
function checkOptKeys(opts, allowed) {
  validateOpts(opts);
  for (const k of Object.keys(opts)) {
    if (allowed.includes(k))
      continue;
    if (opts[k] === void 0)
      continue;
    throw new TypeError('unexpected option "' + String(k) + '"; expected one of: ' + allowed.join(", "));
  }
  const normalized = /* @__PURE__ */ Object.create(null);
  for (const k of allowed) {
    const v = getOwnOption(opts, k);
    if (v !== void 0)
      normalized[k] = v;
  }
  return Object.freeze(normalized);
}
function validateVerOpts(opts, allowed = VER_OPT_KEYS) {
  const normalized = checkOptKeys(opts, allowed);
  if (normalized.context !== void 0)
    abytes(normalized.context, void 0, "opts.context");
  return normalized;
}
function validateSigOpts(opts, allowed = SIG_OPT_KEYS) {
  const normalized = checkOptKeys(opts, allowed);
  if (normalized.context !== void 0)
    abytes(normalized.context, void 0, "opts.context");
  if (normalized.extraEntropy !== false && normalized.extraEntropy !== void 0)
    abytes(normalized.extraEntropy, void 0, "opts.extraEntropy");
  return normalized;
}
function cleanBytes(...list) {
  for (const t of list) {
    if (Array.isArray(t))
      for (const b of t)
        b.fill(0);
    else if (t)
      t.fill(0);
  }
}
var EMPTY = /* @__PURE__ */ Uint8Array.of();
function getMessage(msg, ctx = EMPTY) {
  abytes(msg, void 0, "msg");
  abytes(ctx, void 0, "ctx");
  if (ctx.length > 255)
    throw new RangeError("context should be 255 bytes or less");
  return concatBytes(new Uint8Array([0, ctx.length]), ctx, msg);
}
var oidNistP = /* @__PURE__ */ Uint8Array.from([6, 9, 96, 134, 72, 1, 101, 3, 4, 2]);
var XOF_OID_OUTPUT_LEN = /* @__PURE__ */ (() => ({
  "060960864801650304020b": 32,
  // id-shake128, SHAKE128(M, 256)
  "060960864801650304020c": 64
  // id-shake256, SHAKE256(M, 512)
}))();
function checkHash(hash, requiredStrength = 0) {
  if (typeof hash !== "function" || typeof hash.create !== "function")
    throw new TypeError('"hash" expected hash function, got type=' + typeof hash);
  ahash(hash);
  anumber(requiredStrength, "requiredStrength");
  const oid = hash.oid;
  abytes(oid, void 0, "hash.oid");
  if (!equalBytes(oid.subarray(0, 10), oidNistP))
    throw new Error('"hash.oid" is invalid: expected NIST hash');
  const xofLen = XOF_OID_OUTPUT_LEN[bytesToHex(oid)];
  if (xofLen !== void 0 && hash.outputLen !== xofLen) {
    throw new Error("Pre-hash XOF output length must be " + xofLen + " bytes for this OID, got: " + hash.outputLen);
  }
  const collisionResistance = hash.outputLen * 8 / 2;
  if (requiredStrength > collisionResistance) {
    throw new Error("Pre-hash security strength too low: " + collisionResistance + ", required: " + requiredStrength);
  }
}
function getMessagePrehash(hash, msg, ctx = EMPTY) {
  checkHash(hash);
  abytes(msg, void 0, "msg");
  abytes(ctx, void 0, "ctx");
  if (ctx.length > 255)
    throw new RangeError("context should be 255 bytes or less");
  const { outputLen, oid } = hash;
  const hashed = abytes(hash(msg), outputLen, "hash(msg)");
  return concatBytes(new Uint8Array([1, ctx.length]), ctx, oid, hashed);
}

// packages/syzygy-cra-pqc-action/node_modules/@noble/post-quantum/ml-dsa.js
var INTERNAL_SIG_OPT_KEYS = /* @__PURE__ */ Object.freeze([
  "extraEntropy",
  "externalMu"
]);
var INTERNAL_VER_OPT_KEYS = /* @__PURE__ */ Object.freeze(["externalMu"]);
function validateInternalOpts(opts, allowed) {
  const normalized = checkOptKeys(opts, allowed);
  if (normalized.externalMu !== void 0)
    abool(normalized.externalMu, "opts.externalMu");
  return normalized;
}
var N = 256;
var Q = 8380417;
var Q_HALF = 4190208;
var ROOT_OF_UNITY = 1753;
var F = 8347681;
var F_S = -32736;
var D = 13;
var T0_BIAS = 4096;
var GAMMA1_17 = 131072;
var GAMMA1_19 = 524288;
var GAMMA2_1 = Math.floor((Q - 1) / 88) | 0;
var GAMMA2_2 = Math.floor((Q - 1) / 32) | 0;
var PARAMS = /* @__PURE__ */ (() => Object.freeze({
  2: Object.freeze({
    K: 4,
    L: 4,
    D,
    GAMMA1: 2 ** 17,
    GAMMA2: GAMMA2_1,
    TAU: 39,
    ETA: 2,
    OMEGA: 80
  }),
  3: Object.freeze({
    K: 6,
    L: 5,
    D,
    GAMMA1: 2 ** 19,
    GAMMA2: GAMMA2_2,
    TAU: 49,
    ETA: 4,
    OMEGA: 55
  }),
  5: Object.freeze({
    K: 8,
    L: 7,
    D,
    GAMMA1: 2 ** 19,
    GAMMA2: GAMMA2_2,
    TAU: 60,
    ETA: 2,
    OMEGA: 75
  })
}))();
var NTT_TABLES = /* @__PURE__ */ (() => {
  const pows = new Int32Array(N);
  pows[0] = 1;
  for (let i = 1; i < N; i++)
    pows[i] = pows[i - 1] * ROOT_OF_UNITY % Q;
  const zetasS = new Int32Array(N);
  const zetasF = new Float64Array(N);
  for (let i = 0; i < N; i++) {
    let brv = 0;
    for (let b = 0, x = i; b < 8; b++, x >>= 1)
      brv = brv << 1 | x & 1;
    const z = pows[brv];
    const zs = z > Q_HALF ? z - Q : z;
    zetasS[i] = zs;
    zetasF[i] = zs / Q;
  }
  const z1Raw = pows[128];
  const z1fRaw = z1Raw * F % Q;
  const z1fS = z1fRaw > Q_HALF ? z1fRaw - Q : z1fRaw;
  return { zetasS, zetasF, z1fS, z1fF: z1fS / Q, invQ: 1 / Q, fF: F_S / Q };
})();
function nttForward(a, off) {
  const { zetasS, zetasF } = NTT_TABLES;
  let k = 0;
  for (let len = 128; len >= 2; len >>= 2) {
    const half = len >> 1, step = len << 1;
    for (let start = 0; start < N; start += step) {
      const z0 = zetasS[++k], z0F = zetasF[k], k1 = k << 1;
      const z1 = zetasS[k1], z1F = zetasF[k1], z2 = zetasS[k1 + 1], z2F = zetasF[k1 + 1];
      for (let j = off + start, end = off + start + half; j < end; j++) {
        const j1 = j + half, j2 = j + len, j3 = j2 + half;
        const x0 = a[j], x1 = a[j1], x2 = a[j2], x3 = a[j3];
        const t2 = Math.imul(x2, z0) - Math.imul(x2 * z0F | 0, Q) | 0;
        const t3 = Math.imul(x3, z0) - Math.imul(x3 * z0F | 0, Q) | 0;
        const y0 = x0 + t2 | 0, y2 = x0 - t2 | 0, y1 = x1 + t3 | 0, y3 = x1 - t3 | 0;
        const u1 = Math.imul(y1, z1) - Math.imul(y1 * z1F | 0, Q) | 0;
        const u3 = Math.imul(y3, z2) - Math.imul(y3 * z2F | 0, Q) | 0;
        a[j] = y0 + u1 | 0;
        a[j1] = y0 - u1 | 0;
        a[j2] = y2 + u3 | 0;
        a[j3] = y2 - u3 | 0;
      }
    }
    k += N / len;
  }
}
function nttInverse(a, off) {
  const { zetasS, zetasF, z1fS, z1fF, fF } = NTT_TABLES;
  for (let len = 1; len < 64; len <<= 2) {
    const dbl = len << 1, step = len << 2;
    for (let start = 0, kp = 128 / len - 1; start < N; start += step, kp--) {
      const kR = kp << 1, kL = kR + 1;
      const zL2 = zetasS[kL], zLF2 = zetasF[kL], zR2 = zetasS[kR], zRF2 = zetasF[kR];
      const zP = zetasS[kp], zPF = zetasF[kp];
      for (let j = off + start, end = off + start + len; j < end; j++) {
        const j1 = j + len, j2 = j + dbl, j3 = j2 + len;
        const x0 = a[j], x1 = a[j1], x2 = a[j2], x3 = a[j3];
        const y0 = x0 + x1 | 0, d0 = x1 - x0 | 0;
        const y1 = Math.imul(d0, zL2) - Math.imul(d0 * zLF2 | 0, Q) | 0;
        const y2 = x2 + x3 | 0, d1 = x3 - x2 | 0;
        const y3 = Math.imul(d1, zR2) - Math.imul(d1 * zRF2 | 0, Q) | 0;
        a[j] = y0 + y2 | 0;
        const d2 = y2 - y0 | 0;
        a[j2] = Math.imul(d2, zP) - Math.imul(d2 * zPF | 0, Q) | 0;
        a[j1] = y1 + y3 | 0;
        const d3 = y3 - y1 | 0;
        a[j3] = Math.imul(d3, zP) - Math.imul(d3 * zPF | 0, Q) | 0;
      }
    }
  }
  const zL = zetasS[3], zLF = zetasF[3], zR = zetasS[2], zRF = zetasF[2];
  for (let j = off, end = off + 64; j < end; j++) {
    const j1 = j + 64, j2 = j + 128, j3 = j + 192;
    const x0 = a[j], x1 = a[j1], x2 = a[j2], x3 = a[j3];
    const y0 = x0 + x1 | 0, d0 = x1 - x0 | 0;
    const y1 = Math.imul(d0, zL) - Math.imul(d0 * zLF | 0, Q) | 0;
    const y2 = x2 + x3 | 0, d1 = x3 - x2 | 0;
    const y3 = Math.imul(d1, zR) - Math.imul(d1 * zRF | 0, Q) | 0;
    const s0 = y0 + y2 | 0, d2 = y2 - y0 | 0;
    a[j] = Math.imul(s0, F_S) - Math.imul(s0 * fF | 0, Q) | 0;
    a[j2] = Math.imul(d2, z1fS) - Math.imul(d2 * z1fF | 0, Q) | 0;
    const s1 = y1 + y3 | 0, d3 = y3 - y1 | 0;
    a[j1] = Math.imul(s1, F_S) - Math.imul(s1 * fF | 0, Q) | 0;
    a[j3] = Math.imul(d3, z1fS) - Math.imul(d3 * z1fF | 0, Q) | 0;
  }
}
function mulNTTInto(dst, a, aOff, b) {
  const { invQ } = NTT_TABLES;
  for (let i = 0; i < N; i++) {
    const ai = a[aOff + i];
    const bi = b[i];
    const q = ai * bi * invQ | 0;
    dst[i] = Math.imul(ai, bi) - Math.imul(q, Q) | 0;
  }
}
function polyChknormCentered(p, off, B) {
  let bad = 0;
  for (let i = off; i < off + N; i++) {
    const v = p[i];
    const m = v >> 31;
    const abs = (v ^ m) - m;
    bad |= B - 1 - abs >> 31;
  }
  return bad !== 0;
}
function centerQ(v) {
  v = v + (v >> 31 & Q) | 0;
  return v - (Q_HALF - v >> 31 & Q) | 0;
}
function power2RoundInto(t1, t0, t, s2, s2Off) {
  for (let c = 0; c < N; c++) {
    let v = t[c] + s2[s2Off + c] | 0;
    v = v + (v >> 31 & Q) | 0;
    v = v + (v >> 31 & Q) | 0;
    v = v - (Q - 1 - v >> 31 & Q) | 0;
    const r1 = v + 4095 >> D;
    t1[c] = r1;
    t0[c] = v - (r1 << D);
  }
}
function packT1(out, outOff, p) {
  for (let i = 0; i < 64; i++) {
    const j = i << 2, o = outOff + i * 5;
    const t0 = p[j], t1 = p[j + 1], t2 = p[j + 2], t3 = p[j + 3];
    out[o] = t0;
    out[o + 1] = t0 >> 8 | t1 << 2;
    out[o + 2] = t1 >> 6 | t2 << 4;
    out[o + 3] = t2 >> 4 | t3 << 6;
    out[o + 4] = t3 >> 2;
  }
}
function unpackT1(out, src, srcOff) {
  for (let i = 0; i < 64; i++) {
    const j = i << 2, o = srcOff + i * 5;
    const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2], b3 = src[o + 3], b4 = src[o + 4];
    out[j] = b0 | (b1 & 3) << 8;
    out[j + 1] = b1 >> 2 | (b2 & 15) << 6;
    out[j + 2] = b2 >> 4 | (b3 & 63) << 4;
    out[j + 3] = b3 >> 6 | b4 << 2;
  }
}
function packT0(out, outOff, p) {
  for (let i = 0; i < 32; i++) {
    const j = i << 3, o = outOff + i * 13;
    const t0 = T0_BIAS - p[j], t1 = T0_BIAS - p[j + 1], t2 = T0_BIAS - p[j + 2], t3 = T0_BIAS - p[j + 3], t4 = T0_BIAS - p[j + 4], t5 = T0_BIAS - p[j + 5], t6 = T0_BIAS - p[j + 6], t7 = T0_BIAS - p[j + 7];
    out[o] = t0;
    out[o + 1] = t0 >> 8 | t1 << 5;
    out[o + 2] = t1 >> 3;
    out[o + 3] = t1 >> 11 | t2 << 2;
    out[o + 4] = t2 >> 6 | t3 << 7;
    out[o + 5] = t3 >> 1;
    out[o + 6] = t3 >> 9 | t4 << 4;
    out[o + 7] = t4 >> 4;
    out[o + 8] = t4 >> 12 | t5 << 1;
    out[o + 9] = t5 >> 7 | t6 << 6;
    out[o + 10] = t6 >> 2;
    out[o + 11] = t6 >> 10 | t7 << 3;
    out[o + 12] = t7 >> 5;
  }
}
function unpackT0(out, outOff, src, srcOff) {
  for (let i = 0; i < 32; i++) {
    const j = outOff + (i << 3), o = srcOff + i * 13;
    const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2], b3 = src[o + 3], b4 = src[o + 4], b5 = src[o + 5], b6 = src[o + 6], b7 = src[o + 7], b8 = src[o + 8], b9 = src[o + 9], b10 = src[o + 10], b11 = src[o + 11], b12 = src[o + 12];
    out[j] = T0_BIAS - (b0 | (b1 & 31) << 8);
    out[j + 1] = T0_BIAS - (b1 >> 5 | b2 << 3 | (b3 & 3) << 11);
    out[j + 2] = T0_BIAS - (b3 >> 2 | (b4 & 127) << 6);
    out[j + 3] = T0_BIAS - (b4 >> 7 | b5 << 1 | (b6 & 15) << 9);
    out[j + 4] = T0_BIAS - (b6 >> 4 | b7 << 4 | (b8 & 1) << 12);
    out[j + 5] = T0_BIAS - (b8 >> 1 | (b9 & 63) << 7);
    out[j + 6] = T0_BIAS - (b9 >> 6 | b10 << 2 | (b11 & 7) << 10);
    out[j + 7] = T0_BIAS - (b11 >> 3 | b12 << 5);
  }
}
function packEta2(out, outOff, p, pOff) {
  for (let i = 0; i < 32; i++) {
    const j = pOff + (i << 3), o = outOff + i * 3;
    const t0 = 2 - p[j], t1 = 2 - p[j + 1], t2 = 2 - p[j + 2], t3 = 2 - p[j + 3], t4 = 2 - p[j + 4], t5 = 2 - p[j + 5], t6 = 2 - p[j + 6], t7 = 2 - p[j + 7];
    out[o] = t0 | t1 << 3 | t2 << 6;
    out[o + 1] = t2 >> 2 | t3 << 1 | t4 << 4 | t5 << 7;
    out[o + 2] = t5 >> 1 | t6 << 2 | t7 << 5;
  }
}
function unpackEta2(out, outOff, src, srcOff) {
  for (let i = 0; i < 32; i++) {
    const j = outOff + (i << 3), o = srcOff + i * 3;
    const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2];
    const t0 = b0 & 7, t1 = b0 >> 3 & 7, t2 = b0 >> 6 | (b1 & 1) << 2, t3 = b1 >> 1 & 7, t4 = b1 >> 4 & 7, t5 = b1 >> 7 | (b2 & 3) << 1, t6 = b2 >> 2 & 7, t7 = b2 >> 5;
    if ((t0 | t1 | t2 | t3 | t4 | t5 | t6 | t7) > 4 && (t0 > 4 || t1 > 4 || t2 > 4 || t3 > 4 || t4 > 4 || t5 > 4 || t6 > 4 || t7 > 4))
      throw new Error("malformed key s1/s2 outside of ETA range [-2, 2]");
    out[j] = 2 - t0;
    out[j + 1] = 2 - t1;
    out[j + 2] = 2 - t2;
    out[j + 3] = 2 - t3;
    out[j + 4] = 2 - t4;
    out[j + 5] = 2 - t5;
    out[j + 6] = 2 - t6;
    out[j + 7] = 2 - t7;
  }
}
function packZ20(out, outOff, p, pOff) {
  for (let i = 0; i < 128; i++) {
    const j = pOff + (i << 1), o = outOff + i * 5;
    const t0 = GAMMA1_19 - p[j], t1 = GAMMA1_19 - p[j + 1];
    out[o] = t0;
    out[o + 1] = t0 >> 8;
    out[o + 2] = t0 >> 16 | t1 << 4;
    out[o + 3] = t1 >> 4;
    out[o + 4] = t1 >> 12;
  }
}
function unpackZ20(out, outOff, src, srcOff) {
  for (let i = 0; i < 128; i++) {
    const j = outOff + (i << 1), o = srcOff + i * 5;
    const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2], b3 = src[o + 3], b4 = src[o + 4];
    out[j] = GAMMA1_19 - (b0 | b1 << 8 | (b2 & 15) << 16);
    out[j + 1] = GAMMA1_19 - (b2 >> 4 | b3 << 4 | b4 << 12);
  }
}
function newSponge() {
  return {
    s: new Int32Array(50),
    t: new Int32Array(50),
    tpl: new Int32Array(50),
    buf: new Uint8Array(136)
  };
}
function cleanSponge(sp) {
  cleanBytes(sp.s, sp.t, sp.tpl, sp.buf);
}
function shake256Fixed(sp, in1, in2, in3, out) {
  keccakAbsorbBI(sp.s, sp.t, sp.buf, 136, 31, in1, in2, in3);
  keccakSqueezeBytesBI(sp.s, sp.t, 17, out);
}
function initRhoTpl(tpl, rho) {
  initLCState(tpl);
  xorBytesBI(tpl, 0, rho, 0, 4);
  tpl[41] ^= 2147483648 | 0;
}
function initRhoPrimeTpl(tpl, rhoPrime) {
  initLCState(tpl);
  xorBytesBI(tpl, 0, rhoPrime, 0, 8);
  tpl[33] ^= 2147483648 | 0;
}
function expandPolyA(sp, tpl, j, i, out, outOff) {
  const { s, t } = sp;
  s.set(tpl);
  const lo4 = unshuffle32(j | i << 8 | 2031616);
  s[8] ^= lo4 & 65535;
  s[9] ^= lo4 >>> 16;
  let cnt = 0;
  while (cnt < N) {
    _keccakP1600BI(s, t);
    for (let lane = 0; lane < 21 && cnt < N; lane += 3) {
      const i0 = lane << 1;
      const m0 = KECCAK_LC_MASK >>> lane & 1 ? -1 : 0;
      const e0 = s[i0] ^ m0, o0 = s[i0 + 1] ^ m0;
      const w0 = shuffle32(e0 & 65535 | o0 << 16);
      const w1 = shuffle32(e0 >>> 16 | o0 & 4294901760);
      const m1 = KECCAK_LC_MASK >>> lane + 1 & 1 ? -1 : 0;
      const e1 = s[i0 + 2] ^ m1, o1 = s[i0 + 3] ^ m1;
      const w2 = shuffle32(e1 & 65535 | o1 << 16);
      const w3 = shuffle32(e1 >>> 16 | o1 & 4294901760);
      const m2 = KECCAK_LC_MASK >>> lane + 2 & 1 ? -1 : 0;
      const e2 = s[i0 + 4] ^ m2, o2 = s[i0 + 5] ^ m2;
      const w4 = shuffle32(e2 & 65535 | o2 << 16);
      const w5 = shuffle32(e2 >>> 16 | o2 & 4294901760);
      let v;
      v = w0 & 8388607;
      if (v < Q)
        out[outOff + cnt++] = v;
      if (cnt >= N)
        break;
      v = (w0 >>> 24 | w1 << 8) & 8388607;
      if (v < Q)
        out[outOff + cnt++] = v;
      if (cnt >= N)
        break;
      v = (w1 >>> 16 | w2 << 16) & 8388607;
      if (v < Q)
        out[outOff + cnt++] = v;
      if (cnt >= N)
        break;
      v = w2 >>> 8 & 8388607;
      if (v < Q)
        out[outOff + cnt++] = v;
      if (cnt >= N)
        break;
      v = w3 & 8388607;
      if (v < Q)
        out[outOff + cnt++] = v;
      if (cnt >= N)
        break;
      v = (w3 >>> 24 | w4 << 8) & 8388607;
      if (v < Q)
        out[outOff + cnt++] = v;
      if (cnt >= N)
        break;
      v = (w4 >>> 16 | w5 << 16) & 8388607;
      if (v < Q)
        out[outOff + cnt++] = v;
      if (cnt >= N)
        break;
      v = w5 >>> 8 & 8388607;
      if (v < Q)
        out[outOff + cnt++] = v;
    }
  }
}
function expandPolyAMAC(sp, tpl, j, i, acc, sHat, sOff) {
  const { s, t } = sp;
  s.set(tpl);
  const lo4 = unshuffle32(j | i << 8 | 2031616);
  s[8] ^= lo4 & 65535;
  s[9] ^= lo4 >>> 16;
  let cnt = 0;
  while (cnt < N) {
    _keccakP1600BI(s, t);
    for (let lane = 0; lane < 21 && cnt < N; lane += 3) {
      const i0 = lane << 1;
      const m0 = KECCAK_LC_MASK >>> lane & 1 ? -1 : 0;
      const e0 = s[i0] ^ m0, o0 = s[i0 + 1] ^ m0;
      const w0 = shuffle32(e0 & 65535 | o0 << 16);
      const w1 = shuffle32(e0 >>> 16 | o0 & 4294901760);
      const m1 = KECCAK_LC_MASK >>> lane + 1 & 1 ? -1 : 0;
      const e1 = s[i0 + 2] ^ m1, o1 = s[i0 + 3] ^ m1;
      const w2 = shuffle32(e1 & 65535 | o1 << 16);
      const w3 = shuffle32(e1 >>> 16 | o1 & 4294901760);
      const m2 = KECCAK_LC_MASK >>> lane + 2 & 1 ? -1 : 0;
      const e2 = s[i0 + 4] ^ m2, o2 = s[i0 + 5] ^ m2;
      const w4 = shuffle32(e2 & 65535 | o2 << 16);
      const w5 = shuffle32(e2 >>> 16 | o2 & 4294901760);
      let v;
      v = w0 & 8388607;
      if (v < Q) {
        acc[cnt] += v * sHat[sOff + cnt];
        cnt++;
      }
      if (cnt >= N)
        break;
      v = (w0 >>> 24 | w1 << 8) & 8388607;
      if (v < Q) {
        acc[cnt] += v * sHat[sOff + cnt];
        cnt++;
      }
      if (cnt >= N)
        break;
      v = (w1 >>> 16 | w2 << 16) & 8388607;
      if (v < Q) {
        acc[cnt] += v * sHat[sOff + cnt];
        cnt++;
      }
      if (cnt >= N)
        break;
      v = w2 >>> 8 & 8388607;
      if (v < Q) {
        acc[cnt] += v * sHat[sOff + cnt];
        cnt++;
      }
      if (cnt >= N)
        break;
      v = w3 & 8388607;
      if (v < Q) {
        acc[cnt] += v * sHat[sOff + cnt];
        cnt++;
      }
      if (cnt >= N)
        break;
      v = (w3 >>> 24 | w4 << 8) & 8388607;
      if (v < Q) {
        acc[cnt] += v * sHat[sOff + cnt];
        cnt++;
      }
      if (cnt >= N)
        break;
      v = (w4 >>> 16 | w5 << 16) & 8388607;
      if (v < Q) {
        acc[cnt] += v * sHat[sOff + cnt];
        cnt++;
      }
      if (cnt >= N)
        break;
      v = w5 >>> 8 & 8388607;
      if (v < Q) {
        acc[cnt] += v * sHat[sOff + cnt];
        cnt++;
      }
    }
  }
}
function expandEta2(sp, tpl, nonce, out, outOff) {
  const { s, t } = sp;
  s.set(tpl);
  const lo8 = unshuffle32(nonce & 65535 | 2031616);
  s[16] ^= lo8 & 65535;
  s[17] ^= lo8 >>> 16;
  let cnt = 0;
  while (cnt < N) {
    _keccakP1600BI(s, t);
    for (let lane = 0; lane < 17 && cnt < N; lane++) {
      const m = KECCAK_LC_MASK >>> lane & 1 ? -1 : 0;
      const ev = s[lane << 1] ^ m;
      const od = s[(lane << 1) + 1] ^ m;
      let w = shuffle32(ev & 65535 | od << 16);
      for (let k = 0; k < 8 && cnt < N; k++, w >>>= 4) {
        const nib = w & 15;
        if (nib < 15)
          out[outOff + cnt++] = 2 - (nib - (205 * nib >> 10) * 5);
      }
      if (cnt >= N)
        break;
      w = shuffle32(ev >>> 16 | od & 4294901760);
      for (let k = 0; k < 8 && cnt < N; k++, w >>>= 4) {
        const nib = w & 15;
        if (nib < 15)
          out[outOff + cnt++] = 2 - (nib - (205 * nib >> 10) * 5);
      }
    }
  }
}
function sampleInBall(sp, seed, tau, out) {
  out.fill(0);
  const { s, t, buf } = sp;
  keccakAbsorbBI(s, t, buf, 136, 31, seed);
  unpackBILanes(buf, 0, s, 17);
  let signsLo = (buf[0] | buf[1] << 8 | buf[2] << 16 | buf[3] << 24) >>> 0;
  let signsHi = (buf[4] | buf[5] << 8 | buf[6] << 16 | buf[7] << 24) >>> 0;
  let pos = 8;
  const start = N - tau;
  for (let i = start; i < N; i++) {
    let b;
    do {
      if (pos >= 136) {
        _keccakP1600BI(s, t);
        unpackBILanes(buf, 0, s, 17);
        pos = 0;
      }
      b = buf[pos++];
    } while (b > i);
    out[i] = out[b];
    const bit = i - start < 32 ? signsLo & 1 : signsHi & 1;
    if (i - start < 32)
      signsLo >>>= 1;
    else
      signsHi >>>= 1;
    out[b] = 1 - (bit << 1);
  }
}
var ALPHA_1 = 2 * GAMMA2_1;
var ALPHA_2 = 2 * GAMMA2_2;
var ROUNDING_2 = /* @__PURE__ */ (() => ({
  highBitsAndPackW1(w, wOff, w1, w1Out, w1PackOff) {
    for (let c = 0; c < N; c += 2) {
      let v0 = w[wOff + c];
      v0 = v0 + (v0 >> 31 & Q) | 0;
      v0 = v0 - (Q - 1 - v0 >> 31 & Q) | 0;
      w[wOff + c] = v0;
      const h0 = Math.imul(v0 + 127 >> 7, 1025) + (1 << 21) >> 22 & 15;
      w1[wOff + c] = h0;
      let v1 = w[wOff + c + 1];
      v1 = v1 + (v1 >> 31 & Q) | 0;
      v1 = v1 - (Q - 1 - v1 >> 31 & Q) | 0;
      w[wOff + c + 1] = v1;
      const h1 = Math.imul(v1 + 127 >> 7, 1025) + (1 << 21) >> 22 & 15;
      w1[wOff + c + 1] = h1;
      w1Out[w1PackOff++] = h0 | h1 << 4;
    }
  },
  useHintAndPackW1(wApprox, hRow, w1Out, w1PackOff) {
    for (let c = 0; c < N; c += 2) {
      let v0 = wApprox[c];
      v0 = v0 + (v0 >> 31 & Q) | 0;
      v0 = v0 - (Q - 1 - v0 >> 31 & Q) | 0;
      let a10 = Math.imul(v0 + 127 >> 7, 1025) + (1 << 21) >> 22 & 15;
      if (hRow[c]) {
        let a00 = v0 - Math.imul(a10, ALPHA_2) | 0;
        a00 = a00 - (Q_HALF - a00 >> 31 & Q) | 0;
        a10 = a00 > 0 ? a10 + 1 & 15 : a10 - 1 & 15;
      }
      let v1 = wApprox[c + 1];
      v1 = v1 + (v1 >> 31 & Q) | 0;
      v1 = v1 - (Q - 1 - v1 >> 31 & Q) | 0;
      let a11 = Math.imul(v1 + 127 >> 7, 1025) + (1 << 21) >> 22 & 15;
      if (hRow[c + 1]) {
        let a01 = v1 - Math.imul(a11, ALPHA_2) | 0;
        a01 = a01 - (Q_HALF - a01 >> 31 & Q) | 0;
        a11 = a01 > 0 ? a11 + 1 & 15 : a11 - 1 & 15;
      }
      w1Out[w1PackOff++] = a10 | a11 << 4;
    }
  },
  lowBitsSubCheck(r0All, rOff, w, cs2, bound) {
    const b1 = bound - 1;
    let bad = 0;
    for (let c = 0; c < N; c++) {
      let v = w[rOff + c] - centerQ(cs2[c]) | 0;
      v = v + (v >> 31 & Q) | 0;
      v = v - (Q - 1 - v >> 31 & Q) | 0;
      const a1 = Math.imul(v + 127 >> 7, 1025) + (1 << 21) >> 22 & 15;
      let a0 = v - Math.imul(a1, ALPHA_2) | 0;
      a0 = a0 - (Q_HALF - a0 >> 31 & Q) | 0;
      bad |= b1 - a0 | b1 + a0;
      r0All[rOff + c] = a0;
    }
    return bad < 0;
  }
}))();
var INV_Q = 1 / Q;
function matRowMul7(w, wOff, A, aRow, z) {
  const a0 = aRow, a1 = aRow + 256, a2 = aRow + 512, a3 = aRow + 768, a4 = aRow + 1024, a5 = aRow + 1280, a6 = aRow + 1536;
  for (let c = 0; c < N; c++) {
    const sum = A[a0 + c] * z[c] + A[a1 + c] * z[256 + c] + A[a2 + c] * z[512 + c] + A[a3 + c] * z[768 + c] + A[a4 + c] * z[1024 + c] + A[a5 + c] * z[1280 + c] + A[a6 + c] * z[1536 + c];
    w[wOff + c] = sum - (sum * INV_Q | 0) * Q | 0;
  }
}
function getDilithium(opts_, coders) {
  const opts = opts_;
  const { K, L, GAMMA1, GAMMA2, TAU, ETA, OMEGA } = opts;
  const { CRH_BYTES, TR_BYTES, C_TILDE_BYTES, securityLevel } = opts;
  const { packEta, unpackEta, expandEta, packZ, unpackZ, rounding, matRowMul } = coders;
  const { highBitsAndPackW1, lowBitsSubCheck, useHintAndPackW1 } = rounding;
  const BETA = TAU * ETA;
  const ETA_POLY_BYTES = ETA === 2 ? 96 : 128;
  const Z_POLY_BYTES = GAMMA1 === GAMMA1_17 ? 576 : 640;
  const W1_POLY_BYTES = GAMMA2 === GAMMA2_2 ? 128 : 192;
  const PK_LEN = 32 + K * 320;
  const SK_LEN = 32 + 32 + TR_BYTES + (L + K) * ETA_POLY_BYTES + K * 416;
  const SIG_LEN = C_TILDE_BYTES + L * Z_POLY_BYTES + OMEGA + K;
  const tailMaskLanes = Z_POLY_BYTES - 544 >>> 3;
  const expandMask = (sp, tpl, kappa, maskBuf, out, outOff) => {
    const { s, t } = sp;
    s.set(tpl);
    const lo8 = unshuffle32(kappa & 65535 | 2031616);
    s[16] ^= lo8 & 65535;
    s[17] ^= lo8 >>> 16;
    let off = 0;
    for (let b = 0; b < 5; b++) {
      _keccakP1600BI(s, t);
      const nLanes = b < 4 ? 17 : tailMaskLanes;
      unpackBILanes(maskBuf, off, s, nLanes);
      off += nLanes << 3;
    }
    unpackZ(out, outOff, maskBuf, 0);
  };
  const signRandBytes = 32;
  const internal = Object.freeze({
    info: Object.freeze({ type: "internal-ml-dsa" }),
    lengths: Object.freeze({
      secretKey: SK_LEN,
      publicKey: PK_LEN,
      seed: 32,
      signature: SIG_LEN,
      signRand: signRandBytes
    }),
    keygen: (seed) => {
      const seedDst = new Uint8Array(32 + 2);
      const randSeed = seed === void 0;
      if (randSeed)
        seed = randomBytes2(32);
      abytesDoc(seed, 32, "seed");
      seedDst.set(seed);
      if (randSeed)
        cleanBytes(seed);
      seedDst[32] = K;
      seedDst[33] = L;
      const sp = newSponge();
      const seedExpanded = new Uint8Array(128);
      const s1 = new Int32Array(L * N);
      const s2 = new Int32Array(K * N);
      const s1Hat = new Int32Array(L * N);
      const acc = new Float64Array(N);
      const t = new Int32Array(N);
      const t0 = new Int32Array(N);
      const t1 = new Int32Array(N);
      try {
        shake256Fixed(sp, seedDst, null, null, seedExpanded);
        const rho = seedExpanded.subarray(0, 32);
        const rhoPrime = seedExpanded.subarray(32, 96);
        const K_ = seedExpanded.subarray(96, 128);
        initRhoPrimeTpl(sp.tpl, rhoPrime);
        for (let i = 0; i < L; i++)
          expandEta(sp, sp.tpl, i, s1, i * N);
        for (let i = 0; i < K; i++)
          expandEta(sp, sp.tpl, L + i, s2, i * N);
        s1Hat.set(s1);
        for (let i = 0; i < L; i++)
          nttForward(s1Hat, i * N);
        const publicKey = new Uint8Array(PK_LEN);
        publicKey.set(rho, 0);
        const secretKey = new Uint8Array(SK_LEN);
        secretKey.set(rho, 0);
        secretKey.set(K_, 32);
        let skOff = 64 + TR_BYTES;
        for (let i = 0; i < L; i++, skOff += ETA_POLY_BYTES)
          packEta(secretKey, skOff, s1, i * N);
        for (let i = 0; i < K; i++, skOff += ETA_POLY_BYTES)
          packEta(secretKey, skOff, s2, i * N);
        initRhoTpl(sp.tpl, rho);
        for (let i = 0, pkOff = 32; i < K; i++, pkOff += 320, skOff += 416) {
          acc.fill(0);
          for (let j = 0; j < L; j++)
            expandPolyAMAC(sp, sp.tpl, j, i, acc, s1Hat, j * N);
          for (let c = 0; c < N; c++) {
            const s = acc[c];
            t[c] = s - (s * INV_Q | 0) * Q | 0;
          }
          nttInverse(t, 0);
          power2RoundInto(t1, t0, t, s2, i * N);
          packT1(publicKey, pkOff, t1);
          packT0(secretKey, skOff, t0);
        }
        shake256Fixed(sp, publicKey, null, null, secretKey.subarray(64, 64 + TR_BYTES));
        return { publicKey, secretKey };
      } finally {
        cleanSponge(sp);
        cleanBytes(seedDst, seedExpanded, s1, s2, s1Hat, t, t0, t1, acc);
      }
    },
    getPublicKey: (secretKey) => {
      abytesDoc(secretKey, SK_LEN, "secretKey");
      const rho = secretKey.subarray(0, 32);
      const sp = newSponge();
      const s1Hat = new Int32Array(L * N);
      const s2 = new Int32Array(K * N);
      const acc = new Float64Array(N);
      const tmp = new Int32Array(N);
      const t1 = new Int32Array(N);
      try {
        let off = 64 + TR_BYTES;
        for (let i = 0; i < L; i++, off += ETA_POLY_BYTES) {
          unpackEta(s1Hat, i * N, secretKey, off);
          nttForward(s1Hat, i * N);
        }
        for (let i = 0; i < K; i++, off += ETA_POLY_BYTES) {
          unpackEta(s2, i * N, secretKey, off);
        }
        const publicKey = new Uint8Array(PK_LEN);
        publicKey.set(rho, 0);
        initRhoTpl(sp.tpl, rho);
        for (let i = 0, pkOff = 32; i < K; i++, pkOff += 320) {
          acc.fill(0);
          for (let j = 0; j < L; j++)
            expandPolyAMAC(sp, sp.tpl, j, i, acc, s1Hat, j * N);
          for (let c = 0; c < N; c++) {
            const s = acc[c];
            tmp[c] = s - (s * INV_Q | 0) * Q | 0;
          }
          nttInverse(tmp, 0);
          power2RoundInto(t1, tmp, tmp, s2, i * N);
          packT1(publicKey, pkOff, t1);
        }
        return publicKey;
      } finally {
        cleanSponge(sp);
        cleanBytes(s1Hat, s2, tmp, t1, acc);
      }
    },
    // NOTE: random is optional.
    sign: (msg, secretKey, opts2 = {}) => {
      opts2 = validateSigOpts(opts2, INTERNAL_SIG_OPT_KEYS);
      opts2 = validateInternalOpts(opts2, INTERNAL_SIG_OPT_KEYS);
      const { extraEntropy: random, externalMu = false } = opts2;
      if (externalMu)
        abytesDoc(msg, CRH_BYTES, "mu");
      else
        abytesDoc(msg, void 0, "msg");
      const ownRnd = random === false || random === void 0;
      const rnd = random === false ? new Uint8Array(32) : random === void 0 ? randomBytes2(signRandBytes) : random;
      abytesDoc(rnd, 32, "extraEntropy");
      const s1Hat = new Int32Array(L * N);
      const s2Hat = new Int32Array(K * N);
      const t0Hat = new Int32Array(K * N);
      try {
        abytesDoc(secretKey, SK_LEN, "secretKey");
        let off = 64 + TR_BYTES;
        for (let i = 0; i < L; i++, off += ETA_POLY_BYTES) {
          unpackEta(s1Hat, i * N, secretKey, off);
          nttForward(s1Hat, i * N);
        }
        for (let i = 0; i < K; i++, off += ETA_POLY_BYTES) {
          unpackEta(s2Hat, i * N, secretKey, off);
          nttForward(s2Hat, i * N);
        }
        for (let i = 0; i < K; i++, off += 416) {
          unpackT0(t0Hat, i * N, secretKey, off);
          nttForward(t0Hat, i * N);
        }
      } catch (error) {
        cleanBytes(s1Hat, s2Hat, t0Hat);
        if (ownRnd)
          cleanBytes(rnd);
        throw error;
      }
      const rho = secretKey.subarray(0, 32);
      const _K = secretKey.subarray(32, 64);
      const tr = secretKey.subarray(64, 64 + TR_BYTES);
      const sp = newSponge();
      const aLen = K * L * N;
      const lLen = L * N;
      const kLen = K * N;
      const slab = new Int32Array(aLen + 3 * lLen + 2 * kLen + 2 * N);
      let sOff = 0;
      const A = slab.subarray(sOff, sOff += aLen);
      const y = slab.subarray(sOff, sOff += lLen);
      const zNtt = slab.subarray(sOff, sOff += lLen);
      const w = slab.subarray(sOff, sOff += kLen);
      const cHat = slab.subarray(sOff, sOff += N);
      const zOut = slab.subarray(sOff, sOff += lLen);
      const tmp = slab.subarray(sOff, sOff += N);
      const r0All = slab.subarray(sOff, sOff += kLen);
      const mu = externalMu ? msg : new Uint8Array(CRH_BYTES);
      const rhoprime = new Uint8Array(CRH_BYTES);
      const maskBuf = new Uint8Array(Z_POLY_BYTES);
      const w1 = new Uint8Array(kLen);
      const cTildeIn = new Uint8Array(CRH_BYTES + K * W1_POLY_BYTES);
      const cTilde = new Uint8Array(C_TILDE_BYTES);
      const hintBuf = new Uint8Array(OMEGA + K);
      const zBound1 = GAMMA1 - BETA - 1;
      const r0Bound = GAMMA2 - BETA;
      const gamma2_1 = GAMMA2 - 1;
      try {
        initRhoTpl(sp.tpl, rho);
        for (let i = 0; i < K; i++) {
          for (let j = 0; j < L; j++)
            expandPolyA(sp, sp.tpl, j, i, A, (i * L + j) * N);
        }
        if (!externalMu)
          shake256Fixed(sp, tr, msg, null, mu);
        shake256Fixed(sp, _K, rnd, mu, rhoprime);
        if (ownRnd)
          cleanBytes(rnd);
        cTildeIn.set(mu, 0);
        initRhoPrimeTpl(sp.tpl, rhoprime);
        main_loop: for (let kappa = 0; ; ) {
          for (let i = 0; i < L; i++, kappa++) {
            expandMask(sp, sp.tpl, kappa, maskBuf, y, i * N);
          }
          zNtt.set(y);
          for (let i = 0; i < L; i++)
            nttForward(zNtt, i * N);
          for (let i = 0, w1PackOff = CRH_BYTES; i < K; i++, w1PackOff += W1_POLY_BYTES) {
            const wOff = i * N;
            matRowMul(w, wOff, A, i * L * N, zNtt);
            nttInverse(w, wOff);
            highBitsAndPackW1(w, wOff, w1, cTildeIn, w1PackOff);
          }
          shake256Fixed(sp, cTildeIn, null, null, cTilde);
          sampleInBall(sp, cTilde, TAU, cHat);
          nttForward(cHat, 0);
          for (let i = 0; i < L; i++) {
            const zOff = i * N;
            mulNTTInto(tmp, s1Hat, zOff, cHat);
            nttInverse(tmp, 0);
            let bad = 0;
            for (let c = 0; c < N; c++) {
              const zc = centerQ(tmp[c]) + y[zOff + c] | 0;
              bad |= zBound1 - zc | zBound1 + zc;
              zOut[zOff + c] = zc;
            }
            if (bad < 0)
              continue main_loop;
          }
          for (let i = 0; i < K; i++) {
            const rOff = i * N;
            mulNTTInto(tmp, s2Hat, rOff, cHat);
            nttInverse(tmp, 0);
            if (lowBitsSubCheck(r0All, rOff, w, tmp, r0Bound))
              continue main_loop;
          }
          let cnt = 0;
          hintBuf.fill(0);
          for (let i = 0; i < K; i++) {
            const hOff = i * N;
            mulNTTInto(tmp, t0Hat, hOff, cHat);
            nttInverse(tmp, 0);
            let bad = 0;
            for (let c = 0; c < N; c++) {
              const v = centerQ(tmp[c]);
              bad |= gamma2_1 - v | gamma2_1 + v;
              const zSigned = r0All[hOff + c] + v | 0;
              if (zSigned > GAMMA2 || zSigned < -GAMMA2 || zSigned === -GAMMA2 && w1[hOff + c] !== 0) {
                if (cnt >= OMEGA)
                  bad = -1;
                else
                  hintBuf[cnt++] = c;
              }
            }
            if (bad < 0)
              continue main_loop;
            hintBuf[OMEGA + i] = cnt;
          }
          const res = new Uint8Array(SIG_LEN);
          res.set(cTilde, 0);
          let sigOff = C_TILDE_BYTES;
          for (let i = 0; i < L; i++, sigOff += Z_POLY_BYTES)
            packZ(res, sigOff, zOut, i * N);
          res.set(hintBuf, sigOff);
          return res;
        }
      } finally {
        cleanSponge(sp);
        cleanBytes(slab, s1Hat, s2Hat, t0Hat, rhoprime, maskBuf, w1, cTildeIn, cTilde, hintBuf);
        if (ownRnd)
          cleanBytes(rnd);
        if (!externalMu)
          cleanBytes(mu);
      }
    },
    verify: (sig, msg, publicKey, opts2 = {}) => {
      opts2 = validateInternalOpts(opts2, INTERNAL_VER_OPT_KEYS);
      const { externalMu = false } = opts2;
      if (externalMu)
        abytesDoc(msg, CRH_BYTES, "mu");
      else
        abytesDoc(msg, void 0, "msg");
      abytesDoc(publicKey, PK_LEN, "publicKey");
      abytesDoc(sig, SIG_LEN, "signature");
      const sigCopy = copyBytes(sig);
      const cTilde = sigCopy.subarray(0, C_TILDE_BYTES);
      const hintOff = C_TILDE_BYTES + L * Z_POLY_BYTES;
      let prevK = 0;
      for (let i = 0; i < K; i++) {
        const ki = sigCopy[hintOff + OMEGA + i];
        if (ki < prevK || ki > OMEGA)
          return false;
        for (let j = prevK + 1; j < ki; j++) {
          if (sigCopy[hintOff + j] <= sigCopy[hintOff + j - 1])
            return false;
        }
        prevK = ki;
      }
      for (let j = prevK; j < OMEGA; j++)
        if (sigCopy[hintOff + j] !== 0)
          return false;
      const z = new Int32Array(L * N);
      for (let i = 0; i < L; i++) {
        unpackZ(z, i * N, sigCopy, C_TILDE_BYTES + i * Z_POLY_BYTES);
        if (polyChknormCentered(z, i * N, GAMMA1 - BETA))
          return false;
        nttForward(z, i * N);
      }
      const sp = newSponge();
      const rho = publicKey.subarray(0, 32);
      const tr = new Uint8Array(TR_BYTES);
      shake256Fixed(sp, publicKey, null, null, tr);
      const mu = externalMu ? msg : new Uint8Array(CRH_BYTES);
      if (!externalMu)
        shake256Fixed(sp, tr, msg, null, mu);
      const cHat = new Int32Array(N);
      sampleInBall(sp, cTilde, TAU, cHat);
      nttForward(cHat, 0);
      const c2In = new Uint8Array(CRH_BYTES + K * W1_POLY_BYTES);
      c2In.set(mu, 0);
      const acc = new Float64Array(N);
      const wApprox = new Int32Array(N);
      const t1Poly = new Int32Array(N);
      const hRow = new Uint8Array(N);
      initRhoTpl(sp.tpl, rho);
      for (let i = 0, hStart = 0, w1PackOff = CRH_BYTES; i < K; i++, w1PackOff += W1_POLY_BYTES) {
        unpackT1(t1Poly, publicKey, 32 + i * 320);
        for (let c = 0; c < N; c++)
          t1Poly[c] <<= D;
        nttForward(t1Poly, 0);
        acc.fill(0);
        for (let j = 0; j < L; j++)
          expandPolyAMAC(sp, sp.tpl, j, i, acc, z, j * N);
        for (let c = 0; c < N; c++) {
          const ti = t1Poly[c];
          const ci = cHat[c];
          const ct = Math.imul(ti, ci) - Math.imul(ti * ci * INV_Q | 0, Q) | 0;
          const sum = acc[c] - ct;
          wApprox[c] = sum - (sum * INV_Q | 0) * Q | 0;
        }
        nttInverse(wApprox, 0);
        const hEnd = sigCopy[hintOff + OMEGA + i];
        for (let j = hStart; j < hEnd; j++)
          hRow[sigCopy[hintOff + j]] = 1;
        useHintAndPackW1(wApprox, hRow, c2In, w1PackOff);
        for (let j = hStart; j < hEnd; j++)
          hRow[sigCopy[hintOff + j]] = 0;
        hStart = hEnd;
      }
      const c2 = new Uint8Array(C_TILDE_BYTES);
      shake256Fixed(sp, c2In, null, null, c2);
      return equalBytes(cTilde, c2);
    }
  });
  return Object.freeze({
    info: Object.freeze({ type: "ml-dsa" }),
    internal,
    securityLevel,
    keygen: internal.keygen,
    lengths: internal.lengths,
    getPublicKey: internal.getPublicKey,
    sign: (msg, secretKey, opts2 = {}) => {
      opts2 = validateSigOpts(opts2);
      const M = getMessage(msg, opts2.context);
      const res = internal.sign(M, secretKey, {
        extraEntropy: opts2.extraEntropy,
        externalMu: false
      });
      cleanBytes(M);
      return res;
    },
    verify: (sig, msg, publicKey, opts2 = {}) => {
      opts2 = validateVerOpts(opts2);
      abytesDoc(sig, void 0, "signature");
      return internal.verify(sig, getMessage(msg, opts2.context), publicKey, { externalMu: false });
    },
    prehash: (hash) => {
      checkHash(hash, securityLevel);
      const rawHash = hash;
      return Object.freeze({
        info: Object.freeze({ type: "hashml-dsa" }),
        securityLevel,
        lengths: internal.lengths,
        keygen: internal.keygen,
        getPublicKey: internal.getPublicKey,
        sign: (msg, secretKey, opts2 = {}) => {
          opts2 = validateSigOpts(opts2);
          const M = getMessagePrehash(rawHash, msg, opts2.context);
          const res = internal.sign(M, secretKey, {
            extraEntropy: opts2.extraEntropy,
            externalMu: false
          });
          cleanBytes(M);
          return res;
        },
        verify: (sig, msg, publicKey, opts2 = {}) => {
          opts2 = validateVerOpts(opts2);
          abytesDoc(sig, void 0, "signature");
          return internal.verify(sig, getMessagePrehash(rawHash, msg, opts2.context), publicKey, {
            externalMu: false
          });
        }
      });
    }
  });
}
var ml_dsa87 = /* @__PURE__ */ (() => getDilithium({
  ...PARAMS[5],
  CRH_BYTES: 64,
  TR_BYTES: 64,
  C_TILDE_BYTES: 64,
  securityLevel: 256
}, {
  packEta: packEta2,
  unpackEta: unpackEta2,
  expandEta: expandEta2,
  packZ: packZ20,
  unpackZ: unpackZ20,
  rounding: ROUNDING_2,
  matRowMul: matRowMul7
}))();

// packages/syzygy-cra-pqc-action/src/index.mjs
var PACKAGE_NAME = "@syzygy-pqc/cra-pqc-action";
var PACKAGE_VERSION = "1.1.0";
var SYZYGY_SCANNER_URL = "https://syzygy-pqc.eu/?scan=domain";
var ML_DSA_87_SIGNATURE_BYTES = 4627;
var ML_DSA_87_PUBLIC_KEY_BYTES = 2592;
var MAX_SCAN_FILE_BYTES = 512 * 1024;
var IGNORED_DIRS = /* @__PURE__ */ new Set([
  "node_modules",
  ".git",
  "dist",
  "build",
  "coverage",
  ".next",
  ".nuxt",
  ".turbo",
  ".cache",
  "target",
  "vendor",
  "__pycache__"
]);
var SCANNABLE_EXTENSIONS = /* @__PURE__ */ new Set([
  ".js",
  ".mjs",
  ".cjs",
  ".ts",
  ".tsx",
  ".jsx",
  ".py",
  ".go",
  ".rs",
  ".java",
  ".kt",
  ".c",
  ".h",
  ".cpp",
  ".hpp",
  ".cs",
  ".rb",
  ".php",
  ".swift",
  ".sh",
  ".bash",
  ".yaml",
  ".yml",
  ".toml",
  ".conf",
  ".cnf",
  ".ini",
  ".env",
  ".tf",
  ".hcl",
  ".pem"
]);
var HASH_COMMENT_EXTENSIONS = /* @__PURE__ */ new Set([
  ".py",
  ".rb",
  ".sh",
  ".bash",
  ".yaml",
  ".yml",
  ".toml",
  ".conf",
  ".cnf",
  ".ini",
  ".env",
  ".tf",
  ".hcl"
]);
var QUANTUM_VULN_RULES = Object.freeze([
  {
    id: "CRA-PQC-001",
    primitive: "RSA",
    family: "Integer Factorization (Classical Asymmetric)",
    category: "ASYMMETRIC",
    severity: "CRITICAL",
    cwe: "CWE-327",
    quantumThreat: "SHOR_POLYNOMIAL_BREAK",
    nistIr8547Status: "NIST IR 8547 (IPD Nov 12, 2024): Deprecate <=2030, Disallow <=2035; NSA CNSA 2.0 prefers PQC for new NSS Jan 1, 2027",
    cnsa20Remediation: "Replace with FIPS 204 ML-DSA-87 (signatures) and FIPS 203 ML-KEM-1024 (key establishment; optional HQC-256 non-lattice backup)",
    euCraMapping: "EU CRA (Reg (EU) 2024/2847) Annex I Part I point (2)(e) \u2014 State-of-the-Art Confidentiality & Integrity",
    cycloneDxPrimitive: "pke",
    cycloneDxFunctions: ["encrypt", "decrypt", "sign", "verify", "keygen"],
    classicalSecurityLevel: 112,
    nistQuantumSecurityLevel: 0,
    oid: "1.2.840.113549.1.1.1",
    patterns: [
      /\b(?:RSA(?:[-_ ]?(?:OAEP|PSS|SHA\d+|1024|2048|3072|4096))?|RS(?:256|384|512)|PS(?:256|384|512)|genrsa|NodeRSA)\b/i,
      /generateKeyPair(?:Sync)?\s*\(\s*['"`]rsa(?:-pss)?['"`]/i,
      /BEGIN\s+RSA\s+(?:PRIVATE|PUBLIC)\s+KEY/i
    ]
  },
  {
    id: "CRA-PQC-002",
    primitive: "PKCS1",
    family: "RSA PKCS#1 v1.5 Padding",
    category: "PADDING_SCHEME",
    severity: "CRITICAL",
    cwe: "CWE-780",
    quantumThreat: "PADDING_ORACLE_AND_SHOR",
    nistIr8547Status: "Disallowed immediately (Bleichenbacher / Marvin padding-oracle + Shor vulnerability; NIST SP 800-131A)",
    cnsa20Remediation: "Eliminate PKCS#1 v1.5 padding; migrate to FIPS 203 ML-KEM-1024 + HKDF-SHA-512 + AES-256-GCM",
    euCraMapping: "EU CRA (Reg (EU) 2024/2847) Annex I Part I points (2)(a) & (2)(e) \u2014 No Known Exploitable Vulnerabilities",
    cycloneDxPrimitive: "other",
    cycloneDxFunctions: ["encrypt", "decrypt"],
    classicalSecurityLevel: 0,
    nistQuantumSecurityLevel: 0,
    oid: void 0,
    // Padding scheme has no standalone algorithm OID
    patterns: [
      /\b(?:RSA_PKCS1(?:_OAEP)?_PADDING|PKCS#?1(?:\s*v?1\.5)?|pkcs1_v15|PKCS1v15)\b/i
    ]
  },
  {
    id: "CRA-PQC-003",
    primitive: "ECDSA",
    family: "Elliptic Curve Discrete Logarithm (NIST Curves)",
    category: "ASYMMETRIC_SIGN",
    severity: "HIGH",
    cwe: "CWE-327",
    quantumThreat: "SHOR_ECDLP_BREAK",
    nistIr8547Status: "NIST IR 8547 (IPD Nov 12, 2024): Deprecate <=2030, Disallow <=2035; NSA CNSA 2.0 requires ML-DSA-87 (and LMS/XMSS for firmware); FIPS 205 SLH-DSA-256s is an orthogonal NIST hash-based option",
    cnsa20Remediation: "Migrate signatures to NSA CNSA 2.0 FIPS 204 ML-DSA-87 (optionally paired with orthogonal NIST FIPS 205 SLH-DSA-256s archival defense-in-depth)",
    euCraMapping: "EU CRA (Reg (EU) 2024/2847) Annex I Part I point (2)(e) \u2014 Cryptographic Agility & Quantum-Safe Signing",
    cycloneDxPrimitive: "signature",
    cycloneDxFunctions: ["sign", "verify", "keygen"],
    classicalSecurityLevel: 128,
    nistQuantumSecurityLevel: 0,
    oid: "1.2.840.10045.2.1",
    patterns: [
      /\b(?:ECDSA|ES(?:256|384|512)|prime256v1|secp256r1|secp384r1|secp521r1|nistp256|nistp384)\b/i,
      /generateKeyPair(?:Sync)?\s*\(\s*['"`]ec['"`]/i
    ]
  },
  {
    id: "CRA-PQC-004",
    primitive: "Ed25519",
    family: "Edwards-Curve Discrete Logarithm (EdDSA)",
    category: "ASYMMETRIC_SIGN",
    severity: "HIGH",
    cwe: "CWE-327",
    quantumThreat: "SHOR_ECDLP_BREAK",
    nistIr8547Status: "NIST IR 8547 (IPD Nov 12, 2024): Quantum-vulnerable classical signature; transition to FIPS 204 ML-DSA-87 (CNSA 2.0) or orthogonal FIPS 205",
    cnsa20Remediation: "Upgrade to FIPS 204 ML-DSA-87 (4,627 B, CNSA 2.0) with optional orthogonal FIPS 205 SLH-DSA-256s archival seal",
    euCraMapping: "EU CRA (Reg (EU) 2024/2847) Annex I Part I point (2)(e) \u2014 Post-Quantum Code & Artifact Authenticity",
    cycloneDxPrimitive: "signature",
    cycloneDxFunctions: ["sign", "verify", "keygen"],
    classicalSecurityLevel: 128,
    nistQuantumSecurityLevel: 0,
    oid: "1.3.101.112",
    patterns: [
      /\b(?:Ed25519|Ed448|EdDSA)\b/i,
      /generateKeyPair(?:Sync)?\s*\(\s*['"`]ed(?:25519|448)['"`]/i
    ]
  },
  {
    id: "CRA-PQC-005",
    primitive: "secp256k1",
    family: "Koblitz Elliptic Curve (secp256k1)",
    category: "ASYMMETRIC_SIGN",
    severity: "CRITICAL",
    cwe: "CWE-327",
    quantumThreat: "SHOR_ECDLP_BREAK",
    nistIr8547Status: "Non-FIPS curve & quantum-vulnerable to Shor ECDLP; disallowed for CNSA 2.0 / EU sovereign systems",
    cnsa20Remediation: "Replace secp256k1 signing with FIPS 204 ML-DSA-87 (CNSA 2.0) + optional orthogonal FIPS 205 SLH-DSA-256s",
    euCraMapping: "EU CRA (Reg (EU) 2024/2847) Annex I Part I point (2)(e) \u2014 Standardized Quantum-Resistant Signatures",
    cycloneDxPrimitive: "signature",
    cycloneDxFunctions: ["sign", "verify", "keygen"],
    classicalSecurityLevel: 128,
    nistQuantumSecurityLevel: 0,
    oid: "1.3.132.0.10",
    patterns: [/\bsecp256k1\b/i]
  },
  {
    id: "CRA-PQC-006",
    primitive: "DH",
    family: "Finite-Field Diffie-Hellman (FFDHE)",
    category: "ASYMMETRIC_KEX",
    severity: "CRITICAL",
    cwe: "CWE-327",
    quantumThreat: "SHOR_HNDL_BREAK",
    nistIr8547Status: "NIST IR 8547 (IPD Nov 12, 2024): Vulnerable to Harvest-Now-Decrypt-Later (HNDL); Deprecate <=2030, Disallow <=2035",
    cnsa20Remediation: "Replace FFDHE/DH with FIPS 203 ML-KEM-1024 (CNSA 2.0; optional HQC-256 non-lattice backup)",
    euCraMapping: "EU CRA (Reg (EU) 2024/2847) Annex I Part I points (2)(d)-(e) \u2014 Long-Term Confidentiality Against HNDL",
    cycloneDxPrimitive: "key-agree",
    cycloneDxFunctions: ["keyderive", "keygen"],
    classicalSecurityLevel: 112,
    nistQuantumSecurityLevel: 0,
    oid: "1.2.840.113549.1.3.1",
    patterns: [
      /\b(?:createDiffieHellman(?:Group)?|DiffieHellman|DHE_RSA|DHE_DSS|FFDHE\d+|dhparam|modp(?:14|15|16))\b/i
    ]
  },
  {
    id: "CRA-PQC-007",
    primitive: "ECDH",
    family: "Classical-Only Elliptic Curve Diffie-Hellman",
    category: "ASYMMETRIC_KEX",
    severity: "HIGH",
    cwe: "CWE-327",
    quantumThreat: "SHOR_HNDL_BREAK",
    nistIr8547Status: "NIST IR 8547 (IPD Nov 12, 2024): Classical-only ECDH exposed to HNDL; mandate PQ hybrid or ML-KEM-1024",
    cnsa20Remediation: "Upgrade to PQ TLS 1.3 X25519MLKEM768 / SecP384r1MLKEM1024 or FIPS 203 ML-KEM-1024",
    euCraMapping: "EU CRA (Reg (EU) 2024/2847) Annex I Part I points (2)(d)-(e) \u2014 HNDL-Resilient Key Exchange",
    cycloneDxPrimitive: "key-agree",
    cycloneDxFunctions: ["keyderive", "keygen"],
    classicalSecurityLevel: 128,
    nistQuantumSecurityLevel: 0,
    oid: "1.3.132.1.12",
    patterns: [/\b(?:createECDH|ECDHE?(?:[-_](?:RSA|ECDSA))?|X25519|X448)\b/i],
    excludePattern: /\b(?:X25519MLKEM\d+|SecP\d+r1MLKEM\d+|ML[-_]?KEM[-_]?\d+\s*\+\s*X(?:25519|448)|MLKEM\d+)\b/i
  },
  {
    id: "CRA-PQC-008",
    primitive: "SHA-1",
    family: "Broken Cryptographic Hash (SHA-1)",
    category: "BROKEN_HASH",
    severity: "CRITICAL",
    cwe: "CWE-328",
    quantumThreat: "CLASSICAL_COLLISION_BROKEN",
    nistIr8547Status: "Disallowed by NIST SP 800-131A since 2013 (SHAttered chosen-prefix collisions); strictly forbidden in CNSA 2.0",
    cnsa20Remediation: "Replace immediately with SHA-384 / SHA-512 (CNSA 2.0) or domain-separated SHA-512 || SHA3-512",
    euCraMapping: "EU CRA (Reg (EU) 2024/2847) Annex I Part I points (2)(a) & (2)(e) \u2014 Eliminate Known Broken Primitives",
    cycloneDxPrimitive: "hash",
    cycloneDxFunctions: ["digest"],
    classicalSecurityLevel: 63,
    nistQuantumSecurityLevel: 0,
    oid: "1.3.14.3.2.26",
    patterns: [
      /createHash\s*\(\s*['"`]sha-?1['"`]\s*\)/i,
      /\b(?:SHA-?1|sha1WithRSA|HMAC-?SHA-?1|hmac-sha1)\b(?!\d)/i
    ]
  },
  {
    id: "CRA-PQC-009",
    primitive: "MD5",
    family: "Broken Cryptographic Hash (MD5)",
    category: "BROKEN_HASH",
    severity: "CRITICAL",
    cwe: "CWE-328",
    quantumThreat: "CLASSICAL_COLLISION_BROKEN",
    nistIr8547Status: "Cryptographically broken (practical collisions in seconds); disallowed across EU CRA, NIS2, and CNSA 2.0",
    cnsa20Remediation: "Replace immediately with SHA-512 || SHA3-512 (or SHA-384 minimum for CNSA 2.0)",
    euCraMapping: "EU CRA (Reg (EU) 2024/2847) Annex I Part I points (2)(a) & (2)(e) \u2014 Eliminate Known Broken Primitives",
    cycloneDxPrimitive: "hash",
    cycloneDxFunctions: ["digest"],
    classicalSecurityLevel: 18,
    nistQuantumSecurityLevel: 0,
    oid: "1.2.840.113549.2.5",
    patterns: [
      /createHash\s*\(\s*['"`]md5['"`]\s*\)/i,
      /\b(?:MD5|md5WithRSA|HMAC-?MD5)\b/i
    ]
  },
  {
    id: "CRA-PQC-010",
    primitive: "3DES",
    family: "Triple-DES 64-bit Block Cipher (Sweet32)",
    category: "BROKEN_SYMMETRIC",
    severity: "CRITICAL",
    cwe: "CWE-327",
    quantumThreat: "CLASSICAL_BLOCK_BROKEN",
    nistIr8547Status: "Disallowed by NIST SP 800-131A Rev 2 after 2023 (Sweet32 64-bit birthday collision + Grover)",
    cnsa20Remediation: "Replace immediately with AES-256-GCM (CNSA 2.0 compliant, 128-bit post-quantum Grover margin)",
    euCraMapping: "EU CRA (Reg (EU) 2024/2847) Annex I Part I points (2)(d)-(e) \u2014 Authenticated 256-bit Encryption",
    cycloneDxPrimitive: "block-cipher",
    cycloneDxFunctions: ["encrypt", "decrypt"],
    classicalSecurityLevel: 112,
    nistQuantumSecurityLevel: 0,
    oid: "1.2.840.113549.3.7",
    patterns: [
      /\b(?:3DES|TripleDES|TRIPLE[-_]?DES|des-ede3(?:-cbc|-cfb|-ofb)?|DES-CBC3|DESede)\b/i
    ]
  }
]);
var PQC_SAFE_RULES = Object.freeze([
  {
    primitive: "ML-KEM-1024",
    standard: "NIST FIPS 203",
    suiteClassification: "NSA_CNSA_2_0_APPROVED",
    family: "Module-Lattice KEM (Category 5)",
    cycloneDxPrimitive: "kem",
    cycloneDxFunctions: ["encapsulate", "decapsulate", "keygen"],
    classicalSecurityLevel: 256,
    nistQuantumSecurityLevel: 5,
    oid: "2.16.840.1.101.3.4.4.3",
    pattern: /\b(?:ML[-_]?KEM[-_]?1024|ml_kem1024|MLKEM1024|SecP384r1MLKEM1024)\b/i
  },
  {
    primitive: "ML-KEM-768",
    standard: "NIST FIPS 203",
    suiteClassification: "NIST_FIPS_203_CATEGORY_3",
    family: "Module-Lattice KEM (Category 3 / Hybrid TLS 1.3)",
    cycloneDxPrimitive: "kem",
    cycloneDxFunctions: ["encapsulate", "decapsulate", "keygen"],
    classicalSecurityLevel: 192,
    nistQuantumSecurityLevel: 3,
    oid: "2.16.840.1.101.3.4.4.2",
    pattern: /\b(?:ML[-_]?KEM[-_]?768|ml_kem768|X25519MLKEM768)\b/i
  },
  {
    primitive: "HQC-256",
    standard: "NIST March 2025 Non-Lattice KEM Selection (Pre-FIPS; CSOR OID pending)",
    suiteClassification: "NIST_PRE_FIPS_NON_LATTICE_BACKUP",
    family: "Code-Based Quasi-Cyclic KEM (Category 5 Backup)",
    cycloneDxPrimitive: "kem",
    cycloneDxFunctions: ["encapsulate", "decapsulate", "keygen"],
    classicalSecurityLevel: 256,
    nistQuantumSecurityLevel: 5,
    oid: void 0,
    // NIST CSOR OID not yet assigned
    pattern: /\b(?:HQC[-_]?256|hqc_256)\b/i
  },
  {
    primitive: "ML-DSA-87",
    standard: "NIST FIPS 204",
    suiteClassification: "NSA_CNSA_2_0_APPROVED",
    family: "Module-Lattice Signature (Category 5)",
    cycloneDxPrimitive: "signature",
    cycloneDxFunctions: ["sign", "verify", "keygen"],
    classicalSecurityLevel: 256,
    nistQuantumSecurityLevel: 5,
    oid: "2.16.840.1.101.3.4.3.19",
    pattern: /\b(?:ML[-_]?DSA[-_]?87|ml_dsa87)\b/i
  },
  {
    primitive: "SLH-DSA-SHA2-256s",
    standard: "NIST FIPS 205 (Orthogonal Archival \u2014 Not NSA CNSA 2.0)",
    suiteClassification: "NIST_FIPS_205_ORTHOGONAL_ARCHIVAL_NOT_CNSA_2_0",
    family: "Stateless Hash-Based Signature (SHA-2 Category 5)",
    cycloneDxPrimitive: "signature",
    cycloneDxFunctions: ["sign", "verify", "keygen"],
    classicalSecurityLevel: 256,
    nistQuantumSecurityLevel: 5,
    oid: "2.16.840.1.101.3.4.3.24",
    pattern: /\b(?:SLH[-_]?DSA[-_]?SHA2[-_]?256s|slh_dsa_sha2_256s)\b/i
  },
  {
    primitive: "SLH-DSA-SHAKE-256s",
    standard: "NIST FIPS 205 (Orthogonal Archival \u2014 Not NSA CNSA 2.0)",
    suiteClassification: "NIST_FIPS_205_ORTHOGONAL_ARCHIVAL_NOT_CNSA_2_0",
    family: "Stateless Hash-Based Signature (SHAKE Category 5)",
    cycloneDxPrimitive: "signature",
    cycloneDxFunctions: ["sign", "verify", "keygen"],
    classicalSecurityLevel: 256,
    nistQuantumSecurityLevel: 5,
    oid: "2.16.840.1.101.3.4.3.30",
    pattern: /\b(?:SLH[-_]?DSA[-_]?(?:SHAKE[-_]?)?256[sf]|slh_dsa_shake_256[sf])\b/i
  },
  {
    primitive: "AES-256-GCM",
    standard: "NIST FIPS 197 / SP 800-38D (CNSA 2.0)",
    suiteClassification: "NSA_CNSA_2_0_APPROVED",
    family: "Authenticated 256-bit Symmetric Cipher",
    cycloneDxPrimitive: "ae",
    cycloneDxFunctions: ["encrypt", "decrypt"],
    classicalSecurityLevel: 256,
    nistQuantumSecurityLevel: 5,
    oid: "2.16.840.1.101.3.4.1.46",
    pattern: /\baes[-_]?256[-_]?gcm\b/i
  },
  {
    primitive: "SHA-512",
    standard: "NIST FIPS 180-4 (CNSA 2.0)",
    suiteClassification: "NSA_CNSA_2_0_APPROVED",
    family: "Merkle-Damgard 512-bit Hash",
    cycloneDxPrimitive: "hash",
    cycloneDxFunctions: ["digest"],
    classicalSecurityLevel: 256,
    nistQuantumSecurityLevel: 5,
    oid: "2.16.840.1.101.3.4.2.3",
    pattern: /\bsha[-_]?512\b/i
  },
  {
    primitive: "SHA3-512",
    standard: "NIST FIPS 202 (Keccak Sponge)",
    suiteClassification: "NIST_FIPS_202_DUAL_HASH_COMBINER",
    family: "Sponge 512-bit Hash (Dual-Family Combiner)",
    cycloneDxPrimitive: "hash",
    cycloneDxFunctions: ["digest"],
    classicalSecurityLevel: 256,
    nistQuantumSecurityLevel: 5,
    oid: "2.16.840.1.101.3.4.2.10",
    pattern: /\bsha3[-_]?512\b/i
  }
]);
var VULNERABLE_NPM_DEPS = Object.freeze({
  "node-rsa": { primitive: "RSA", severity: "CRITICAL", remediation: "Replace node-rsa with @noble/post-quantum (ML-KEM-1024 / ML-DSA-87)" },
  md5: { primitive: "MD5", severity: "CRITICAL", remediation: "Remove md5 package; use Node crypto SHA-512 || SHA3-512" },
  sha1: { primitive: "SHA-1", severity: "CRITICAL", remediation: "Remove sha1 package; use Node crypto SHA-512 || SHA3-512" },
  elliptic: { primitive: "ECDSA", severity: "HIGH", remediation: "Replace elliptic (classical ECDSA/secp256k1) with @noble/post-quantum ML-DSA-87" },
  secp256k1: { primitive: "secp256k1", severity: "CRITICAL", remediation: "Transition off secp256k1 to FIPS 204 ML-DSA-87" },
  "node-forge": { primitive: "RSA", severity: "HIGH", remediation: "Audit node-forge RSA/PKCS1 usage and migrate key exchange & signing to FIPS 203/204" },
  jsrsasign: { primitive: "RSA", severity: "HIGH", remediation: "Migrate jsrsasign classical RSA/ECDSA tokens to FIPS 204 ML-DSA-87" },
  tweetnacl: { primitive: "Ed25519", severity: "HIGH", remediation: "Pair/replace classical Ed25519/X25519 with FIPS 203 ML-KEM-1024 & FIPS 204 ML-DSA-87" }
});
function toB64Url(buf) {
  return Buffer.from(buf).toString("base64url");
}
function fromB64Url(str) {
  return Buffer.from(String(str), "base64url");
}
function dualHashV2(input, domain = "CRA-PQC-ACTION-V1") {
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(String(input), "utf8");
  const sha512Hex = crypto.createHash("sha512").update(Buffer.from(`SYZYGY-V2-SHA2:${domain}:`, "utf8")).update(buf).digest("hex");
  const sha3_512Hex = crypto.createHash("sha3-512").update(Buffer.from(`SYZYGY-V2-SHA3:${domain}:`, "utf8")).update(buf).digest("hex");
  return {
    algorithm: "SHA-512||SHA3-512",
    domain,
    sha512Hex,
    sha3_512Hex,
    combinedHex: `${sha512Hex}${sha3_512Hex}`
  };
}
function parseSigningKeySeed(rawSeed) {
  const clean = String(rawSeed || "").trim();
  if (!clean) return null;
  if (/^[0-9a-f]{64}$/i.test(clean)) {
    return new Uint8Array(Buffer.from(clean, "hex"));
  }
  const b64u = Buffer.from(clean, "base64url");
  if (b64u.length === 32) {
    return new Uint8Array(b64u);
  }
  throw new Error("Invalid signing key seed: expected 64-char hex or 32-byte base64url seed");
}
function generateSigningKeypair(seed32, keyMode = void 0) {
  const isPersistent = Boolean(seed32);
  const seed = seed32 ? new Uint8Array(seed32) : new Uint8Array(crypto.randomBytes(32));
  const { publicKey, secretKey } = ml_dsa87.keygen(seed);
  const kid = `cra-mldsa87-${crypto.createHash("sha512").update(publicKey).digest("hex").slice(0, 12)}`;
  return {
    kid,
    keyMode: keyMode || (isPersistent ? "PERSISTENT_ORG_KEY" : "EPHEMERAL_RUNNER_KEY"),
    algorithm: "FIPS-204-ML-DSA-87",
    publicKey: new Uint8Array(publicKey),
    secretKey: new Uint8Array(secretKey),
    publicKeyBytes: publicKey.length,
    secretKeyBytes: secretKey.length
  };
}
function signComplianceVerdict(verdictPayload, keypair) {
  const signer = keypair || generateSigningKeypair();
  const canonicalJson = JSON.stringify(verdictPayload);
  const transcriptDigest = dualHashV2(canonicalJson, "SYZ-CRA-PQC-VERDICT-V1");
  const msgBytes = Buffer.from(transcriptDigest.combinedHex, "utf8");
  const signature = ml_dsa87.sign(msgBytes, signer.secretKey);
  if (signature.length !== ML_DSA_87_SIGNATURE_BYTES) {
    throw new Error(`FIPS 204 ML-DSA-87 invariant mismatch: got ${signature.length} B`);
  }
  return {
    algorithm: "FIPS-204-ML-DSA-87",
    library: "@noble/post-quantum",
    keyMode: signer.keyMode || "EPHEMERAL_RUNNER_KEY",
    kid: signer.kid,
    publicKeyB64Url: toB64Url(signer.publicKey),
    publicKeyBytes: signer.publicKey.length,
    signatureB64Url: toB64Url(signature),
    signatureBytes: signature.length,
    signatureSha256Prefix: crypto.createHash("sha256").update(signature).digest("hex").slice(0, 16),
    transcriptDigest,
    signedAtIso: (/* @__PURE__ */ new Date()).toISOString()
  };
}
function verifyComplianceVerdict(verdictPayload, attestation) {
  if (!verdictPayload || !attestation || attestation.algorithm !== "FIPS-204-ML-DSA-87") {
    return { valid: false, mlDsa87Valid: false, dualHashValid: false, reason: "INVALID_ATTESTATION_ENVELOPE" };
  }
  try {
    const canonicalJson = JSON.stringify(verdictPayload);
    const expected = dualHashV2(canonicalJson, attestation.transcriptDigest?.domain || "SYZ-CRA-PQC-VERDICT-V1");
    const actualHex = String(attestation.transcriptDigest?.combinedHex || "");
    const expectedBuf = Buffer.from(expected.combinedHex, "utf8");
    const actualBuf = Buffer.from(actualHex, "utf8");
    const dualHashValid = expectedBuf.length === actualBuf.length && crypto.timingSafeEqual(expectedBuf, actualBuf);
    const sigBytes = new Uint8Array(fromB64Url(attestation.signatureB64Url));
    const pubBytes = new Uint8Array(fromB64Url(attestation.publicKeyB64Url));
    if (sigBytes.length !== ML_DSA_87_SIGNATURE_BYTES || pubBytes.length !== ML_DSA_87_PUBLIC_KEY_BYTES) {
      return { valid: false, mlDsa87Valid: false, dualHashValid, reason: "INVALID_FIPS204_KEY_OR_SIG_LENGTH" };
    }
    const mlDsa87Valid = ml_dsa87.verify(sigBytes, Buffer.from(expected.combinedHex, "utf8"), pubBytes);
    const valid = dualHashValid && mlDsa87Valid;
    return {
      valid,
      mlDsa87Valid,
      dualHashValid,
      reason: valid ? "VERIFIED_FIPS204_ML_DSA_87" : !dualHashValid ? "TRANSCRIPT_DIGEST_MISMATCH" : "ML_DSA_87_SIGNATURE_INVALID"
    };
  } catch (err) {
    return {
      valid: false,
      mlDsa87Valid: false,
      dualHashValid: false,
      reason: `VERIFY_ERROR:${err instanceof Error ? err.message : String(err)}`
    };
  }
}
function usesHashComments(filename) {
  const base = path.basename(String(filename || ""));
  if (base === "Dockerfile" || base.startsWith("Dockerfile.")) return true;
  return HASH_COMMENT_EXTENSIONS.has(path.extname(base).toLowerCase());
}
function stripInlineComment(line, hashCommentLang = false) {
  let inSingle = false;
  let inDouble = false;
  let inTemplate = false;
  let escaped = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (escaped) {
      escaped = false;
      continue;
    }
    if (ch === "\\") {
      escaped = true;
      continue;
    }
    if (!inDouble && !inTemplate && ch === "'") {
      inSingle = !inSingle;
      continue;
    }
    if (!inSingle && !inTemplate && ch === '"') {
      inDouble = !inDouble;
      continue;
    }
    if (!inSingle && !inDouble && !hashCommentLang && ch === "`") {
      inTemplate = !inTemplate;
      continue;
    }
    if (!inSingle && !inDouble && !inTemplate) {
      if (!hashCommentLang && ch === "/" && line[i + 1] === "/") {
        return line.slice(0, i);
      }
      if (hashCommentLang && ch === "#") {
        return line.slice(0, i);
      }
    }
  }
  return line;
}
function isPureCodeComment(line, hashCommentLang) {
  const trimmed = line.trim();
  if (!trimmed) return true;
  const isSlashComment = /^(?:\/\/|\/\*|\*)/.test(trimmed);
  const isHashComment = hashCommentLang && trimmed.startsWith("#");
  if (isSlashComment || isHashComment) {
    if (/BEGIN\s+(?:RSA|EC)\s+|openssl\s+genrsa|openssl\s+dhparam/i.test(trimmed)) {
      return false;
    }
    return true;
  }
  return false;
}
function scanSourceText(code, filename = "snippet.ts") {
  const findings = [];
  const pqcAssets = [];
  const lines = String(code || "").split(/\r?\n/);
  const hashLang = usesHashComments(filename);
  for (let i = 0; i < lines.length; i += 1) {
    const rawLine = lines[i];
    const lineNumber = i + 1;
    if (isPureCodeComment(rawLine, hashLang)) continue;
    const codeLine = stripInlineComment(rawLine, hashLang);
    if (!codeLine.trim()) continue;
    for (const rule of QUANTUM_VULN_RULES) {
      if (rule.excludePattern && rule.excludePattern.test(codeLine)) {
        continue;
      }
      let matchedText = null;
      let column = 1;
      for (const re of rule.patterns) {
        const m = re.exec(codeLine);
        if (m) {
          matchedText = m[0];
          column = (m.index ?? 0) + 1;
          break;
        }
      }
      if (matchedText) {
        findings.push({
          ruleId: rule.id,
          primitive: rule.primitive,
          family: rule.family,
          category: rule.category,
          severity: rule.severity,
          cwe: rule.cwe,
          quantumThreat: rule.quantumThreat,
          file: filename,
          line: lineNumber,
          column,
          matchedIndicator: matchedText,
          excerpt: codeLine.trim().slice(0, 140),
          nistIr8547Status: rule.nistIr8547Status,
          cnsa20Remediation: rule.cnsa20Remediation,
          euCraMapping: rule.euCraMapping
        });
      }
    }
    for (const safeRule of PQC_SAFE_RULES) {
      const m = safeRule.pattern.exec(codeLine);
      if (m) {
        pqcAssets.push({
          primitive: safeRule.primitive,
          standard: safeRule.standard,
          suiteClassification: safeRule.suiteClassification,
          family: safeRule.family,
          file: filename,
          line: lineNumber,
          matchedIndicator: m[0],
          classicalSecurityLevel: safeRule.classicalSecurityLevel,
          nistQuantumSecurityLevel: safeRule.nistQuantumSecurityLevel,
          oid: safeRule.oid
        });
      }
    }
  }
  return { findings, pqcAssets, linesScanned: lines.length };
}
function scanPackageJsonDeps(pkg, manifestPath = "package.json") {
  const findings = [];
  const pqcDeps = [];
  if (!pkg || typeof pkg !== "object") return { findings, pqcDeps };
  const allDeps = {
    ...pkg.dependencies && typeof pkg.dependencies === "object" ? pkg.dependencies : {},
    ...pkg.devDependencies && typeof pkg.devDependencies === "object" ? pkg.devDependencies : {}
  };
  for (const [depName, depVersion] of Object.entries(allDeps)) {
    const lower = depName.toLowerCase();
    if (Object.prototype.hasOwnProperty.call(VULNERABLE_NPM_DEPS, lower)) {
      const spec = VULNERABLE_NPM_DEPS[lower];
      findings.push({
        ruleId: "CRA-DEP-001",
        primitive: spec.primitive,
        family: `Classical Crypto Dependency (${depName}@${depVersion})`,
        category: "DEPENDENCY",
        severity: spec.severity,
        cwe: "CWE-1104",
        quantumThreat: "QUANTUM_VULNERABLE_DEPENDENCY",
        file: manifestPath,
        line: 1,
        column: 1,
        matchedIndicator: `${depName}@${depVersion}`,
        excerpt: `"${depName}": "${depVersion}"`,
        nistIr8547Status: "NIST IR 8547 (IPD Nov 12, 2024): Third-party dependency exposes classical-only cryptography",
        cnsa20Remediation: spec.remediation,
        euCraMapping: "EU CRA (Reg (EU) 2024/2847) Annex I Part I point (2)(a) & Art. 13(5) \u2014 Third-Party Due Diligence"
      });
    }
    if (lower === "@noble/post-quantum" || lower.startsWith("@syzygy-pqc/") || lower.includes("liboqs")) {
      pqcDeps.push({ name: depName, version: String(depVersion) });
    }
  }
  return { findings, pqcDeps };
}
function buildNpmPurl(pkgName, versionRange) {
  const cleanVersion = String(versionRange || "0.0.0").replace(/^[\^~>=<\s]+/, "").trim() || "0.0.0";
  if (pkgName.startsWith("@")) {
    const [scope, name] = pkgName.split("/");
    return `pkg:npm/${encodeURIComponent(scope)}/${encodeURIComponent(name || "")}@${encodeURIComponent(cleanVersion)}`;
  }
  return `pkg:npm/${encodeURIComponent(pkgName)}@${encodeURIComponent(cleanVersion)}`;
}
function generateCycloneDx16Cbom({
  projectName = "scanned-target",
  projectVersion = "1.0.0",
  packageJson = null,
  findings = [],
  pqcAssets = [],
  scanTarget = "."
}) {
  const nowIso = (/* @__PURE__ */ new Date()).toISOString();
  const rootRef = `pkg:generic/${encodeURIComponent(projectName)}@${encodeURIComponent(projectVersion)}`;
  const components = [];
  const dependsOn = [];
  const deps = packageJson?.dependencies && typeof packageJson.dependencies === "object" ? packageJson.dependencies : {};
  const devDeps = packageJson?.devDependencies && typeof packageJson.devDependencies === "object" ? packageJson.devDependencies : {};
  for (const [depName, depVer] of Object.entries(deps)) {
    const purl = buildNpmPurl(depName, depVer);
    components.push({
      type: "library",
      "bom-ref": purl,
      name: depName,
      version: String(depVer).replace(/^[\^~>=<\s]+/, "") || "0.0.0",
      scope: "required",
      purl
    });
    dependsOn.push(purl);
  }
  for (const [depName, depVer] of Object.entries(devDeps)) {
    const purl = buildNpmPurl(depName, depVer);
    components.push({
      type: "library",
      "bom-ref": purl,
      name: depName,
      version: String(depVer).replace(/^[\^~>=<\s]+/, "") || "0.0.0",
      scope: "optional",
      purl
    });
  }
  const vulnByPrimitive = /* @__PURE__ */ new Map();
  for (const f of findings) {
    if (!vulnByPrimitive.has(f.primitive)) vulnByPrimitive.set(f.primitive, []);
    vulnByPrimitive.get(f.primitive).push(f);
  }
  const vulnerabilities = [];
  for (const [primitive, list] of vulnByPrimitive.entries()) {
    const rule = QUANTUM_VULN_RULES.find((r) => r.primitive === primitive);
    const bomRef = `cbom:vuln:${primitive.toLowerCase().replace(/[^a-z0-9]+/g, "-")}`;
    components.push({
      type: "cryptographic-asset",
      "bom-ref": bomRef,
      name: primitive,
      description: `${list[0].family} \u2014 quantum-vulnerable primitive detected in ${list.length} location(s)`,
      cryptoProperties: {
        assetType: "algorithm",
        ...rule?.oid ? { oid: rule.oid } : {},
        algorithmProperties: {
          primitive: rule?.cycloneDxPrimitive || "other",
          classicalSecurityLevel: rule?.classicalSecurityLevel ?? 0,
          nistQuantumSecurityLevel: 0,
          cryptoFunctions: rule?.cycloneDxFunctions ? [...rule.cycloneDxFunctions] : ["other"]
        }
      },
      evidence: {
        occurrences: list.slice(0, 25).map((item) => ({
          location: item.file,
          line: item.line,
          additionalContext: item.matchedIndicator
        }))
      },
      properties: [
        { name: "syzygy:quantumPosture", value: "VULNERABLE" },
        { name: "syzygy:severity", value: list[0].severity },
        { name: "syzygy:nistIr8547", value: list[0].nistIr8547Status },
        { name: "syzygy:cnsa20Remediation", value: list[0].cnsa20Remediation }
      ]
    });
    dependsOn.push(bomRef);
    vulnerabilities.push({
      id: `SYZ-QUANTUM-${primitive.toUpperCase().replace(/[^A-Z0-9]+/g, "-")}`,
      source: { name: "SYZYGY CRA-PQC Scanner (NIST IR 8547 / CNSA 2.0)", url: SYZYGY_SCANNER_URL },
      ratings: [{ severity: list[0].severity.toLowerCase(), method: "other" }],
      cwes: [Number(String(list[0].cwe || "CWE-327").replace(/\D+/g, "")) || 327],
      description: `${primitive} detected at ${list.length} occurrence(s). ${list[0].nistIr8547Status}`,
      recommendation: list[0].cnsa20Remediation,
      affects: [{ ref: bomRef }]
    });
  }
  const safeByPrimitive = /* @__PURE__ */ new Map();
  for (const a of pqcAssets) {
    if (!safeByPrimitive.has(a.primitive)) safeByPrimitive.set(a.primitive, []);
    safeByPrimitive.get(a.primitive).push(a);
  }
  for (const [primitive, list] of safeByPrimitive.entries()) {
    const rule = PQC_SAFE_RULES.find((r) => r.primitive === primitive);
    const bomRef = `cbom:pqc:${primitive.toLowerCase().replace(/[^a-z0-9]+/g, "-")}`;
    components.push({
      type: "cryptographic-asset",
      "bom-ref": bomRef,
      name: primitive,
      description: `${list[0].standard} \u2014 ${list[0].family} (detected in ${list.length} location(s))`,
      cryptoProperties: {
        assetType: "algorithm",
        ...rule?.oid ? { oid: rule.oid } : {},
        algorithmProperties: {
          primitive: rule?.cycloneDxPrimitive || "other",
          classicalSecurityLevel: list[0].classicalSecurityLevel,
          nistQuantumSecurityLevel: list[0].nistQuantumSecurityLevel,
          cryptoFunctions: rule?.cycloneDxFunctions ? [...rule.cycloneDxFunctions] : ["other"]
        }
      },
      evidence: {
        occurrences: list.slice(0, 25).map((item) => ({
          location: item.file,
          line: item.line,
          additionalContext: item.matchedIndicator
        }))
      },
      properties: [
        { name: "syzygy:quantumPosture", value: "QUANTUM_SAFE" },
        { name: "syzygy:suite-classification", value: rule?.suiteClassification || "NIST_PQC" },
        { name: "syzygy:standard", value: list[0].standard }
      ]
    });
    dependsOn.push(bomRef);
  }
  return {
    $schema: "http://cyclonedx.org/schema/bom-1.6.schema.json",
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    serialNumber: `urn:uuid:${crypto.randomUUID()}`,
    version: 1,
    metadata: {
      timestamp: nowIso,
      tools: {
        components: [
          {
            type: "application",
            author: "Syzygy Holdings B.V.",
            name: PACKAGE_NAME,
            version: PACKAGE_VERSION
          }
        ]
      },
      component: {
        type: "application",
        "bom-ref": rootRef,
        name: projectName,
        version: projectVersion,
        description: `CycloneDX 1.6 SBOM + CBOM generated for target: ${scanTarget}`
      },
      properties: [
        { name: "eu.cra.regulation", value: "Regulation (EU) 2024/2847" },
        { name: "nist.ir.8547.ipd", value: "2024-11-12" },
        { name: "nsa.cnsa.2.0.preference", value: "2027-01-01" }
      ]
    },
    components,
    dependencies: [{ ref: rootRef, dependsOn }],
    vulnerabilities
  };
}
function generateSarif210(report) {
  const sarifRules = [
    ...QUANTUM_VULN_RULES.map((r) => ({
      id: r.id,
      name: `QuantumVulnerable${r.primitive.replace(/[^A-Za-z0-9]/g, "")}`,
      shortDescription: { text: `${r.primitive} \u2014 ${r.family}` },
      fullDescription: { text: `${r.nistIr8547Status}. Remediation: ${r.cnsa20Remediation}` },
      defaultConfiguration: { level: r.severity === "CRITICAL" || r.severity === "HIGH" ? "error" : "warning" },
      properties: { severity: r.severity, cwe: r.cwe, euCraMapping: r.euCraMapping }
    })),
    {
      id: "CRA-DEP-001",
      name: "QuantumVulnerableDependency",
      shortDescription: { text: "Classical-only cryptographic third-party dependency" },
      fullDescription: { text: "EU CRA Annex I Part I point (2)(a) & Art. 13(5) third-party cryptographic due diligence." },
      defaultConfiguration: { level: "error" },
      properties: { severity: "HIGH", cwe: "CWE-1104" }
    }
  ];
  const ruleIndexMap = Object.fromEntries(sarifRules.map((r, i) => [r.id, i]));
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: PACKAGE_NAME,
            version: PACKAGE_VERSION,
            informationUri: "https://github.com/arrowv14342492abdoul-ship-it/syzygy-cra-pqc-action",
            rules: sarifRules
          }
        },
        invocations: [
          {
            executionSuccessful: true,
            properties: {
              verdict: report.verdict,
              craMode: report.craReadiness?.craMode,
              craScore: report.craReadiness?.score,
              findingsCount: report.summary?.findingsCount ?? 0
            }
          }
        ],
        results: (report.findings || []).map((f) => ({
          ruleId: f.ruleId,
          ruleIndex: ruleIndexMap[f.ruleId] ?? 0,
          level: f.severity === "CRITICAL" || f.severity === "HIGH" ? "error" : "warning",
          message: {
            text: `[${f.primitive} / ${f.cwe}] ${f.family} detected (${f.matchedIndicator}). ${f.cnsa20Remediation}`
          },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.file },
                region: {
                  startLine: Math.max(1, Number(f.line) || 1),
                  startColumn: Math.max(1, Number(f.column) || 1)
                }
              }
            }
          ],
          properties: {
            severity: f.severity,
            euCraMapping: f.euCraMapping
          }
        }))
      }
    ]
  };
}
function daysUntil(isoDate) {
  return Math.ceil((Date.parse(isoDate) - Date.now()) / (24 * 60 * 60 * 1e3));
}
function scoreEuCraReadiness({
  findings = [],
  pqcAssets = [],
  hasPackageJson = false,
  hasSecurityMd = false,
  craMode = "full",
  cbomAssetsCount = 0,
  isSnippetMode = false
}) {
  const criticalCount = findings.filter((f) => f.severity === "CRITICAL").length;
  const highCount = findings.filter((f) => f.severity === "HIGH").length;
  const uniqueVulnPrimitives = [...new Set(findings.map((f) => f.primitive))];
  const uniquePqcPrimitives = [...new Set(pqcAssets.map((a) => a.primitive))];
  const hasBrokenClassic = findings.some((f) => ["SHA-1", "MD5", "3DES", "PKCS1"].includes(f.primitive));
  const hasPqcKemOrSig = uniquePqcPrimitives.some(
    (p) => ["ML-KEM-1024", "ML-KEM-768", "HQC-256", "ML-DSA-87", "SLH-DSA-SHAKE-256s", "SLH-DSA-SHA2-256s"].includes(p)
  );
  const hasNonLatticeDiversity = uniquePqcPrimitives.some(
    (p) => ["HQC-256", "SLH-DSA-SHAKE-256s", "SLH-DSA-SHA2-256s"].includes(p)
  );
  let annexIScore = 100;
  annexIScore -= Math.min(60, criticalCount * 18);
  annexIScore -= Math.min(35, highCount * 11);
  if (hasBrokenClassic) annexIScore -= 15;
  if (hasPqcKemOrSig && findings.length === 0) annexIScore = Math.min(100, annexIScore + 5);
  annexIScore = Math.max(0, Math.min(100, Math.round(annexIScore)));
  let art14Score = 20;
  if (cbomAssetsCount > 0 || hasPackageJson) art14Score += 25;
  if (hasSecurityMd) art14Score += 35;
  else if (isSnippetMode && (cbomAssetsCount > 0 || hasPackageJson)) art14Score += 20;
  if (!hasBrokenClassic && findings.length === 0) art14Score += 20;
  else if (!hasBrokenClassic) art14Score += 10;
  art14Score = Math.max(0, Math.min(100, Math.round(art14Score)));
  let ceMarkScore = Math.round(annexIScore * 0.6 + art14Score * 0.25);
  if (hasPqcKemOrSig) ceMarkScore += 10;
  if (hasNonLatticeDiversity) ceMarkScore += 5;
  ceMarkScore = Math.max(0, Math.min(100, ceMarkScore));
  const normalizedMode = ["annex-i", "art-14", "ce-2027", "full"].includes(craMode) ? craMode : "full";
  let score;
  if (normalizedMode === "annex-i") score = annexIScore;
  else if (normalizedMode === "art-14") score = art14Score;
  else if (normalizedMode === "ce-2027") score = ceMarkScore;
  else score = Math.round(annexIScore * 0.45 + art14Score * 0.25 + ceMarkScore * 0.3);
  let grade = "F";
  if (score >= 95 && findings.length === 0) grade = "A+";
  else if (score >= 85) grade = "A";
  else if (score >= 70) grade = "B";
  else if (score >= 55) grade = "C";
  else if (score >= 40) grade = "D";
  const statusOf = (s) => s >= 80 ? "COMPLIANT" : s >= 55 ? "AT_RISK" : "NON_COMPLIANT";
  return {
    regulation: "Regulation (EU) 2024/2847 (EU Cyber Resilience Act)",
    craMode: normalizedMode,
    score,
    grade,
    overallStatus: statusOf(score),
    pillars: {
      annexISecurityByDesign: {
        score: annexIScore,
        status: statusOf(annexIScore),
        legalBasis: "Annex I Part I points (2)(a), (2)(d), (2)(e) & Part II point (1)",
        summary: findings.length === 0 ? "No broken or quantum-vulnerable classical primitives detected." : `${findings.length} finding(s) across ${uniqueVulnPrimitives.join(", ")} violate EU CRA Annex I Part I point (2)(e) state-of-the-art cryptography.`
      },
      article14ReportingReadiness: {
        score: art14Score,
        status: statusOf(art14Score),
        activeSince: "2026-09-11",
        chapterIvCabDate: "2026-06-11",
        enisaReportingSla: "24h Early Warning / 72h CSIRT Notification / 14d\u20131m Final Report",
        hasSecurityPolicy: hasSecurityMd,
        cbomMachineReadable: true,
        summary: hasSecurityMd ? "CycloneDX 1.6 SBOM+CBOM + non-empty SECURITY.md disclosure policy ready for ENISA Art. 14 24h/72h workflow." : "Missing non-empty SECURITY.md coordinated vulnerability disclosure policy required for Art. 14 readiness."
      },
      ceMark2027Posture: {
        score: ceMarkScore,
        status: statusOf(ceMarkScore),
        mandatoryDeadline: "2027-12-11",
        daysUntilMandatory: daysUntil("2027-12-11T23:59:59Z"),
        cnsa20Deadline: "2027-01-01",
        daysUntilCnsa20: daysUntil("2027-01-01T00:00:00Z"),
        pqcPrimitivesDetected: uniquePqcPrimitives,
        nonLatticeBackupDetected: hasNonLatticeDiversity,
        summary: findings.length === 0 && hasPqcKemOrSig ? "Repository demonstrates CNSA 2.0 / FIPS 203-204-205 readiness ahead of Dec 11, 2027 CE-mark enforcement." : "Remediate classical asymmetric & broken primitives and adopt crypto-agile FIPS 203/204 prior to Dec 11, 2027."
      }
    }
  };
}
function renderPrBadgeMarkdown(report) {
  const verdictIcon = report.verdict === "PASS" ? "PASS" : "FAIL";
  const score = report.craReadiness.score;
  const grade = report.craReadiness.grade;
  const critHigh = report.summary.criticalCount + report.summary.highCount;
  const cbomCryptoCount = report.cbom.components.filter((c) => c.type === "cryptographic-asset").length;
  const sigFp = report.attestation.signatureSha256Prefix;
  const kid = report.attestation.kid;
  const keyMode = report.attestation.keyMode;
  const lines = [
    `### SYZYGY EU CRA & Post-Quantum Compliance Gate \u2014 **${verdictIcon}** (Score: **${score}/100 \xB7 Grade ${grade}**)`,
    ``,
    `| Control | Status | Details |`,
    `| :--- | :--- | :--- |`,
    `| **EU CRA Annex I Part I (Security-by-Design)** | \`${report.craReadiness.pillars.annexISecurityByDesign.status}\` | ${report.craReadiness.pillars.annexISecurityByDesign.score}/100 (${report.summary.findingsCount} total / ${critHigh} CRITICAL+HIGH) |`,
    `| **EU CRA Art. 14 (Live Sept 11, 2026)** | \`${report.craReadiness.pillars.article14ReportingReadiness.status}\` | ${report.craReadiness.pillars.article14ReportingReadiness.score}/100 \xB7 CycloneDX 1.6 CBOM (${cbomCryptoCount} crypto assets) |`,
    `| **EU CRA CE-Mark (Dec 11, 2027)** | \`${report.craReadiness.pillars.ceMark2027Posture.status}\` | ${report.craReadiness.pillars.ceMark2027Posture.score}/100 \xB7 PQC detected: ${report.summary.pqcPrimitivesDetected.join(", ") || "None"} |`,
    `| **FIPS 204 ML-DSA-87 Verdict Seal** | \`SIGNED (4,627 B \xB7 ${keyMode})\` | \`kid=${kid}\` \xB7 \`sha256:${sigFp}\` |`,
    ``
  ];
  if (report.findings.length > 0) {
    lines.push(`#### Top Quantum-Vulnerable Findings (NIST IR 8547 / CNSA 2.0)`);
    lines.push(`| File:Line | Primitive | Severity | Remediation |`);
    lines.push(`| :--- | :--- | :--- | :--- |`);
    for (const f of report.findings.slice(0, 12)) {
      lines.push(`| \`${f.file}:${f.line}\` | **${f.primitive}** (${f.cwe}) | \`${f.severity}\` | ${f.cnsa20Remediation} |`);
    }
    if (report.findings.length > 12) {
      lines.push(`_...and ${report.findings.length - 12} additional finding(s) in CycloneDX 1.6 CBOM & SARIF 2.1.0._`);
    }
    lines.push(``);
  }
  lines.push(
    `> Verify live TLS 1.3 Post-Quantum domain & origin posture at **[syzygy-pqc.eu/?scan=domain](${SYZYGY_SCANNER_URL})** \xB7 Powered by \`${PACKAGE_NAME}@${PACKAGE_VERSION}\` (Apache-2.0)`
  );
  return lines.join("\n");
}
function finalizeReport({
  targetLabel,
  filesScanned,
  linesScanned,
  findings,
  pqcAssets,
  packageJson,
  hasSecurityMd,
  craMode,
  failOnQuantumVuln,
  isSnippetMode,
  signingKeypair
}) {
  const criticalCount = findings.filter((f) => f.severity === "CRITICAL").length;
  const highCount = findings.filter((f) => f.severity === "HIGH").length;
  const mediumCount = findings.filter((f) => f.severity === "MEDIUM").length;
  const criticalHighCount = criticalCount + highCount;
  const projectName = packageJson?.name || path.basename(targetLabel) || "scanned-project";
  const projectVersion = packageJson?.version || "1.0.0";
  const cbom = generateCycloneDx16Cbom({
    projectName,
    projectVersion,
    packageJson,
    findings,
    pqcAssets,
    scanTarget: targetLabel
  });
  const cbomCryptoCount = cbom.components.filter((c) => c.type === "cryptographic-asset").length;
  const craReadiness = scoreEuCraReadiness({
    findings,
    pqcAssets,
    hasPackageJson: Boolean(packageJson),
    hasSecurityMd,
    craMode,
    cbomAssetsCount: cbomCryptoCount,
    isSnippetMode
  });
  const mode = craReadiness.craMode;
  let modeFailed = criticalHighCount > 0;
  if (mode === "art-14") {
    modeFailed = craReadiness.pillars.article14ReportingReadiness.score < 80;
  } else if (mode === "ce-2027") {
    modeFailed = criticalHighCount > 0 || craReadiness.pillars.ceMark2027Posture.score < 75;
  }
  const verdict = modeFailed ? "FAIL" : "PASS";
  const shouldFailCi = Boolean(failOnQuantumVuln) && modeFailed;
  const recommendedExitCode = shouldFailCi ? 1 : 0;
  const summary = {
    filesScanned,
    linesScanned,
    findingsCount: findings.length,
    criticalCount,
    highCount,
    mediumCount,
    criticalHighCount,
    vulnerablePrimitivesDetected: [...new Set(findings.map((f) => f.primitive))],
    pqcPrimitivesDetected: [...new Set(pqcAssets.map((a) => a.primitive))],
    cbomTotalComponents: cbom.components.length,
    cbomCryptoAssets: cbomCryptoCount
  };
  const cbomDigest = dualHashV2(JSON.stringify(cbom), "SYZ-CRA-CBOM-V1");
  const verdictPayload = {
    schemaVersion: "SYZ-CRA-PQC-VERDICT-1.1",
    tool: `${PACKAGE_NAME}@${PACKAGE_VERSION}`,
    target: targetLabel,
    verdict,
    craMode: mode,
    craScore: craReadiness.score,
    craGrade: craReadiness.grade,
    findingsCount: summary.findingsCount,
    criticalHighCount: summary.criticalHighCount,
    vulnerablePrimitives: summary.vulnerablePrimitivesDetected,
    pqcPrimitives: summary.pqcPrimitivesDetected,
    cbomSpecVersion: cbom.specVersion,
    cbomSerialNumber: cbom.serialNumber,
    cbomDigestCombinedHex: cbomDigest.combinedHex,
    evaluatedAtIso: (/* @__PURE__ */ new Date()).toISOString()
  };
  const attestation = signComplianceVerdict(verdictPayload, signingKeypair);
  const verification = verifyComplianceVerdict(verdictPayload, attestation);
  const report = {
    ok: true,
    tool: PACKAGE_NAME,
    version: PACKAGE_VERSION,
    target: targetLabel,
    verdict,
    shouldFailCi,
    recommendedExitCode,
    summary,
    findings,
    pqcAssets,
    craReadiness,
    cbom,
    verdictPayload,
    attestation,
    verification,
    scannerUrl: SYZYGY_SCANNER_URL,
    prBadgeMarkdown: ""
  };
  report.sarif = generateSarif210(report);
  report.prBadgeMarkdown = renderPrBadgeMarkdown(report);
  return report;
}
function collectScannableFiles(targetPath) {
  const stat = fs.statSync(targetPath);
  if (stat.isFile()) return [targetPath];
  const files = [];
  const stack = [targetPath];
  while (stack.length > 0) {
    const dir = stack.pop();
    const entries = fs.readdirSync(dir, { withFileTypes: true });
    for (const entry of entries) {
      if (entry.isDirectory()) {
        if (!IGNORED_DIRS.has(entry.name)) {
          stack.push(path.join(dir, entry.name));
        }
      } else if (entry.isFile()) {
        const full = path.join(dir, entry.name);
        const ext = path.extname(entry.name).toLowerCase();
        if (SCANNABLE_EXTENSIONS.has(ext) || entry.name === "Dockerfile") {
          try {
            const fstat = fs.statSync(full);
            if (fstat.size <= MAX_SCAN_FILE_BYTES) files.push(full);
          } catch {
          }
        }
      }
    }
  }
  return files.sort();
}
function hasSubstantiveSecurityPolicy(rootDir) {
  const candidates = [
    path.join(rootDir, "SECURITY.md"),
    path.join(rootDir, ".github", "SECURITY.md")
  ];
  for (const p of candidates) {
    if (fs.existsSync(p)) {
      try {
        const text = fs.readFileSync(p, "utf8").trim();
        if (text.length >= 20) return true;
      } catch {
      }
    }
  }
  return false;
}
function scanDirectory(targetPath, options = {}) {
  const resolved = path.resolve(targetPath || ".");
  if (!fs.existsSync(resolved)) {
    throw new Error(`Scan target does not exist: ${resolved}`);
  }
  const craMode = typeof options.craMode === "string" ? options.craMode : "full";
  const failOnQuantumVuln = options.failOnQuantumVuln !== void 0 ? Boolean(options.failOnQuantumVuln) : true;
  const stat = fs.statSync(resolved);
  const rootDir = stat.isDirectory() ? resolved : path.dirname(resolved);
  let packageJson = null;
  const pkgPath = path.join(rootDir, "package.json");
  if (fs.existsSync(pkgPath)) {
    try {
      packageJson = JSON.parse(fs.readFileSync(pkgPath, "utf8"));
    } catch {
      packageJson = null;
    }
  }
  const hasSecurityMd = hasSubstantiveSecurityPolicy(rootDir);
  const files = collectScannableFiles(resolved);
  const findings = [];
  const pqcAssets = [];
  let linesScanned = 0;
  for (const fullFile of files) {
    const relFile = path.relative(rootDir, fullFile) || path.basename(fullFile);
    let content;
    try {
      content = fs.readFileSync(fullFile, "utf8");
    } catch {
      continue;
    }
    if (content.includes("\0")) continue;
    const res = scanSourceText(content, relFile);
    findings.push(...res.findings);
    pqcAssets.push(...res.pqcAssets);
    linesScanned += res.linesScanned;
  }
  if (packageJson) {
    const depScan = scanPackageJsonDeps(packageJson, "package.json");
    findings.push(...depScan.findings);
  }
  return finalizeReport({
    targetLabel: path.basename(resolved) || resolved,
    filesScanned: files.length,
    linesScanned,
    findings,
    pqcAssets,
    packageJson,
    hasSecurityMd,
    craMode,
    failOnQuantumVuln,
    isSnippetMode: false,
    signingKeypair: options.signingKeypair
  });
}

// packages/syzygy-cra-pqc-action/src/actionEntry.mjs
function parseBool(val, fallback) {
  if (val === void 0 || val === null || val === "") return fallback;
  const s = String(val).trim().toLowerCase();
  if (s === "true" || s === "1" || s === "yes") return true;
  if (s === "false" || s === "0" || s === "no") return false;
  return fallback;
}
function getInput(name, fallback = "") {
  const envKey = `INPUT_${name.replace(/ /g, "_").toUpperCase()}`;
  const val = process.env[envKey];
  return val !== void 0 && val !== "" ? val.trim() : fallback;
}
function appendGithubOutput(outputs) {
  const outputPath = process.env.GITHUB_OUTPUT;
  if (!outputPath) return;
  const chunks = [];
  for (const [k, v] of Object.entries(outputs)) {
    const strVal = String(v ?? "");
    if (strVal.includes("\n")) {
      const delim = `SYZ_EOF_${Date.now()}_${Math.random().toString(16).slice(2, 8)}`;
      chunks.push(`${k}<<${delim}
${strVal}
${delim}
`);
    } else {
      chunks.push(`${k}=${strVal}
`);
    }
  }
  fs2.appendFileSync(outputPath, chunks.join(""), "utf8");
}
function appendGithubStepSummary(markdown) {
  const summaryPath = process.env.GITHUB_STEP_SUMMARY;
  if (!summaryPath) return;
  fs2.appendFileSync(summaryPath, `
${markdown}
`, "utf8");
}
function main() {
  const targetPath = getInput("target-path", ".");
  const failOnQuantumVuln = parseBool(getInput("fail-on-quantum-vuln", "true"), true);
  const craMode = getInput("cra-mode", "full");
  const emitCbom = parseBool(getInput("emit-cbom", "true"), true);
  const cbomOut = getInput("cbom-output-path", "syzygy-cbom-cyclonedx-1.6.json");
  const sarifOut = getInput("sarif-output-path", "");
  const rawSeed = getInput("signing-key-seed", "") || process.env.SYZYGY_SIGNING_KEY_SEED || "";
  let signingKeypair;
  if (rawSeed) {
    signingKeypair = generateSigningKeypair(parseSigningKeySeed(rawSeed), "PERSISTENT_ORG_KEY");
  }
  const report = scanDirectory(targetPath, {
    failOnQuantumVuln,
    craMode,
    signingKeypair
  });
  let emittedCbomPath = "";
  if (emitCbom) {
    const resolvedCbom = path2.resolve(cbomOut);
    fs2.mkdirSync(path2.dirname(resolvedCbom), { recursive: true });
    fs2.writeFileSync(resolvedCbom, `${JSON.stringify(report.cbom, null, 2)}
`, "utf8");
    emittedCbomPath = resolvedCbom;
  }
  let emittedSarifPath = "";
  if (sarifOut) {
    const resolvedSarif = path2.resolve(sarifOut);
    fs2.mkdirSync(path2.dirname(resolvedSarif), { recursive: true });
    fs2.writeFileSync(resolvedSarif, `${JSON.stringify(report.sarif, null, 2)}
`, "utf8");
    emittedSarifPath = resolvedSarif;
  }
  appendGithubOutput({
    verdict: report.verdict,
    "cra-score": report.craReadiness.score,
    "cra-grade": report.craReadiness.grade,
    "findings-count": report.summary.findingsCount,
    "critical-high-count": report.summary.criticalHighCount,
    "cbom-path": emittedCbomPath,
    "sarif-path": emittedSarifPath,
    "key-mode": report.attestation.keyMode,
    "signature-kid": report.attestation.kid,
    "signature-b64url": report.attestation.signatureB64Url,
    "badge-markdown": report.prBadgeMarkdown
  });
  appendGithubStepSummary(report.prBadgeMarkdown);
  console.log(report.prBadgeMarkdown);
  if (emittedCbomPath) console.log(`CycloneDX 1.6 SBOM+CBOM written to: ${emittedCbomPath}`);
  if (emittedSarifPath) console.log(`OASIS SARIF 2.1.0 written to: ${emittedSarifPath}`);
  console.log(
    `Verdict: ${report.verdict} | EU CRA (${report.craReadiness.craMode}) Score: ${report.craReadiness.score}/100 (${report.craReadiness.grade}) | ML-DSA-87 (${report.attestation.keyMode}): ${report.verification.valid}`
  );
  process.exit(report.recommendedExitCode);
}
main();
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * @syzygy-pqc/cra-pqc-action v1.1.0 — EU CRA (Regulation (EU) 2024/2847) & Post-Quantum CBOM Scanner
 *
 * Offline static cryptographic scanner, strict CycloneDX 1.6 SBOM+CBOM generator,
 * OASIS SARIF 2.1.0 exporter, EU CRA statutory readiness scorer, and FIPS 204 ML-DSA-87 PR badge signer.
 * Depends exclusively on `@noble/post-quantum` and Node.js 22+/24 built-ins.
 */
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Pre-bundled Node 24 GitHub Action Entrypoint (`using: 'node24'`, `main: 'dist/action.mjs'`).
 * Runs 100% offline with `@noble/post-quantum` inlined — ZERO runtime `npm install`!
 */
/*! Bundled license information:

@noble/post-quantum/_hashes.js:
@noble/post-quantum/utils.js:
@noble/post-quantum/ml-dsa.js:
  (*! noble-post-quantum - MIT License (c) 2024 Paul Miller (paulmillr.com) *)
*/
