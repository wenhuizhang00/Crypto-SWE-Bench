/**
 * RFC 6962 Merkle tree hash and audit-path verification (reference; RFC 9162 2.1.3.2 algorithm).
 */
import * as crypto from 'crypto';

function leafHash(data: Buffer): Buffer {
  return crypto.createHash('sha256').update(Buffer.from([0x00])).update(data).digest();
}

function nodeHash(left: Buffer, right: Buffer): Buffer {
  return crypto.createHash('sha256').update(Buffer.from([0x01])).update(left).update(right).digest();
}

export function root(leaves: Buffer[]): Buffer {
  if (leaves.length === 0) {
    return crypto.createHash('sha256').digest();
  }
  if (leaves.length === 1) {
    return leafHash(leaves[0]);
  }
  let k = 1;
  while (k * 2 < leaves.length) {
    k *= 2;
  }
  return nodeHash(root(leaves.slice(0, k)), root(leaves.slice(k)));
}

export async function verifyInclusion(rootHash: Buffer, leaf: Buffer, index: number, treeSize: number, proof: Buffer[]): Promise<boolean> {
  if (index < 0 || index >= treeSize) {
    return false;
  }
  let fn = index;
  let sn = treeSize - 1;
  let r = leafHash(leaf);
  for (const p of proof) {
    if (sn === 0) {
      return false;
    }
    if (fn % 2 === 1 || fn === sn) {
      r = nodeHash(p, r);
      if (fn % 2 === 0) {
        while (fn % 2 === 0 && fn !== 0) {
          fn = Math.floor(fn / 2);
          sn = Math.floor(sn / 2);
        }
      }
    } else {
      r = nodeHash(r, p);
    }
    fn = Math.floor(fn / 2);
    sn = Math.floor(sn / 2);
  }
  return sn === 0 && r.length === rootHash.length && crypto.timingSafeEqual(r, rootHash);
}
