import { createHash } from "node:crypto";

/** RFC 6962 hashing over ledger entry hashes. A leaf is the UTF-8 text of an entry's `sha256:` record hash. */
export function merkleLeaf(recordHash: string): Buffer {
  return createHash("sha256").update(Buffer.from([0])).update(recordHash, "utf8").digest();
}

function node(left: Buffer, right: Buffer): Buffer {
  return createHash("sha256").update(Buffer.from([1])).update(left).update(right).digest();
}

function split(size: number): number {
  let k = 1;
  while (k * 2 < size) k *= 2;
  return k;
}

function rootOf(leaves: readonly Buffer[]): Buffer {
  if (leaves.length === 0) return createHash("sha256").digest();
  if (leaves.length === 1) return leaves[0] as Buffer;
  const k = split(leaves.length);
  return node(rootOf(leaves.slice(0, k)), rootOf(leaves.slice(k)));
}

function pathOf(index: number, leaves: readonly Buffer[]): Buffer[] {
  if (leaves.length <= 1) return [];
  const k = split(leaves.length);
  return index < k ? [...pathOf(index, leaves.slice(0, k)), rootOf(leaves.slice(k))] : [...pathOf(index - k, leaves.slice(k)), rootOf(leaves.slice(0, k))];
}

export function merkleRoot(recordHashes: readonly string[]): string {
  return `sha256:${rootOf(recordHashes.map(merkleLeaf)).toString("hex")}`;
}

export function inclusionPath(recordHashes: readonly string[], index: number): string[] {
  if (index < 0 || index >= recordHashes.length) throw new RangeError("leaf index is outside the tree");
  return pathOf(index, recordHashes.map(merkleLeaf)).map((hash) => `sha256:${hash.toString("hex")}`);
}

/** RFC 9162 section 2.1.3.2. */
export function inclusionHolds(recordHash: string, index: number, treeSize: number, path: readonly string[], rootHash: string): boolean {
  if (index < 0 || index >= treeSize) return false;
  let fn = index;
  let sn = treeSize - 1;
  let hash = merkleLeaf(recordHash);
  for (const entry of path) {
    if (!/^sha256:[0-9a-f]{64}$/.test(entry)) return false;
    const sibling = Buffer.from(entry.slice(7), "hex");
    if (sn === 0) return false;
    if (fn % 2 === 1 || fn === sn) {
      hash = node(sibling, hash);
      if (fn % 2 === 0) {
        while (fn % 2 === 0 && fn !== 0) {
          fn >>= 1;
          sn >>= 1;
        }
      }
    } else {
      hash = node(hash, sibling);
    }
    fn >>= 1;
    sn >>= 1;
  }
  return sn === 0 && `sha256:${hash.toString("hex")}` === rootHash;
}

function subproof(m: number, leaves: readonly Buffer[], whole: boolean): Buffer[] {
  const n = leaves.length;
  if (m === n) return whole ? [] : [rootOf(leaves)];
  const k = split(n);
  return m <= k ? [...subproof(m, leaves.slice(0, k), whole), rootOf(leaves.slice(k))] : [...subproof(m - k, leaves.slice(k), false), rootOf(leaves.slice(0, k))];
}

/** RFC 6962 section 2.1.2: proves the tree of the first `firstSize` entries is a prefix of the tree of all of them. */
export function consistencyPath(recordHashes: readonly string[], firstSize: number): string[] {
  if (firstSize < 1 || firstSize > recordHashes.length) throw new RangeError("the first tree size is outside the tree");
  return subproof(firstSize, recordHashes.map(merkleLeaf), true).map((hash) => `sha256:${hash.toString("hex")}`);
}

/** RFC 9162 section 2.1.4.2. */
export function consistencyHolds(firstSize: number, secondSize: number, firstRoot: string, secondRoot: string, path: readonly string[]): boolean {
  if (!Number.isInteger(firstSize) || !Number.isInteger(secondSize) || firstSize < 1 || firstSize > secondSize) return false;
  if (!path.every((entry) => /^sha256:[0-9a-f]{64}$/.test(entry))) return false;
  if (firstSize === secondSize) return path.length === 0 && firstRoot === secondRoot;
  if (path.length === 0 || !/^sha256:[0-9a-f]{64}$/.test(firstRoot)) return false;
  const hashes = path.map((entry) => Buffer.from(entry.slice(7), "hex"));
  if ((firstSize & (firstSize - 1)) === 0) hashes.unshift(Buffer.from(firstRoot.slice(7), "hex"));
  let fn = firstSize - 1;
  let sn = secondSize - 1;
  while (fn % 2 === 1) {
    fn >>= 1;
    sn >>= 1;
  }
  let fr = hashes[0] as Buffer;
  let sr = hashes[0] as Buffer;
  for (const c of hashes.slice(1)) {
    if (sn === 0) return false;
    if (fn % 2 === 1 || fn === sn) {
      fr = node(c, fr);
      sr = node(c, sr);
      while (fn % 2 === 0 && fn !== 0) {
        fn >>= 1;
        sn >>= 1;
      }
    } else {
      sr = node(sr, c);
    }
    fn >>= 1;
    sn >>= 1;
  }
  return sn === 0 && `sha256:${fr.toString("hex")}` === firstRoot && `sha256:${sr.toString("hex")}` === secondRoot;
}
