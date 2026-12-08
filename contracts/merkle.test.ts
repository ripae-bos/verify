import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";
import { consistencyHolds, consistencyPath, inclusionHolds, inclusionPath, merkleLeaf, merkleRoot } from "./merkle.ts";

const hashes = Array.from({ length: 13 }, (_, index) => `sha256:${createHash("sha256").update(String(index)).digest("hex")}`);

test("a one-entry tree's root is its leaf, and an empty tree's root is the hash of nothing", () => {
  assert.equal(merkleRoot([hashes[0] as string]), `sha256:${merkleLeaf(hashes[0] as string).toString("hex")}`);
  assert.equal(merkleRoot([]), `sha256:${createHash("sha256").digest("hex")}`);
});

test("every entry's inclusion proof leads to the root at every tree size", () => {
  for (let size = 1; size <= hashes.length; size += 1) {
    const tree = hashes.slice(0, size);
    const root = merkleRoot(tree);
    for (let index = 0; index < size; index += 1) {
      assert.equal(inclusionHolds(tree[index] as string, index, size, inclusionPath(tree, index), root), true, `size ${size} index ${index}`);
    }
  }
});

test("a proof fails for another entry, another position, or another root", () => {
  const root = merkleRoot(hashes);
  const path = inclusionPath(hashes, 5);
  assert.equal(inclusionHolds(hashes[6] as string, 5, hashes.length, path, root), false);
  assert.equal(inclusionHolds(hashes[5] as string, 4, hashes.length, path, root), false);
  assert.equal(inclusionHolds(hashes[5] as string, 5, hashes.length, path, merkleRoot(hashes.slice(1))), false);
  assert.equal(inclusionHolds(hashes[5] as string, 5, hashes.length, path.slice(1), root), false);
});

test("every earlier tree is proved a prefix of every later one, and a changed entry or a changed proof is caught", () => {
  const many = Array.from({ length: 20 }, (_, index) => `sha256:${createHash("sha256").update(`entry ${index}`).digest("hex")}`);
  for (let second = 1; second <= many.length; second += 1) {
    const later = many.slice(0, second);
    for (let first = 1; first <= second; first += 1) {
      const proof = consistencyPath(later, first);
      const firstRoot = merkleRoot(later.slice(0, first));
      const secondRoot = merkleRoot(later);
      assert.equal(consistencyHolds(first, second, firstRoot, secondRoot, proof), true, `${first} -> ${second}`);
      if (first < second) {
        const rewritten = [...later];
        rewritten[first - 1] = many[19] === later[first - 1] ? (many[0] as string) : (many[19] as string);
        assert.equal(consistencyHolds(first, second, merkleRoot(rewritten.slice(0, first)), secondRoot, proof), false, `rewritten ${first} -> ${second}`);
        const tampered = proof.map((entry, index) => (index === proof.length - 1 ? `sha256:${"0".repeat(64)}` : entry));
        assert.equal(consistencyHolds(first, second, firstRoot, secondRoot, tampered), false, `tampered ${first} -> ${second}`);
      }
    }
  }
  assert.throws(() => consistencyPath(many, 0), RangeError);
});
