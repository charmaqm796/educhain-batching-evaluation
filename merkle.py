"""Merkle tree with sorted-pair hashing (same convention as the _root() function in the contracts)."""
from eth_abi import encode
from web3 import Web3

k = lambda b: bytes(Web3.keccak(b))


def prediction_leaf(student, course, score, model_hash, input_hash, report_hash, salt):
    inner = k(encode(["address", "bytes32", "uint256", "bytes32", "bytes32", "bytes32", "bytes32"],
                     [student, course, score, model_hash, input_hash, report_hash, salt]))
    return k(inner)


def credential_leaf(student, course, grade, salt):
    return k(k(encode(["address", "bytes32", "uint256", "bytes32"], [student, course, grade, salt])))


def _pair(a, b):
    return k(a + b) if a < b else k(b + a)


def build(leaves):
    """Returns (root, levels). An odd node is carried up unchanged."""
    levels = [list(leaves)]
    while len(levels[-1]) > 1:
        cur, nxt = levels[-1], []
        for i in range(0, len(cur), 2):
            nxt.append(_pair(cur[i], cur[i + 1]) if i + 1 < len(cur) else cur[i])
        levels.append(nxt)
    return levels[-1][0], levels


def proof(levels, index):
    p = []
    for lvl in levels[:-1]:
        sib = index ^ 1
        if sib < len(lvl):
            p.append(lvl[sib])
        index //= 2
    return p


def verify(leaf, pr, root):
    h = leaf
    for s in pr:
        h = _pair(h, s)
    return h == root


if __name__ == "__main__":  # self-test
    import os
    for n in [1, 2, 3, 7, 10, 100, 1000]:
        leaves = [os.urandom(32) for _ in range(n)]
        root, lv = build(leaves)
        assert all(verify(leaves[i], proof(lv, i), root) for i in range(n)), n
        assert not verify(os.urandom(32), proof(lv, 0), root)
    print("merkle self-test ok")
