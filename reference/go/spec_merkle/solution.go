package main

// RFC 6962 Merkle tree hash and audit-path verification (reference; RFC 9162 2.1.3.2 algorithm).

import (
	"crypto/sha256"
	"crypto/subtle"
)

func leafHash(data []byte) []byte {
	sum := sha256.Sum256(append([]byte{0x00}, data...))
	return sum[:]
}

func nodeHash(left []byte, right []byte) []byte {
	buf := make([]byte, 0, 1+len(left)+len(right))
	buf = append(buf, 0x01)
	buf = append(buf, left...)
	buf = append(buf, right...)
	sum := sha256.Sum256(buf)
	return sum[:]
}

func treeHash(leaves [][]byte) []byte {
	switch len(leaves) {
	case 0:
		sum := sha256.Sum256(nil)
		return sum[:]
	case 1:
		return leafHash(leaves[0])
	}
	k := 1
	for k*2 < len(leaves) {
		k *= 2
	}
	return nodeHash(treeHash(leaves[:k]), treeHash(leaves[k:]))
}

func root(leaves [][]byte) ([]byte, error) {
	return treeHash(leaves), nil
}

func verifyInclusion(rootHash []byte, leaf []byte, index int64, treeSize int64, proof [][]byte) (bool, error) {
	if index < 0 || index >= treeSize {
		return false, nil
	}
	fn, sn, r := index, treeSize-1, leafHash(leaf)
	for _, p := range proof {
		if sn == 0 {
			return false, nil
		}
		if fn&1 == 1 || fn == sn {
			r = nodeHash(p, r)
			if fn&1 == 0 {
				for fn&1 == 0 && fn != 0 {
					fn >>= 1
					sn >>= 1
				}
			}
		} else {
			r = nodeHash(r, p)
		}
		fn >>= 1
		sn >>= 1
	}
	return sn == 0 && subtle.ConstantTimeCompare(r, rootHash) == 1, nil
}
