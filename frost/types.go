package frost

import edwards25519 "filippo.io/edwards25519"

type FROSTShare struct {
	ID  uint32
	val []byte
}

type FROSTComitment struct {
	ID     uint32
	NonceD edwards25519.Point
	NonceE edwards25519.Point
}

type FROSTPartialSig struct {
	SignerID uint32
	z        *edwards25519.Scalar
	Weight   *edwards25519.Scalar
}

var Label = "FROST-ED25519-SHA512-v1"
