package frost

import edwards25519 "filippo.io/edwards25519"

type FROSTShare struct {
	ID byte
	s  edwards25519.Scalar
}

type FROSTComitment struct {
	ID     byte
	NonceD edwards25519.Point
	NonceE edwards25519.Point
}

type FROSTPartialSig struct {
	SignerID byte
	z        edwards25519.Scalar
}

var Label = "FROST-ED25519-SHA512-v1"
