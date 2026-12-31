package frost

import (
	"crypto/rand"

	edwards25519 "filippo.io/edwards25519"
)

// All this stuff runs on the signer side

/*
Generates an individual private nonce for FROST signing
  - returns: private nonce, public nonce
*/
func GenNonce() ([]byte, *edwards25519.Point) {
	var nonce [64]byte
	rand.Read(nonce[:])

	nonceScalar, _ := edwards25519.NewScalar().SetCanonicalBytes(nonce[:])
	publicNonce := edwards25519.NewIdentityPoint().ScalarBaseMult(nonceScalar)
	return nonce[:], publicNonce
}

/*
Generates a partial signature for FROST signing
  - returns: partial signature z, weight
*/
func PartialSign(share FROSTShare, msg []byte, nonce1 []byte, nonce2 []byte, otherSigners [2]uint32) (*edwards25519.Scalar, *edwards25519.Scalar) {
	return nil, nil
}
