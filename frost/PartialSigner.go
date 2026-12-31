package frost

import (
	edwards25519 "filippo.io/edwards25519"
	"github.com/sireButItsUnique/Quorum-CA/ed"
)

// All this stuff runs on the signer side

/*
Generates an individual private nonce for FROST signing
  - returns: private nonce, public nonce
*/
func GenNonce() ([]byte, edwards25519.Point) {
	var nonce [64]byte
	// rand.Read(nonce[:])
	// wrong, nonce is not straight random with frost, fix later

	nonceScalar, _ := edwards25519.NewScalar().SetCanonicalBytes(nonce[:])
	publicNonce := edwards25519.NewIdentityPoint().ScalarBaseMult(nonceScalar)
	return nonce[:], *publicNonce
}

/*
Generates a partial signature for FROST signing
  - returns: partial signature z, weight
*/
func PartialSign(share FROSTShare, Y ed.Ed25519PublicKey, msg []byte, nonce1 []byte, nonce2 []byte, signers []FROSTComitment) FROSTPartialSig {

	return FROSTPartialSig{}
}
