package frost

import (
	"crypto/rand"
	"crypto/sha512"

	edwards25519 "filippo.io/edwards25519"
	"github.com/sireButItsUnique/Quorum-CA/ed"
)

// All this stuff runs on the signer side

/*
Generates an individual private nonce for FROST signing
  - returns: private nonce, public nonce
*/
func GenNonce(share FROSTShare) (edwards25519.Scalar, edwards25519.Point) {

	// Choose nonce
	nonce := sha512.New()
	nonce.Write([]byte(Label))
	nonce.Write([]byte("nonce"))

	var nonceBuf [32]byte
	rand.Read(nonceBuf[:])
	nonce.Write(nonceBuf[:])

	nonce.Write(share.val)

	// Prepare final forms
	nonceScalar, _ := edwards25519.NewScalar().SetUniformBytes(nonce.Sum(nil))
	publicNonce := edwards25519.NewIdentityPoint().ScalarBaseMult(nonceScalar)
	return *nonceScalar, *publicNonce
}

/*
Generates a partial signature for FROST signing
  - returns: partial signature z, weight
*/
func PartialSign(share *FROSTShare, Y *ed.Ed25519PublicKey, msg []byte, nonce1 *edwards25519.Scalar, nonce2 *edwards25519.Scalar, signers []FROSTComitment) FROSTPartialSig {

	return FROSTPartialSig{}
}
