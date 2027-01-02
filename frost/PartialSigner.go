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

	nonce.Write(share.val.Bytes())

	// Prepare final forms
	nonceScalar, _ := edwards25519.NewScalar().SetUniformBytes(nonce.Sum(nil))
	publicNonce := edwards25519.NewIdentityPoint().ScalarBaseMult(nonceScalar)
	return *nonceScalar, *publicNonce
}

/*
Generates a partial signature for FROST signing
  - returns: partial signature z, weight
*/
func PartialSign(share *FROSTShare, Y *ed.Ed25519PublicKey, msg []byte, nonceD *edwards25519.Scalar, nonceE *edwards25519.Scalar, signers []FROSTComitment) FROSTPartialSig {

	// get p
	p := bindingFactorPrefix(*Y, msg, signers)

	// Calculate R
	R := noncePoint(p, signers)

	// Calculate c
	c := challenge(R, Y, msg)

	// Calculate weight
	weight := byteToScalar(1)
	denominator := byteToScalar(1)
	i := byteToScalar(share.ID)
	for _, signer := range signers {
		if signer.ID != share.ID {
			j := byteToScalar(signer.ID)
			weight.Multiply(weight, j)
			denominator.Multiply(denominator, edwards25519.NewScalar().Subtract(j, i))
		}
	}
	denominator.Invert(denominator)
	weight.Multiply(weight, denominator)

	// Calculate pi
	pi := bindingFactor(p, share.ID)

	// calculate c(weight)si
	cWeightSi := edwards25519.NewScalar().Multiply(c, weight)
	cWeightSi.Multiply(cWeightSi, &share.val)

	// Calculate z
	z := edwards25519.NewScalar().MultiplyAdd(pi, nonceE, nonceD)
	z.Add(z, cWeightSi)

	sig := FROSTPartialSig{
		SignerID: share.ID,
		z:        *z,
		Weight:   *weight,
	}
	return sig
}
