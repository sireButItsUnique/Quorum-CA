package frost

import (
	"bytes"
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
	var p bytes.Buffer
	p.Write([]byte(Label))
	p.Write([]byte("rho"))
	p.Write([]byte(*Y))

	messageHash := sha512.New()
	messageHash.Write([]byte(Label))
	messageHash.Write([]byte("msg"))
	messageHash.Write(msg)
	p.Write(messageHash.Sum(nil))

	listHash := sha512.New()
	listHash.Write([]byte(Label))
	listHash.Write([]byte("com"))
	for _, signer := range signers {
		var buf [32]byte
		buf[0] = signer.ID
		listHash.Write(buf[:])
		listHash.Write(signer.NonceD.Bytes())
		listHash.Write(signer.NonceE.Bytes())
	}
	p.Write(listHash.Sum(nil))

	// Calculate R
	R := edwards25519.NewIdentityPoint()
	for _, signer := range signers {
		R.Add(R, &signer.NonceD)

		pScalar := bindingFactor(p.Bytes(), signer.ID)
		R.Add(R, edwards25519.NewIdentityPoint().ScalarMult(pScalar, &signer.NonceE))
	}

	// Calculate c
	c := sha512.New()
	c.Write(R.Bytes())
	c.Write([]byte(*Y))
	c.Write(msg)
	cScalar, _ := edwards25519.NewScalar().SetUniformBytes(c.Sum(nil))

	// Calculate weight
	weight, _ := edwards25519.NewScalar().SetCanonicalBytes([]byte{1})
	denominator, _ := edwards25519.NewScalar().SetCanonicalBytes([]byte{1})
	i, _ := edwards25519.NewScalar().SetCanonicalBytes([]byte{share.ID})
	for _, signer := range signers {
		if signer.ID != share.ID {
			j, _ := edwards25519.NewScalar().SetCanonicalBytes([]byte{signer.ID})
			weight.Multiply(weight, j)
			denominator.Multiply(denominator, edwards25519.NewScalar().Subtract(j, i))
		}
	}
	denominator.Invert(denominator)
	weight.Multiply(weight, denominator)

	// Calculate pi
	pi := bindingFactor(p.Bytes(), share.ID)

	// calculate c(weight)si
	cWeightSi := edwards25519.NewScalar().Multiply(cScalar, weight)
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
