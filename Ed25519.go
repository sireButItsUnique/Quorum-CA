package main

import (
	"crypto/sha512"

	"filippo.io/edwards25519"
)

func VerifySignature(publicKey []byte, msg []byte, sig []byte) bool {

	// Check right formatting
	if len(publicKey) != 32 || len(sig) != 64 {
		return false
	}

	// get R (public nonce/part of signature)
	R, e := edwards25519.NewIdentityPoint().SetBytes(sig[:32])
	if e != nil {
		return false
	}

	// get z ("response"/part of signature)
	z, e := edwards25519.NewScalar().SetCanonicalBytes(sig[32:])
	if e != nil {
		return false
	}

	// get Y (public key)
	Y, e := edwards25519.NewIdentityPoint().SetBytes(publicKey)
	if e != nil {
		return false
	}

	// compute c ("challenge")
	h := sha512.New()
	h.Write(R.Bytes())
	h.Write(publicKey)
	h.Write(msg)
	c, e := edwards25519.NewScalar().SetUniformBytes(h.Sum(nil))
	if e != nil {
		return false
	}

	// check if zG = (k + cs)G = R + cY
	zG := edwards25519.NewIdentityPoint().ScalarBaseMult(z)
	cY := edwards25519.NewIdentityPoint().ScalarMult(c, Y)

	return zG.Equal(R.Add(R, cY)) == 1
}
