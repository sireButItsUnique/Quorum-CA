package frost

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha512"

	"filippo.io/edwards25519"
)

type Ed25519Signature []byte  // 32 bytes public nonce R + 32 bytes response z
type Ed25519PublicKey []byte  // 32 bytes of public key Y
type Ed25519PrivateKey []byte // 32 bytes of seed, not expanded private key
type Message []byte           // Plaintext message
var Ed25519SeedSize = ed25519.SeedSize

/*
Generates the public key corresponding to the private key
*/
func (privateKey Ed25519PrivateKey) Public() Ed25519PublicKey {

	// get s (private scalar)
	hash := sha512.Sum512(privateKey[:32])
	s, e := edwards25519.NewScalar().SetBytesWithClamping(hash[:32])
	if e != nil {
		return nil
	}

	// get public key: Y = sG
	Y := edwards25519.NewIdentityPoint().ScalarBaseMult(s)
	return Y.Bytes()
}

/*
Signs a message with the private key
*/
func (privateKey Ed25519PrivateKey) Sign(msg Message) Ed25519Signature {

	// get s (private scalar)
	hash := sha512.Sum512(privateKey[:32])
	s, e := edwards25519.NewScalar().SetBytesWithClamping(hash[:32])
	if e != nil {
		return nil
	}

	// choose nonce
	nonce := sha512.New()
	nonce.Write(hash[32:])
	nonce.Write(msg)
	k, e := edwards25519.NewScalar().SetUniformBytes(nonce.Sum(nil))
	if e != nil {
		return nil
	}
	R := edwards25519.NewIdentityPoint().ScalarBaseMult(k)

	// compute c ("challenge")
	h := sha512.New()
	h.Write(R.Bytes())
	h.Write(privateKey.Public())
	h.Write(msg)
	c, e := edwards25519.NewScalar().SetUniformBytes(h.Sum(nil))
	if e != nil {
		return nil
	}

	// compute z ("response")
	z := edwards25519.NewScalar().MultiplyAdd(c, s, k)

	// return signature
	sig := make([]byte, 64)
	copy(sig[:32], R.Bytes())
	copy(sig[32:], z.Bytes())
	return sig
}

/*
Verify verifies an Ed25519 signature
*/
func Verify(publicKey Ed25519PublicKey, msg Message, sig Ed25519Signature) bool {

	// Check right formatting
	if len(publicKey) != 32 || len(sig) != 64 {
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
	h.Write(sig[:32])
	h.Write(publicKey)
	h.Write(msg)
	c, e := edwards25519.NewScalar().SetUniformBytes(h.Sum(nil))
	if e != nil {
		return false
	}

	// check if:
	//  zG = (k + cs)G = R + cY
	//  R  = zG - cY
	R := edwards25519.NewIdentityPoint().VarTimeDoubleScalarBaseMult(
		c, edwards25519.NewIdentityPoint().Negate(Y), z,
	)

	return bytes.Equal(R.Bytes(), sig[:32])
}
