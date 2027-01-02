package frost

import (
	"bytes"
	"crypto/sha512"

	edwards25519 "filippo.io/edwards25519"
	ed "github.com/sireButItsUnique/Quorum-CA/ed"
)

/*
Calculates pi, the binding factor for a given signer
  - prefix: the binding factor prefix
  - id: id of the signer
  - returns: binding factor for the signer
*/
func bindingFactor(prefix []byte, id byte) *edwards25519.Scalar {
	var buf [32]byte
	buf[0] = id
	h := sha512.New()
	h.Write(prefix)
	h.Write(buf[:])
	pi, _ := edwards25519.NewScalar().SetUniformBytes(h.Sum(nil))
	return pi
}

/*
Calculates p, shared prefix for binding factor
  - Y: group public key
  - msg: message to be signed,
  - signers: list of signers and their public nonces
  - id: id of the signer
  - returns: binding prefix for the signer
*/
func bindingFactorPrefix(Y ed.Ed25519PublicKey, msg []byte, signers []FROSTComitment) []byte {
	// get p
	var p bytes.Buffer
	p.Write([]byte(Label))
	p.Write([]byte("rho"))
	p.Write([]byte(Y))

	messageHash := sha512.New()
	messageHash.Write([]byte(Label))
	messageHash.Write([]byte("msg"))
	messageHash.Write([]byte(msg))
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

	return p.Bytes()
}

/*
Calculates R, the combined nonce point
  - prefix: the binding factor prefix
  - signers: list of signers and their public nonces
  - returns: combined nonce point R
*/
func noncePoint(prefix []byte, signers []FROSTComitment) *edwards25519.Point {
	R := edwards25519.NewIdentityPoint()
	for _, signer := range signers {
		R.Add(R, &signer.NonceD)

		pScalar := bindingFactor(prefix, signer.ID)
		R.Add(R, edwards25519.NewIdentityPoint().ScalarMult(pScalar, &signer.NonceE))
	}
	return R
}

/*
Calculates the challenge scalar c
  - R: combined nonce point
  - Y: group public key
  - msg: message to be signed
  - returns: challenge scalar c
*/
func challenge(R *edwards25519.Point, Y *ed.Ed25519PublicKey, msg []byte) *edwards25519.Scalar {
	c := sha512.New()
	c.Write(R.Bytes())
	c.Write([]byte(*Y))
	c.Write(msg)
	cScalar, _ := edwards25519.NewScalar().SetUniformBytes(c.Sum(nil))

	return cScalar
}

/*
Calculates the scalar for a given byte
  - id: byte to convert
  - returns: corresponding scalar
*/
func byteToScalar(id byte) *edwards25519.Scalar {
	var buf [32]byte
	buf[0] = id
	s, _ := edwards25519.NewScalar().SetCanonicalBytes(buf[:])
	return s
}
