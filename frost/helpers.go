package frost

import (
	"crypto/sha512"

	edwards25519 "filippo.io/edwards25519"
)

/*
Calculates the binding factor for a given signer
  - params: prefix is the hash of the message and the list of signers, id is the id of the signer
  - returns: binding factor for the signer
*/
func bindingFactor(prefix []byte, id byte) *edwards25519.Scalar {
	var buf [32]byte
	buf[0] = id
	h := sha512.New()
	h.Write(prefix)
	h.Write(buf[:])
	s, _ := edwards25519.NewScalar().SetUniformBytes(h.Sum(nil))
	return s
}

func byteToScalar(id byte) *edwards25519.Scalar {
	var buf [32]byte
	buf[0] = id
	s, _ := edwards25519.NewScalar().SetCanonicalBytes(buf[:])
	return s
}
