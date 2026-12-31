package frost

import (
	"crypto/rand"
	"crypto/sha512"

	"filippo.io/edwards25519"
	ed "github.com/sireButItsUnique/Quorum-CA/ed"
)

/*
Splits the private key into 5 shares, calculates Y (group key/public key) and Yi (individual public shares)
*/
func FROSTSetup(privateKey ed.Ed25519PrivateKey) ([5]FROSTShare, [5]*edwards25519.Point, ed.Ed25519PublicKey, error) {

	// get s (private scalar)
	hash := sha512.Sum512(privateKey[:32])
	s, e := edwards25519.NewScalar().SetBytesWithClamping(hash[:32])
	if e != nil {
		return [5]FROSTShare{}, [5]*edwards25519.Point{}, nil, e
	}

	// choose polynomial coefficients
	var buf1, buf2 [64]byte
	rand.Read(buf1[:])
	rand.Read(buf2[:])
	a1, _ := edwards25519.NewScalar().SetUniformBytes(buf1[:])
	a2, _ := edwards25519.NewScalar().SetUniformBytes(buf2[:])

	var shares [5]FROSTShare
	var publicShares [5]*edwards25519.Point
	for id := 1; id <= 5; id++ {

		// share i = f(x) = s + a1(x) + a2(x^2), where x = i
		// (a2(x) + a1)x + s
		var idBuf [32]byte
		idBuf[0] = byte(id) // chill bc id < 256
		x, _ := edwards25519.NewScalar().SetCanonicalBytes(idBuf[:])
		fx := edwards25519.NewScalar()
		fx.MultiplyAdd(a2, x, a1)
		fx.MultiplyAdd(fx, x, s)

		// calculate public share: Yi = f(x)G
		publicShares[id-1] = edwards25519.NewIdentityPoint().ScalarBaseMult(fx)

		// store share
		var share FROSTShare
		share.ID = uint32(id)
		share.val = fx.Bytes()
		shares[id-1] = share
	}

	return shares, publicShares, privateKey.Public(), nil
}
