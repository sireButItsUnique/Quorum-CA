package frost

import (
	"bytes"
	"crypto/sha512"
	"encoding/binary"

	edwards25519 "filippo.io/edwards25519"
	ed "github.com/sireButItsUnique/Quorum-CA/ed"
)

// All this stuff runs on the coordinator side

/*
Calculates the binding factor for a given signer
  - params: prefix is the hash of the message and the list of signers, id is the id of the signer
  - returns: binding factor for the signer
*/
func bindingFactor(prefix []byte, id uint32) *edwards25519.Scalar {
	var buf [32]byte
	binary.LittleEndian.PutUint32(buf[:], id)
	h := sha512.New()
	h.Write(prefix)
	h.Write(buf[:])
	s, _ := edwards25519.NewScalar().SetUniformBytes(h.Sum(nil))
	return s
}

/*
Verifies a partial signature for FROST signing
  - params: note nonceD and nonceE are the private nonces of the signer,
    while signers is the list of all signers and their public nonces
  - returns: true if valid, false if invalid
*/
func VerifyPartialSig(partialSig *FROSTPartialSig, Y *ed.Ed25519PublicKey, Yi *edwards25519.Point, msg []byte, nonceD *edwards25519.Point, nonceE *edwards25519.Point, signers []FROSTComitment) bool {

	// zG
	expected := edwards25519.NewIdentityPoint().ScalarBaseMult(partialSig.z)

	// get p
	var p bytes.Buffer
	p.Write([]byte(Label))
	p.Write([]byte("rho"))
	p.Write([]byte(*Y))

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
		binary.LittleEndian.PutUint32(buf[:], signer.ID)
		listHash.Write(buf[:])
		listHash.Write(signer.NonceD.Bytes())
		listHash.Write(signer.NonceE.Bytes())
	}
	p.Write(listHash.Sum(nil))

	// get c
	R := edwards25519.NewIdentityPoint()
	for _, signer := range signers {
		R.Add(R, &signer.NonceD)

		pScalar := bindingFactor(p.Bytes(), signer.ID)
		R.Add(R, edwards25519.NewIdentityPoint().ScalarMult(pScalar, &signer.NonceE))
	}

	c := sha512.New()
	c.Write(R.Bytes())
	c.Write([]byte(*Y))
	c.Write(msg)

	// D + pE + c(weight)Y
	// D
	calculated := edwards25519.NewIdentityPoint().Set(nonceD)

	// pE
	pScalar := bindingFactor(p.Bytes(), partialSig.SignerID)
	calculated.Add(calculated, edwards25519.NewIdentityPoint().ScalarMult(pScalar, nonceE))

	// c(weight)Y
	YPoint, _ := edwards25519.NewIdentityPoint().SetBytes(Yi.Bytes())
	cScalar, _ := edwards25519.NewScalar().SetUniformBytes(c.Sum(nil))
	cWeight := edwards25519.NewScalar().Multiply(cScalar, partialSig.Weight)

	calculated.Add(calculated, edwards25519.NewIdentityPoint().ScalarMult(cWeight, YPoint))

	return expected.Equal(calculated) == 1
}

/*
Coordinator, only knows the message and sends it to signers
*/
func Sign(msg []byte) ed.Ed25519Signature {

	signature := ed.Ed25519Signature{}

	// get signers to generate their nonces (2 nonces)

	// first three to give their public nonces get picked

	// send message + picked signers list to the picked signers

	// signers generate partial their response z and also their own weight

	// combine the partial signatures into a full signature

	return signature
}

/*
Mock signing function for testing, just follows the steps
of the actual cordinator but it knows the private key
*/
func MockSign(privateKey ed.Ed25519PrivateKey, msg []byte) ed.Ed25519Signature {

	// Setup FROST for given privatekey
	shares, publicShares, Y, _ := FROSTSetup(privateKey)

	// Sign

	// Get first 3 signers to generate their nonces
	var nonceDs [3]edwards25519.Scalar
	var publicnonceDs [3]edwards25519.Point
	var nonceEs [3]edwards25519.Scalar
	var publicnonceEs [3]edwards25519.Point
	for i := 0; i < 3; i++ {
		nonce, publicNonce := GenNonce(shares[i])
		nonceDs[i] = nonce
		publicnonceDs[i] = publicNonce

		nonce, publicNonce = GenNonce(shares[i])
		nonceEs[i] = nonce
		publicnonceEs[i] = publicNonce
	}

	// Fix list of signers to first 3 signers
	signers := []FROSTComitment{
		{ID: shares[0].ID, NonceD: publicnonceDs[0], NonceE: publicnonceEs[0]},
		{ID: shares[1].ID, NonceD: publicnonceDs[1], NonceE: publicnonceEs[1]},
		{ID: shares[2].ID, NonceD: publicnonceDs[2], NonceE: publicnonceEs[2]},
	}

	// Send message + picked signers list to the picked signers
	var partialSignatures [3]FROSTPartialSig
	for i := 0; i < 3; i++ {
		partialSignatures[i] = PartialSign(&shares[i], &Y, msg, &nonceDs[i], &nonceEs[i], signers)
	}

	// Check each partial signature is valid
	for i := 0; i < 3; i++ {
		if !VerifyPartialSig(&partialSignatures[i], &Y, publicShares[i], msg, &publicnonceDs[i], &publicnonceEs[i], signers) {
			return nil
		}
	}

	// Combine the partial responses into z
	z := edwards25519.NewScalar()
	for i := 0; i < 3; i++ {
		z.Add(z, partialSignatures[i].z)
	}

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
		binary.LittleEndian.PutUint32(buf[:], signer.ID)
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

	signature := make(ed.Ed25519Signature, 64)
	copy(signature[:32], R.Bytes())
	copy(signature[32:], z.Bytes())

	return signature
}
