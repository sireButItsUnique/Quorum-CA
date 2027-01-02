package frost

import (
	edwards25519 "filippo.io/edwards25519"
	ed "github.com/sireButItsUnique/Quorum-CA/ed"
)

/*
All this stuff runs on the coordinator side
*/

/*
Verifies a partial signature for FROST signing
  - note nonceD and nonceE are the private nonces of the signer,
    while signers is the list of all signers and their public nonces
  - returns: true if valid, false if invalid
*/
func VerifyPartialSig(partialSig *FROSTPartialSig, Yi *edwards25519.Point, nonceD *edwards25519.Point, nonceE *edwards25519.Point, signers []FROSTComitment, prefix []byte, c *edwards25519.Scalar) bool {

	/* get expected: zG */
	expected := edwards25519.NewIdentityPoint().ScalarBaseMult(&partialSig.z)

	/* get calculated: D + pE + c(weight)Y */
	// D
	calculated := edwards25519.NewIdentityPoint().Set(nonceD)

	// pE
	pi := bindingFactor(prefix, partialSig.SignerID)
	calculated.Add(calculated, edwards25519.NewIdentityPoint().ScalarMult(pi, nonceE))

	// c(weight)Y
	weight := byteToScalar(1)
	denominator := byteToScalar(1)
	i := byteToScalar(partialSig.SignerID)
	for _, signer := range signers {
		if signer.ID != partialSig.SignerID {
			j := byteToScalar(signer.ID)
			weight.Multiply(weight, j)
			denominator.Multiply(denominator, edwards25519.NewScalar().Subtract(j, i))
		}
	}
	denominator.Invert(denominator)
	weight.Multiply(weight, denominator)
	cWeight := edwards25519.NewScalar().Multiply(c, weight)

	calculated.Add(calculated, edwards25519.NewIdentityPoint().ScalarMult(cWeight, Yi))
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
	p := bindingFactorPrefix(Y, msg, signers)
	R := noncePoint(p, signers)
	c := challenge(R, &Y, msg)
	for i := 0; i < 3; i++ {
		if !VerifyPartialSig(&partialSignatures[i], publicShares[i], &publicnonceDs[i], &publicnonceEs[i], signers, p, c) {
			return nil
		}
	}

	// Combine the partial responses into z
	z := edwards25519.NewScalar()
	for i := 0; i < 3; i++ {
		z.Add(z, &partialSignatures[i].z)
	}

	signature := make(ed.Ed25519Signature, 64)
	copy(signature[:32], R.Bytes())
	copy(signature[32:], z.Bytes())

	return signature
}
