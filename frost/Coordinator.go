package frost

import ed "github.com/sireButItsUnique/Quorum-CA/ed"

// All this stuff runs on the coordinator side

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
