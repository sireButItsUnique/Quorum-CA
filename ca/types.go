package ca

import ed "github.com/sireButItsUnique/Quorum-CA/ed"

type Signer struct {
	key ed.Ed25519PrivateKey
}
