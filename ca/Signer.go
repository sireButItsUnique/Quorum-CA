package ca

import (
	"crypto"
	"crypto/ed25519"
	"errors"
	"io"

	"github.com/sireButItsUnique/Quorum-CA/frost"
)

type Signer struct {
	key frost.Ed25519PrivateKey
}

func NewSigner(key frost.Ed25519PrivateKey) (*Signer, error) {
	if len(key) != frost.Ed25519SeedSize {
		return nil, errors.New("invalid key seed size")
	}
	return &Signer{key: key}, nil
}

func (s *Signer) Public() crypto.PublicKey {
	return ed25519.PublicKey(s.key.Public())
}

func (s *Signer) Sign(reader io.Reader, msg []byte, options crypto.SignerOpts) ([]byte, error) {
	sig := s.key.Sign(msg)
	if sig == nil {
		return nil, errors.New("signing failed")
	}
	return sig, nil
}

// Check Signer implements crypto.Signer
var _ crypto.Signer = (*Signer)(nil)
