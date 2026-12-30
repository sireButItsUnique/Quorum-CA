package frost

import (
	"bytes"
	"crypto/ed25519"
	"fmt"
	"testing"
)

func TestVerify(t *testing.T) {

	// Repeatable key generation for testing
	for seed := 1; seed <= 10; seed++ {
		t.Run(fmt.Sprintf("seed %d", seed), func(t *testing.T) {
			priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{byte(seed)}, ed25519.SeedSize))
			pub := priv.Public().(ed25519.PublicKey)
			msg := []byte("yo wassup crodie hows it goin in the 6ix")
			sig := ed25519.Sign(priv, msg)

			badSig := bytes.Clone(sig)
			badSig[0] ^= 1

			tests := []struct {
				name     string
				pub      []byte
				msg      []byte
				sig      []byte
				expected bool
			}{
				{"valid", pub, msg, sig, true},
				{"tampered message", pub, []byte("ily"), sig, false},
				{"tampered signature", pub, msg, badSig, false},
				{"short signature", pub, msg, sig[:63], false},
				{"empty public key", nil, msg, sig, false},
			}

			for _, tt := range tests {
				t.Run(tt.name, func(t *testing.T) {
					res := Verify(tt.pub, tt.msg, tt.sig)
					if res != tt.expected {
						t.Errorf("res %v, expected %v", res, tt.expected)
					}
				})
			}
		})
	}
}

func TestSign(t *testing.T) {

	for seed := 1; seed <= 10; seed++ {
		t.Run(fmt.Sprintf("seed %d", seed), func(t *testing.T) {
			key := Ed25519PrivateKey(bytes.Repeat([]byte{byte(seed)}, ed25519.SeedSize))

			msg := []byte("yo wassup crodie hows it goin in the 6ix")
			sig := key.Sign(msg)

			if !Verify(key.Public(), msg, sig) {
				t.Errorf("signature failed to verify")
			}
		})
	}
}
