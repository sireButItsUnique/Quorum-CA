package frost

import (
	"bytes"
	"crypto/ed25519"
	"fmt"
	"testing"

	ed "github.com/sireButItsUnique/Quorum-CA/ed"
)

func TestFROSTMockSign(t *testing.T) {

	for seed := 1; seed <= 10; seed++ {
		t.Run(fmt.Sprintf("seed %d", seed), func(t *testing.T) {
			key := ed.Ed25519PrivateKey(bytes.Repeat([]byte{byte(seed)}, ed25519.SeedSize))

			msg := []byte("yo wassup crodie hows it goin in the 6ix")
			sig := MockSign(key, msg)

			if !ed.Verify(key.Public(), msg, sig) {
				t.Errorf("signature failed to verify")
			}
		})
	}
}
