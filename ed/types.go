package ed

import "crypto/ed25519"

type Ed25519Signature []byte  // 32 bytes public nonce R + 32 bytes response z
type Ed25519PublicKey []byte  // 32 bytes of public key Y
type Ed25519PrivateKey []byte // 32 bytes of seed, not expanded private key
type Message []byte           // Plaintext message
var Ed25519SeedSize = ed25519.SeedSize
