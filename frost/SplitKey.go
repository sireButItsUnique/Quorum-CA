package frost

type FROSTShare struct {
	ID  uint32
	val []byte
}

func (privateKey Ed25519PrivateKey) Split([5]FROSTShare, error) {

}
