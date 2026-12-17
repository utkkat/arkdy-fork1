package ratchet

import (
	"crypto/rand"
	"math/big"
)

// New creates an ephemeral engine for tests and experiments only.
// Production clients must use Open with a persistent database and vault key.
func New() (*Engine, error) {
	return NewEphemeral()
}

func generateRegistrationID() (uint32, error) {
	// Signal registration IDs are in the range 1..16380.
	n, err := rand.Int(rand.Reader, big.NewInt(16380))
	if err != nil {
		return 0, err
	}
	return uint32(n.Int64()) + 1, nil
}
