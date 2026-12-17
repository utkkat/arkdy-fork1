package vault

import (
	"fmt"
)


const keyInfo = "arkdy/local-storage/x25519/v1"

func GenerateKeys(masterKey []byte) (publicKey, privateKey []byte, err error) {
	seed, err := DeriveKey(masterKey, []byte(keyInfo), 32)
	if err != nil {
		return nil, nil, fmt.Errorf("derive seed: %w", err)
	}

	sk, err := kem.DeriveKeyPair(seed)
	if err != nil {
		return nil, nil, fmt.Errorf("derive key pair: %w", err)
	}

	privateKey, err = sk.Bytes()
	if err != nil {
		return nil, nil, fmt.Errorf("serialize private key: %w", err)
	}

	publicKey = sk.PublicKey().Bytes()

	return publicKey, privateKey, nil
}

func RestorePrivateKey(masterKey []byte) ([]byte, error) {
	seed, err := DeriveKey(masterKey, []byte(keyInfo), 32)
	if err != nil {
		return nil, fmt.Errorf("derive seed: %w", err)
	}

	sk, err := kem.DeriveKeyPair(seed)
	if err != nil {
		return nil, fmt.Errorf("derive key pair: %w", err)
	}

	privateKey, err := sk.Bytes()
	if err != nil {
		return nil, fmt.Errorf("serialize private key: %w", err)
	}

	return privateKey, nil
}