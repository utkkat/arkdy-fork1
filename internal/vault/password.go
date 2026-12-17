package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"fmt"

	"golang.org/x/crypto/argon2"
)

const (
	argonTime    uint32 = 3
	argonMemory  uint32 = 64 * 1024
	argonThreads uint8  = 4
	keyLength    uint32 = 32
)

func DerivePasswordKey(password string, salt []byte) ([]byte, error) {
	if len(password) == 0 {
		return nil, fmt.Errorf("password cannot be empty")
	}

	if len(salt) < 8 {
		return nil, fmt.Errorf("salt must be at least 8 bytes")
	}

	key := argon2.IDKey(
		[]byte(password),
		salt,
		argonTime,
		argonMemory,
		argonThreads,
		keyLength,
	)

	return key, nil
}

func UnlockMasterKey(password string, salt []byte, wrappedKey []byte) ([]byte, error) {
	kek, err := DerivePasswordKey(password, salt)
	if err != nil {
		return nil, fmt.Errorf("derive password key: %w", err)
	}


	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, fmt.Errorf("create cipher: %w", err)
	}


	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create GCM: %w", err)
	}


	if len(wrappedKey) < aead.NonceSize()+aead.Overhead() {
		return nil, fmt.Errorf("invalid wrapped key")
	}


	nonce := wrappedKey[:aead.NonceSize()]
	ciphertext := wrappedKey[aead.NonceSize():]


	masterKey, err := aead.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, fmt.Errorf("unlock master key: invalid password or corrupted data")
	}

	return masterKey, nil
}