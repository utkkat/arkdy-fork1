package vault

import (
    "crypto/sha256"
    "fmt"
	"io"

    "golang.org/x/crypto/hkdf"
)

func DeriveKey(masterKey []byte, info []byte, length int) ([]byte, error) {
	if length <= 0 {
		return nil, fmt.Errorf("invalid key length: %d", length)
	}

	reader := hkdf.New(sha256.New, masterKey, nil, info)

	key := make([]byte, length)
	if _, err := io.ReadFull(reader, key); err != nil {
		return nil, err
	}

	return key, nil
}