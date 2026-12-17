package vault

import (
	"crypto/ecdh"
	"fmt"

	"filippo.io/hpke"
)

type EncryptedMessage struct {
	Enc        []byte
	Ciphertext []byte
}

var (
	kem  = hpke.DHKEM(ecdh.X25519())
	kdf  = hpke.HKDFSHA256()
	aead = hpke.AES256GCM()

	info = []byte("arkdy/local-storage/v1")
)

func Encrypt(publicKey []byte, plaintext []byte) (EncryptedMessage, error) {
	pk, err := kem.NewPublicKey(publicKey)
	if err != nil {
		return EncryptedMessage{}, fmt.Errorf("parse public key: %w", err)
	}

	enc, sender, err := hpke.NewSender(pk, kdf, aead, info)
	if err != nil {
		return EncryptedMessage{}, fmt.Errorf("create sender: %w", err)
	}

	ciphertext, err := sender.Seal(nil, plaintext)
	if err != nil {
		return EncryptedMessage{}, fmt.Errorf("encrypt message: %w", err)
	}

	return EncryptedMessage{
		Enc:        enc,
		Ciphertext: ciphertext,
	}, nil
}

func Decrypt(privateKey []byte, msg EncryptedMessage) ([]byte, error) {
	sk, err := kem.NewPrivateKey(privateKey)
	if err != nil {
		return nil, fmt.Errorf("parse private key: %w", err)
	}

	receiver, err := hpke.NewRecipient(msg.Enc, sk, kdf, aead, info)
	if err != nil {
		return nil, fmt.Errorf("create receiver: %w", err)
	}

	plaintext, err := receiver.Open(nil, msg.Ciphertext)
	if err != nil {
		return nil, fmt.Errorf("decrypt message: %w", err)
	}

	return plaintext, nil
}