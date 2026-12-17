package ratchet

import (
	"context"
	"crypto/aes"
	"database/sql"
	"fmt"

	"go.mau.fi/libsignal/protocol"
	"go.mau.fi/libsignal/session"
)

func (e *Engine) Decrypt(ctx context.Context, remote string, envelope []byte) ([]byte, error) {
	return e.DecryptAndSave(ctx, remote, envelope, nil)
}

// DecryptAndSave commits the ratchet advancement, consumed OPK and message
// persistence together. save must write through the supplied tx to this same DB.
func (e *Engine) DecryptAndSave(ctx context.Context, remote string, envelope []byte, save func(*sql.Tx, []byte) error) ([]byte, error) {
	if remote == "" {
		return nil, fmt.Errorf("remote peer ID cannot be empty")
	}
	if len(envelope) < 2 {
		return nil, fmt.Errorf("truncated encrypted envelope")
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	var plaintext []byte

	err := e.withTx(ctx, func(tx *sql.Tx) error {
		builder, address := e.builder(remote)
		cipher := session.NewCipher(builder, address)

		var padded []byte
		var err error

		switch envelope[0] {
		case protocol.PREKEY_TYPE:
			structure, decodeErr := e.store.serializer.PreKeySignalMessage.Deserialize(envelope[1:])
			if decodeErr != nil {
				return fmt.Errorf("decode prekey message: %w", decodeErr)
			}

			if len(structure.BaseKey) != 33 || len(structure.IdentityKey) != 33 {
				return fmt.Errorf("invalid prekey message keys")
			}

			if _, err := e.parseSignal(structure.Message); err != nil {
				return err
			}

			message, decodeErr := protocol.NewPreKeySignalMessageFromStruct(
				structure,
				e.store.serializer.PreKeySignalMessage,
				e.store.serializer.SignalMessage,
			)
			if decodeErr != nil {
				return decodeErr
			}

			padded, err = cipher.DecryptMessage(ctx, message)

		case protocol.WHISPER_TYPE:
			message, decodeErr := e.parseSignal(envelope[1:])
			if decodeErr != nil {
				return decodeErr
			}

			padded, err = cipher.Decrypt(ctx, message)

		default:
			return fmt.Errorf("unknown encrypted message type %d", envelope[0])
		}

		if err != nil {
			return fmt.Errorf("decrypt message: %w", err)
		}

		plaintext, err = Unpad(padded)
		if err != nil {
			return fmt.Errorf("remove message padding: %w", err)
		}

		if save != nil {
			if err := save(tx, cloneRatchetBundleBytes(plaintext)); err != nil {
				return fmt.Errorf("persist decrypted message: %w", err)
			}
		}

		return nil
	})

	if err != nil {
		zero(plaintext)
		return nil, err
	}

	return plaintext, nil
}

func (e *Engine) parseSignal(data []byte) (*protocol.SignalMessage, error) {
	structure, err := e.store.serializer.SignalMessage.Deserialize(data)
	if err != nil {
		return nil, err
	}

	if len(structure.RatchetKey) != 33 ||
		len(structure.CipherText) == 0 ||
		len(structure.CipherText)%aes.BlockSize != 0 {
		return nil, fmt.Errorf("invalid ratchet key or ciphertext length")
	}

	return protocol.NewSignalMessageFromStruct(
		structure,
		e.store.serializer.SignalMessage,
	)
}
