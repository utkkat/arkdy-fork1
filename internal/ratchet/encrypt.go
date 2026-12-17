package ratchet

import (
	"context"
	"database/sql"
	"fmt"

	"go.mau.fi/libsignal/session"
)

func (e *Engine) Encrypt(ctx context.Context, remote string, plaintext []byte) ([]byte, error) {
	return e.EncryptAndSave(ctx, remote, plaintext, nil)
}

// EncryptAndSave lets the caller persist an outbox record in the same SQLite
// transaction as the advanced Double Ratchet state. The callback must use tx.
func (e *Engine) EncryptAndSave(ctx context.Context, remote string, plaintext []byte, save func(*sql.Tx, []byte) error) ([]byte, error) {
	padded, err := Pad(plaintext)
	if err != nil {
		return nil, err
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	var envelope []byte

	err = e.withTx(ctx, func(tx *sql.Tx) error {
		builder, address := e.builder(remote)

		exists, err := e.store.ContainsSession(ctx, address)
		if err != nil {
			return err
		}

		if !exists {
			return fmt.Errorf("%w for %s", ErrNoSession, remote)
		}

		message, err := session.NewCipher(builder, address).Encrypt(ctx, padded)
		if err != nil {
			return fmt.Errorf("encrypt message: %w", err)
		}

		envelope = append([]byte{byte(message.Type())}, message.Serialize()...)

		if save != nil {
			if err := save(tx, cloneRatchetBundleBytes(envelope)); err != nil {
				return fmt.Errorf("persist encrypted outbox message: %w", err)
			}
		}

		return nil
	})

	if err != nil {
		return nil, err
	}

	return envelope, nil
}
