package ratchet

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"

	"go.mau.fi/libsignal/state/record"
	"go.mau.fi/libsignal/util/keyhelper"
)

func (e *Engine) ensurePreKeyPool(ctx context.Context, minimumAvailable int) error {
	available, err := e.store.records.CountAvailablePreKeys(ctx)
	if err != nil {
		return err
	}
	if available >= minimumAvailable {
		return nil
	}

	nextID, err := e.store.records.NextPreKeyID(ctx)
	if err != nil {
		return err
	}
	if nextID == 0 || uint64(nextID)+initialPreKeyCount > math.MaxUint32 {
		return errors.New("one-time prekey ID space exhausted")
	}
	lastID := nextID + initialPreKeyCount - 1
	keys, err := keyhelper.GeneratePreKeys(int(nextID), int(lastID), e.store.serializer.PreKeyRecord)
	if err != nil {
		return fmt.Errorf("replenish one-time prekeys: %w", err)
	}
	for _, key := range keys {
		if err := e.store.StorePreKey(ctx, key.ID().Value, key); err != nil {
			return err
		}
	}
	return e.store.records.SetNextPreKeyID(ctx, uint64(lastID)+1)
}

func (e *Engine) latestSignedPreKey(ctx context.Context) (*record.SignedPreKey, error) {
	id, err := e.store.records.LatestSignedPreKeyID(ctx)
	if err != nil {
		return nil, err
	}
	if id == 0 {
		return nil, errors.New("no signed prekey is available")
	}
	return e.store.LoadSignedPreKey(ctx, id)
}

// RotateSignedPreKey creates a new signed prekey and keeps older records so
// peers holding a recently published bundle can still complete X3DH.
// Pruning old signed prekeys should be a separate retention-policy operation.
func (e *Engine) RotateSignedPreKey(ctx context.Context) (uint32, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	var newID uint32
	err := e.withTx(ctx, func(_ *sql.Tx) error {
		id, err := e.store.records.NextSignedPreKeyID(ctx)
		if err != nil {
			return err
		}
		newID = id
		if newID == 0 || newID == math.MaxUint32 {
			return errors.New("signed prekey ID space exhausted")
		}
		key, err := keyhelper.GenerateSignedPreKey(e.store.ik, newID, e.store.serializer.SignedPreKeyRecord)
		if err != nil {
			return fmt.Errorf("generate signed prekey: %w", err)
		}
		if err := e.store.StoreSignedPreKey(ctx, newID, key); err != nil {
			return err
		}
		return e.store.records.SetNextSignedPreKeyID(ctx, uint64(newID)+1)
	})
	if err != nil {
		return 0, err
	}
	return newID, nil
}

// PruneSignedPreKeysBefore removes expired signed prekeys except the newest.
// cutoff must use the timestamp unit returned by libsignal's SignedPreKey.Timestamp.
// Call this only after the publication/handshake retention window has elapsed.
func (e *Engine) PruneSignedPreKeysBefore(ctx context.Context, cutoff int64) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.withTx(ctx, func(_ *sql.Tx) error {
		latest, err := e.latestSignedPreKey(ctx)
		if err != nil {
			return err
		}
		keys, err := e.store.LoadSignedPreKeys(ctx)
		if err != nil {
			return err
		}
		for _, key := range keys {
			if key.ID() == latest.ID() || key.Timestamp() >= cutoff {
				continue
			}
			if err := e.store.records.DeleteBundlesForSignedPreKey(ctx, key.ID()); err != nil {
				return err
			}
			if err := e.store.RemoveSignedPreKey(ctx, key.ID()); err != nil {
				return err
			}
		}
		return nil
	})
}
