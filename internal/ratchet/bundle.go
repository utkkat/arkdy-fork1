package ratchet

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"math"

	"github.com/dotnetx86/arkdy/internal/db"
	"go.mau.fi/libsignal/ecc"
	"go.mau.fi/libsignal/keys/identity"
	"go.mau.fi/libsignal/keys/prekey"
	"go.mau.fi/libsignal/util/optional"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"
)

// Bundle returns a stable bundle for remote while its one-time prekey remains
// unused. The bundle cache and OPK allocation are persisted in the same DB.
func (e *Engine) Bundle(ctx context.Context, remote string) ([]byte, error) {
	if remote == "" {
		return nil, errors.New("remote peer ID cannot be empty")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	var result []byte
	err := e.withTx(ctx, func(_ *sql.Tx) error {
		cached, err := e.store.records.LoadBundle(ctx, remote)
		if err != nil {
			return err
		}
		if cached != nil {
			available, err := e.store.ContainsPreKey(ctx, cached.PreKeyID)
			if err != nil {
				return err
			}
			if available {
				result = cloneRatchetBundleBytes(cached.Data)
				return nil
			}
			if err := e.store.records.DeleteBundle(ctx, remote); err != nil {
				return err
			}
		}

		if err := e.ensurePreKeyPool(ctx, 20); err != nil {
			return err
		}
		selectedID, err := e.store.records.AvailablePreKeyID(ctx)
		if err != nil {
			return fmt.Errorf("select unused one-time prekey: %w", err)
		}
		opk, err := e.store.LoadPreKey(ctx, selectedID)
		if err != nil {
			return err
		}
		spk, err := e.latestSignedPreKey(ctx)
		if err != nil {
			return err
		}
		sig := spk.Signature()
		data, err := structpb.NewStruct(map[string]any{
			"registration": float64(e.store.registration),
			"device_id":    float64(1),
			"opk_id":       float64(selectedID),
			"spk_id":       float64(spk.ID()),
			"ik":           base64.StdEncoding.EncodeToString(e.store.ik.PublicKey().Serialize()),
			"opk":          base64.StdEncoding.EncodeToString(opk.KeyPair().PublicKey().Serialize()),
			"spk":          base64.StdEncoding.EncodeToString(spk.KeyPair().PublicKey().Serialize()),
			"signature":    base64.StdEncoding.EncodeToString(sig[:]),
		})
		if err != nil {
			return err
		}
		encoded, err := proto.Marshal(data)
		if err != nil {
			return err
		}
		if err := e.store.records.SaveBundle(ctx, remote, db.RatchetBundle{
			PreKeyID: selectedID, SignedPreKeyID: spk.ID(), Data: encoded,
		}); err != nil {
			return err
		}
		result = cloneRatchetBundleBytes(encoded)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

// Establish processes a peer's public bundle. Trust-on-first-use is enforced
// by the persistent identity store; a changed identity is never auto-accepted.
func (e *Engine) Establish(ctx context.Context, remote string, encoded []byte) error {
	if remote == "" {
		return errors.New("remote peer ID cannot be empty")
	}
	bundle, err := decodeRatchetPreKeyBundle(encoded)
	if err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	builder, address := e.builder(remote)
	return e.withTx(ctx, func(_ *sql.Tx) error {
		trusted, err := e.store.IsTrustedIdentity(ctx, address, bundle.IdentityKey())
		if err != nil {
			return err
		}
		if !trusted {
			return ErrIdentityChanged
		}
		exists, err := e.store.ContainsSession(ctx, address)
		if err != nil {
			return err
		}
		if exists {
			return nil
		}
		if err := builder.ProcessBundle(ctx, bundle); err != nil {
			return fmt.Errorf("process prekey bundle: %w", err)
		}
		return nil
	})
}

func decodeRatchetPreKeyBundle(encoded []byte) (*prekey.Bundle, error) {
	var data structpb.Struct
	if err := proto.Unmarshal(encoded, &data); err != nil {
		return nil, fmt.Errorf("decode prekey bundle: %w", err)
	}
	number := func(name string) (uint32, error) {
		field := data.Fields[name]
		if field == nil {
			return 0, fmt.Errorf("missing bundle field %s", name)
		}
		n, ok := field.Kind.(*structpb.Value_NumberValue)
		if !ok || math.IsNaN(n.NumberValue) || math.IsInf(n.NumberValue, 0) || n.NumberValue < 0 || n.NumberValue > math.MaxUint32 || math.Trunc(n.NumberValue) != n.NumberValue {
			return 0, fmt.Errorf("invalid bundle number %s", name)
		}
		return uint32(n.NumberValue), nil
	}
	binaryField := func(name string, length int) ([]byte, error) {
		field := data.Fields[name]
		if field == nil {
			return nil, fmt.Errorf("missing bundle field %s", name)
		}
		str, ok := field.Kind.(*structpb.Value_StringValue)
		if !ok {
			return nil, fmt.Errorf("invalid bundle field %s", name)
		}
		raw, err := base64.StdEncoding.DecodeString(str.StringValue)
		if err != nil || len(raw) != length {
			return nil, fmt.Errorf("invalid bundle field %s", name)
		}
		return raw, nil
	}
	registration, err := number("registration")
	if err != nil {
		return nil, err
	}
	deviceID := uint32(1) // Backward-compatible default for bundles created before device_id was serialized.
	if _, exists := data.Fields["device_id"]; exists {
		deviceID, err = number("device_id")
		if err != nil {
			return nil, err
		}
	}
	if deviceID == 0 {
		return nil, errors.New("invalid bundle device ID")
	}
	opkID, err := number("opk_id")
	if err != nil {
		return nil, err
	}
	spkID, err := number("spk_id")
	if err != nil {
		return nil, err
	}
	keys := make([]ecc.ECPublicKeyable, 0, 3)
	for _, name := range []string{"ik", "opk", "spk"} {
		raw, err := binaryField(name, 33)
		if err != nil {
			return nil, err
		}
		key, err := ecc.DecodePoint(raw, 0)
		if err != nil {
			return nil, fmt.Errorf("decode %s: %w", name, err)
		}
		keys = append(keys, key)
	}
	signature, err := binaryField("signature", 64)
	if err != nil {
		return nil, err
	}
	var sig [64]byte
	copy(sig[:], signature)
	return prekey.NewBundle(registration, deviceID, optional.NewOptionalUint32(opkID), spkID, keys[1], keys[2], sig, identity.NewKey(keys[0])), nil
}

func cloneRatchetBundleBytes(value []byte) []byte { return append([]byte(nil), value...) }
