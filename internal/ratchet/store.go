package ratchet

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"

	"github.com/dotnetx86/arkdy/internal/db"
	"go.mau.fi/libsignal/ecc"
	"go.mau.fi/libsignal/keys/identity"
	"go.mau.fi/libsignal/protocol"
	"go.mau.fi/libsignal/serialize"
	"go.mau.fi/libsignal/state/record"
	"go.mau.fi/libsignal/util/keyhelper"
)

// signalStore adapts encrypted database records to libsignal's store interfaces.
// It handles cryptography and serialization; db.RatchetStore owns persistence.
type signalStore struct {
	records      *db.RatchetStore
	key          []byte
	serializer   *serialize.Serializer
	ik           *identity.KeyPair
	registration uint32
}

func (s *signalStore) seal(label string, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(s.key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	out := aead.Seal(nil, nonce, plaintext, []byte("arkdy/ratchet/v1/"+label))
	return append(nonce, out...), nil
}

func (s *signalStore) open(label string, wrapped []byte) ([]byte, error) {
	block, err := aes.NewCipher(s.key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(wrapped) < aead.NonceSize()+aead.Overhead() {
		return nil, errors.New("wrapped ratchet record is truncated")
	}
	plain, err := aead.Open(nil, wrapped[:aead.NonceSize()], wrapped[aead.NonceSize():], []byte("arkdy/ratchet/v1/"+label))
	if err != nil {
		return nil, fmt.Errorf("authenticate %s: %w", label, err)
	}
	return plain, nil
}

func (s *signalStore) loadOrCreateLocalKeys(ctx context.Context) error {
	local, err := s.records.LoadLocalIdentity(ctx)
	if err != nil {
		return err
	}
	if local != nil {
		privateBytes, err := s.open("local-identity", local.IdentityWrapped)
		if err != nil {
			return fmt.Errorf("decrypt local identity: %w", err)
		}
		if len(privateBytes) != 32 {
			zero(privateBytes)
			return errors.New("stored identity private key has invalid length")
		}
		pair := ecc.CreateKeyPair(privateBytes)
		zero(privateBytes)
		if local.Registration < 1 || local.Registration > 16380 {
			return fmt.Errorf("stored registration ID is outside Signal range: %d", local.Registration)
		}
		s.ik = identity.NewKeyPair(identity.NewKey(pair.PublicKey()), pair.PrivateKey())
		s.registration = uint32(local.Registration)
		signedCount, err := s.records.CountSignedPreKeys(ctx)
		if err != nil {
			return err
		}
		if signedCount == 0 {
			return errors.New("local identity exists but no signed prekey is stored; refusing to regenerate keys")
		}
		return nil
	}
	// Do not silently overwrite a partially initialized database.
	existing, err := s.records.CountRecords(ctx)
	if err != nil {
		return err
	}
	if existing != 0 {
		return errors.New("ratchet database contains records but local identity metadata is missing")
	}

	ik, err := keyhelper.GenerateIdentityKeyPair()
	if err != nil {
		return fmt.Errorf("generate identity: %w", err)
	}
	registrationID, err := generateRegistrationID()
	if err != nil {
		return fmt.Errorf("generate registration ID: %w", err)
	}
	spk, err := keyhelper.GenerateSignedPreKey(ik, 1, s.serializer.SignedPreKeyRecord)
	if err != nil {
		return fmt.Errorf("generate signed prekey: %w", err)
	}
	prekeys, err := keyhelper.GeneratePreKeys(1, initialPreKeyCount, s.serializer.PreKeyRecord)
	if err != nil {
		return fmt.Errorf("generate prekeys: %w", err)
	}
	privateArray := ik.PrivateKey().Serialize()
	privateBytes := append([]byte(nil), privateArray[:]...)
	defer zero(privateBytes)
	identityWrapped, err := s.seal("local-identity", privateBytes)
	if err != nil {
		return err
	}

	err = s.records.WithTx(ctx, func(_ *sql.Tx) error {
		if err := s.records.SaveLocalIdentity(ctx, registrationID, identityWrapped, initialPreKeyCount+1, 2); err != nil {
			return err
		}
		if err := s.StoreSignedPreKey(ctx, spk.ID(), spk); err != nil {
			return err
		}
		for _, key := range prekeys {
			if err := s.StorePreKey(ctx, key.ID().Value, key); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("initialize ratchet records: %w", err)
	}
	s.ik = ik
	s.registration = registrationID
	return nil
}

func (s *signalStore) GetIdentityKeyPair() *identity.KeyPair { return s.ik }
func (s *signalStore) GetLocalRegistrationID() uint32        { return s.registration }

func (s *signalStore) SaveIdentity(ctx context.Context, address *protocol.SignalAddress, key *identity.Key) error {
	wrapped, err := s.seal("identity:"+address.String(), key.Serialize())
	if err != nil {
		return err
	}
	return s.records.SaveIdentity(ctx, address.String(), wrapped)
}

func (s *signalStore) IsTrustedIdentity(ctx context.Context, address *protocol.SignalAddress, key *identity.Key) (bool, error) {
	stored, err := s.getRemoteIdentity(ctx, address)
	if err != nil {
		return false, err
	}
	if len(stored) == 0 {
		return true, nil
	}
	return bytes.Equal(stored, key.Serialize()), nil
}

func (s *signalStore) getRemoteIdentity(ctx context.Context, address *protocol.SignalAddress) ([]byte, error) {
	wrapped, found, err := s.records.LoadIdentity(ctx, address.String())
	if err != nil {
		return nil, err
	}
	if !found {
		return []byte{}, nil
	}
	return s.open("identity:"+address.String(), wrapped)
}

func (s *signalStore) LoadSession(ctx context.Context, address *protocol.SignalAddress) (*record.Session, error) {
	wrapped, found, err := s.records.LoadSession(ctx, address.String())
	if err != nil {
		return nil, err
	}
	if !found {
		return record.NewSession(s.serializer.Session, s.serializer.State), nil
	}
	data, err := s.open("session:"+address.String(), wrapped)
	if err != nil {
		return nil, err
	}
	return record.NewSessionFromBytes(data, s.serializer.Session, s.serializer.State)
}

func (s *signalStore) StoreSession(ctx context.Context, address *protocol.SignalAddress, r *record.Session) error {
	wrapped, err := s.seal("session:"+address.String(), r.Serialize())
	if err != nil {
		return err
	}
	return s.records.SaveSession(ctx, address.String(), wrapped)
}

func (s *signalStore) ContainsSession(ctx context.Context, address *protocol.SignalAddress) (bool, error) {
	return s.records.ContainsSession(ctx, address.String())
}

func (s *signalStore) GetSubDeviceSessions(context.Context, string) ([]uint32, error) {
	return nil, nil
}

func (s *signalStore) DeleteSession(ctx context.Context, address *protocol.SignalAddress) error {
	return s.records.DeleteSession(ctx, address.String())
}

func (s *signalStore) DeleteAllSessions(ctx context.Context) error {
	return s.records.DeleteAllSessions(ctx)
}

func (s *signalStore) LoadPreKey(ctx context.Context, id uint32) (*record.PreKey, error) {
	wrapped, err := s.records.LoadPreKey(ctx, id)
	if err != nil {
		return nil, err
	}
	data, err := s.open(fmt.Sprintf("prekey:%d", id), wrapped)
	if err != nil {
		return nil, err
	}
	structure, err := s.serializer.PreKeyRecord.Deserialize(data)
	if err != nil {
		return nil, err
	}
	pair, err := decodeStoredKeyPair(structure.PublicKey, structure.PrivateKey)
	if err != nil {
		return nil, err
	}
	return record.NewPreKey(structure.ID, pair, s.serializer.PreKeyRecord), nil
}

func (s *signalStore) StorePreKey(ctx context.Context, id uint32, key *record.PreKey) error {
	wrapped, err := s.seal(fmt.Sprintf("prekey:%d", id), key.Serialize())
	if err != nil {
		return err
	}
	return s.records.SavePreKey(ctx, id, wrapped)
}

func (s *signalStore) ContainsPreKey(ctx context.Context, id uint32) (bool, error) {
	return s.records.ContainsPreKey(ctx, id)
}

func (s *signalStore) RemovePreKey(ctx context.Context, id uint32) error {
	return s.records.RemovePreKey(ctx, id)
}

func (s *signalStore) LoadSignedPreKey(ctx context.Context, id uint32) (*record.SignedPreKey, error) {
	wrapped, err := s.records.LoadSignedPreKey(ctx, id)
	if err != nil {
		return nil, err
	}
	data, err := s.open(fmt.Sprintf("signed-prekey:%d", id), wrapped)
	if err != nil {
		return nil, err
	}
	structure, err := s.serializer.SignedPreKeyRecord.Deserialize(data)
	if err != nil {
		return nil, err
	}
	pair, err := decodeStoredKeyPair(structure.PublicKey, structure.PrivateKey)
	if err != nil {
		return nil, err
	}
	if len(structure.Signature) != 64 {
		return nil, errors.New("stored signed prekey has invalid signature length")
	}
	return record.NewSignedPreKey(structure.ID, structure.Timestamp, pair, [64]byte(structure.Signature), s.serializer.SignedPreKeyRecord), nil
}

// libsignal v0.2.3's prekey record constructors from bytes copy the public key's
// type prefix into the raw 32-byte key. Decode the serialized point explicitly
// so loading a stored prekey preserves its public key and signature.
func decodeStoredKeyPair(publicKey, privateKey []byte) (*ecc.ECKeyPair, error) {
	if len(publicKey) != 33 || len(privateKey) != 32 {
		return nil, errors.New("stored prekey has invalid key length")
	}
	public, err := ecc.DecodePoint(publicKey, 0)
	if err != nil {
		return nil, err
	}
	return ecc.NewECKeyPair(public, ecc.NewDjbECPrivateKey([32]byte(privateKey))), nil
}

func (s *signalStore) LoadSignedPreKeys(ctx context.Context) ([]*record.SignedPreKey, error) {
	ids, err := s.records.SignedPreKeyIDs(ctx)
	if err != nil {
		return nil, err
	}
	result := make([]*record.SignedPreKey, 0, len(ids))
	for _, id := range ids {
		key, err := s.LoadSignedPreKey(ctx, id)
		if err != nil {
			return nil, err
		}
		result = append(result, key)
	}
	return result, nil
}

func (s *signalStore) StoreSignedPreKey(ctx context.Context, id uint32, key *record.SignedPreKey) error {
	wrapped, err := s.seal(fmt.Sprintf("signed-prekey:%d", id), key.Serialize())
	if err != nil {
		return err
	}
	return s.records.SaveSignedPreKey(ctx, id, wrapped)
}

func (s *signalStore) ContainsSignedPreKey(ctx context.Context, id uint32) (bool, error) {
	return s.records.ContainsSignedPreKey(ctx, id)
}

func (s *signalStore) RemoveSignedPreKey(ctx context.Context, id uint32) error {
	return s.records.RemoveSignedPreKey(ctx, id)
}
