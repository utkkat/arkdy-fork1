package ratchet

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"sync"

	"github.com/dotnetx86/arkdy/internal/db"
	"go.mau.fi/libsignal/keys/identity"
	"go.mau.fi/libsignal/logger"
	"go.mau.fi/libsignal/protocol"
	"go.mau.fi/libsignal/serialize"
	"go.mau.fi/libsignal/session"
	"go.mau.fi/libsignal/state/record"
	"go.mau.fi/libsignal/state/store"
)

var (
	ErrNoSession         = errors.New("ratchet session does not exist")
	ErrIdentityChanged   = errors.New("remote identity changed; explicit verification or reset is required")
	ErrResetNotConfirmed = errors.New("session reset was not confirmed")
)

const initialPreKeyCount = 100

var ratchetLoggerOnce sync.Once

type engineSilentLogger struct{}

func (engineSilentLogger) Debug(string, string)   {}
func (engineSilentLogger) Info(string, string)    {}
func (engineSilentLogger) Warning(string, string) {}
func (engineSilentLogger) Error(string, string)   {}
func (engineSilentLogger) Configure(string)       {}

type RatchetEngine struct {
	mu    sync.Mutex
	store *signalStore
}

// Engine is the compatibility name for RatchetEngine.
type Engine = RatchetEngine

// Open opens a persistent Ratchet engine. database must point to a durable SQLite
// database and masterKey must be the unlocked 32-byte vault master key.
// The caller owns database and must close it after Engine.Close.
func Open(ctx context.Context, database *sql.DB, masterKey []byte) (*RatchetEngine, error) {
	if len(masterKey) != 32 {
		return nil, fmt.Errorf("master key must be 32 bytes, got %d", len(masterKey))
	}
	records, err := db.NewRatchetStore(ctx, database)
	if err != nil {
		return nil, err
	}
	return openStore(ctx, records, masterKey)
}

func openStore(ctx context.Context, records *db.RatchetStore, masterKey []byte) (*RatchetEngine, error) {
	ratchetLoggerOnce.Do(func() {
		var sink logger.Loggable = engineSilentLogger{}
		logger.Setup(&sink)
	})

	s := &signalStore{
		records: records, key: append([]byte(nil), masterKey...),
		serializer: serialize.NewProtoBufSerializer(),
	}
	if err := s.loadOrCreateLocalKeys(ctx); err != nil {
		zero(s.key)
		return nil, fmt.Errorf("load local ratchet keys: %w", err)
	}
	return &RatchetEngine{store: s}, nil
}

// NewEphemeral creates an ephemeral in-memory engine for tests and experiments only.
// Production clients must use Open with a persistent database and vault key.
func NewEphemeral() (*RatchetEngine, error) {
	key := make([]byte, 32)
	defer zero(key)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("generate ephemeral storage key: %w", err)
	}
	ctx := context.Background()
	records, err := db.NewEphemeralRatchetStore(ctx)
	if err != nil {
		return nil, err
	}
	e, err := openStore(ctx, records, key)
	if err != nil {
		_ = records.Close()
		return nil, err
	}
	return e, nil
}

// Close clears the in-memory copy of the storage key. The database is closed
// only when it was created internally by NewEphemeral.
func (e *RatchetEngine) Close() error {
	if e == nil {
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.store != nil {
		zero(e.store.key)
		e.store.key = nil
		return e.store.records.Close()
	}
	return nil
}

func (e *RatchetEngine) HasSession(remote string) bool {
	ok, err := e.HasSessionContext(context.Background(), remote)
	return err == nil && ok
}

func (e *RatchetEngine) HasSessionContext(ctx context.Context, remote string) (bool, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.store.ContainsSession(ctx, protocol.NewSignalAddress(remote, 1))
}

func (e *RatchetEngine) builder(remote string) (*session.Builder, *protocol.SignalAddress) {
	address := protocol.NewSignalAddress(remote, 1)
	return session.NewBuilder(e.store, e.store, e.store, e.store, address, e.store.serializer), address
}

func (e *RatchetEngine) withTx(ctx context.Context, fn func(*sql.Tx) error) error {
	return e.store.records.WithTx(ctx, fn)
}

func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// GetRemoteIdentity returns the pinned serialized identity key for remote.
// An empty result means that the peer has not been trusted on this device yet.
func (e *RatchetEngine) GetRemoteIdentity(ctx context.Context, remote string) ([]byte, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.store.getRemoteIdentity(ctx, protocol.NewSignalAddress(remote, 1))
}

// ResetPeer removes a peer's session and TOFU identity pin. It intentionally
// requires an explicit confirmation flag so callers cannot silently reset it.
func (e *RatchetEngine) ResetPeer(ctx context.Context, remote string, confirmed bool) error {
	if !confirmed {
		return ErrResetNotConfirmed
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	address := protocol.NewSignalAddress(remote, 1)
	return e.withTx(ctx, func(_ *sql.Tx) error {
		if err := e.store.DeleteSession(ctx, address); err != nil {
			return err
		}
		if err := e.store.records.DeleteIdentity(ctx, address.String()); err != nil {
			return err
		}
		return e.store.records.DeleteBundle(ctx, remote)
	})
}

// EstablishVerified additionally checks the bundle identity against a key
// previously verified by the user (for example through a QR/safety-number flow).
func (e *RatchetEngine) EstablishVerified(ctx context.Context, remote string, encoded, expectedIdentity []byte) error {
	bundle, err := decodeRatchetPreKeyBundle(encoded)
	if err != nil {
		return err
	}
	if len(expectedIdentity) == 0 || !equalBytes(bundle.IdentityKey().Serialize(), expectedIdentity) {
		return ErrIdentityChanged
	}
	return e.Establish(ctx, remote, encoded)
}

func equalBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var diff byte
	for i := range a {
		diff |= a[i] ^ b[i]
	}
	return diff == 0
}

// Ensure the persistent store satisfies the interfaces consumed by libsignal.
var _ interface {
	GetIdentityKeyPair() *identity.KeyPair
	GetLocalRegistrationID() uint32
	SaveIdentity(context.Context, *protocol.SignalAddress, *identity.Key) error
	IsTrustedIdentity(context.Context, *protocol.SignalAddress, *identity.Key) (bool, error)
	LoadSession(context.Context, *protocol.SignalAddress) (*record.Session, error)
	StoreSession(context.Context, *protocol.SignalAddress, *record.Session) error
} = (*signalStore)(nil)

var _ store.IdentityKey = (*signalStore)(nil)
var _ store.Session = (*signalStore)(nil)
var _ store.PreKey = (*signalStore)(nil)
var _ store.SignedPreKey = (*signalStore)(nil)
