package ratchet

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"path/filepath"
	"testing"

	"go.mau.fi/libsignal/protocol"

	_ "modernc.org/sqlite"
)

func openTestDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "ratchet.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func TestRemoteIdentitySurvivesEngineRestart(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	masterKey := bytes.Repeat([]byte{0x42}, 32)

	first, err := Open(ctx, db, masterKey)
	if err != nil {
		t.Fatal(err)
	}
	identity1, err := first.GetRemoteIdentity(ctx, "peer-b")
	if err != nil {
		t.Fatal(err)
	}
	if len(identity1) != 0 {
		t.Fatal("unexpected remote identity before session establishment")
	}
	peer, err := New()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	bundle, err := peer.Bundle(ctx, "peer-a")
	if err != nil {
		t.Fatal(err)
	}
	if err := first.Establish(ctx, "peer-b", bundle); err != nil {
		t.Fatal(err)
	}
	identity1, err = first.GetRemoteIdentity(ctx, "peer-b")
	if err != nil || len(identity1) != 33 {
		t.Fatalf("remote identity was not pinned: %x, %v", identity1, err)
	}
	envelope, err := first.Encrypt(ctx, "peer-b", []byte("before restart"))
	if err != nil {
		t.Fatal(err)
	}
	if plain, err := peer.Decrypt(ctx, "peer-a", envelope); err != nil || string(plain) != "before restart" {
		t.Fatalf("initial decrypt: %q, %v", plain, err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}

	second, err := Open(ctx, db, masterKey)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	identity2, err := second.GetRemoteIdentity(ctx, "peer-b")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(identity1, identity2) {
		t.Fatal("remote identity changed after reopening the engine")
	}
	envelope, err = peer.Encrypt(ctx, "peer-a", []byte("after restart"))
	if err != nil {
		t.Fatal(err)
	}
	if plain, err := second.Decrypt(ctx, "peer-b", envelope); err != nil || string(plain) != "after restart" {
		t.Fatalf("decrypt after restart: %q, %v", plain, err)
	}
}

func TestOpenRejectsWrongMasterKey(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	correct := bytes.Repeat([]byte{0x11}, 32)
	wrong := bytes.Repeat([]byte{0x22}, 32)

	engine, err := Open(ctx, db, correct)
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.Close(); err != nil {
		t.Fatal(err)
	}

	if _, err := Open(ctx, db, wrong); err == nil {
		t.Fatal("Open succeeded with an incorrect master key")
	}
}

func TestMessagePersistenceRollsBackWithRatchetState(t *testing.T) {
	ctx := context.Background()
	senderDB, receiverDB := openTestDB(t), openTestDB(t)
	for _, database := range []*sql.DB{senderDB, receiverDB} {
		if _, err := database.Exec(`CREATE TABLE saved_messages (payload BLOB NOT NULL)`); err != nil {
			t.Fatal(err)
		}
	}
	sender, err := Open(ctx, senderDB, bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	receiver, err := Open(ctx, receiverDB, bytes.Repeat([]byte{2}, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.Close()
	bundle, err := receiver.Bundle(ctx, "sender")
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := decodeRatchetPreKeyBundle(bundle)
	if err != nil {
		t.Fatal(err)
	}
	if err := sender.Establish(ctx, "receiver", bundle); err != nil {
		t.Fatal(err)
	}
	address := protocol.NewSignalAddress("receiver", 1).String()
	before, found, err := sender.store.records.LoadSession(ctx, address)
	if err != nil || !found {
		t.Fatalf("load sender session: found=%v, error=%v", found, err)
	}
	save := func(tx *sql.Tx, payload []byte) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO saved_messages(payload) VALUES (?)`, payload)
		return err
	}
	saveFailure := errors.New("message save failed")
	failSave := func(tx *sql.Tx, payload []byte) error {
		if err := save(tx, payload); err != nil {
			return err
		}
		return saveFailure
	}
	assertSavedCount := func(database *sql.DB, want int) {
		t.Helper()
		var count int
		if err := database.QueryRow(`SELECT COUNT(*) FROM saved_messages`).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count != want {
			t.Fatalf("saved message count = %d, want %d", count, want)
		}
	}
	if result, err := sender.EncryptAndSave(ctx, "receiver", []byte("hello"), failSave); !errors.Is(err, saveFailure) || result != nil {
		t.Fatalf("failed encrypt/save returned %x, %v", result, err)
	}
	after, found, err := sender.store.records.LoadSession(ctx, address)
	if err != nil || !found || !bytes.Equal(before, after) {
		t.Fatalf("failed encrypt/save changed the persisted session: %v", err)
	}
	assertSavedCount(senderDB, 0)
	envelope, err := sender.EncryptAndSave(ctx, "receiver", []byte("hello"), save)
	if err != nil {
		t.Fatal(err)
	}
	assertSavedCount(senderDB, 1)
	if result, err := receiver.DecryptAndSave(ctx, "sender", envelope, failSave); !errors.Is(err, saveFailure) || result != nil {
		t.Fatalf("failed decrypt/save returned %x, %v", result, err)
	}
	assertSavedCount(receiverDB, 0)
	if receiver.HasSession("sender") {
		t.Fatal("failed decrypt/save persisted a session")
	}
	if pin, err := receiver.GetRemoteIdentity(ctx, "sender"); err != nil || len(pin) != 0 {
		t.Fatalf("failed decrypt/save persisted an identity: %x, %v", pin, err)
	}
	preKeyID := decoded.PreKeyID().Value
	if available, err := receiver.store.records.ContainsPreKey(ctx, preKeyID); err != nil || !available {
		t.Fatalf("failed decrypt/save consumed the OPK: %v", err)
	}
	if cached, err := receiver.Bundle(ctx, "sender"); err != nil || !bytes.Equal(cached, bundle) {
		t.Fatalf("failed decrypt/save changed the bundle: %v", err)
	}
	plain, err := receiver.DecryptAndSave(ctx, "sender", envelope, save)
	if err != nil || string(plain) != "hello" {
		t.Fatalf("retry decrypt/save: %q, %v", plain, err)
	}
	assertSavedCount(receiverDB, 1)
	if !receiver.HasSession("sender") {
		t.Fatal("successful decrypt/save did not persist a session")
	}
	if available, err := receiver.store.records.ContainsPreKey(ctx, preKeyID); err != nil || available {
		t.Fatalf("successful decrypt/save did not consume the OPK: %v", err)
	}
	if cached, err := receiver.store.records.LoadBundle(ctx, "sender"); err != nil || cached != nil {
		t.Fatalf("consumed OPK bundle is still cached: %v", err)
	}
}

func TestBundleReplenishmentRotationAndReset(t *testing.T) {
	ctx := context.Background()
	engine, err := NewEphemeral()
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	seen := make(map[uint32]bool)
	var firstBundle []byte
	for i := 0; i <= initialPreKeyCount; i++ {
		bundle, err := engine.Bundle(ctx, fmt.Sprintf("peer-%d", i))
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			firstBundle = bundle
		}
		decoded, err := decodeRatchetPreKeyBundle(bundle)
		if err != nil {
			t.Fatal(err)
		}
		id := decoded.PreKeyID().Value
		if seen[id] {
			t.Fatalf("OPK %d allocated to multiple peers", id)
		}
		seen[id] = true
	}
	if cached, err := engine.Bundle(ctx, "peer-0"); err != nil || !bytes.Equal(cached, firstBundle) {
		t.Fatalf("bundle cache changed: %v", err)
	}
	newID, err := engine.RotateSignedPreKey(ctx)
	if err != nil || newID != 2 {
		t.Fatalf("rotate signed prekey: id=%d, error=%v", newID, err)
	}
	if err := engine.PruneSignedPreKeysBefore(ctx, math.MaxInt64); err != nil {
		t.Fatal(err)
	}
	ids, err := engine.store.records.SignedPreKeyIDs(ctx)
	if err != nil || len(ids) != 1 || ids[0] != newID {
		t.Fatalf("signed prekeys after pruning: %v, %v", ids, err)
	}
	bundle, err := engine.Bundle(ctx, "peer-0")
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := decodeRatchetPreKeyBundle(bundle)
	if err != nil || decoded.SignedPreKeyID() != newID {
		t.Fatalf("bundle did not use the rotated key: %v", err)
	}
	peer, err := New()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	peerBundle, err := peer.Bundle(ctx, "local")
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.Establish(ctx, "peer-0", peerBundle); err != nil {
		t.Fatal(err)
	}
	if err := engine.ResetPeer(ctx, "peer-0", false); !errors.Is(err, ErrResetNotConfirmed) {
		t.Fatalf("unconfirmed reset: %v", err)
	}
	if !engine.HasSession("peer-0") {
		t.Fatal("unconfirmed reset removed the session")
	}
	if err := engine.ResetPeer(ctx, "peer-0", true); err != nil {
		t.Fatal(err)
	}
	if engine.HasSession("peer-0") {
		t.Fatal("confirmed reset kept the session")
	}
	if pin, err := engine.GetRemoteIdentity(ctx, "peer-0"); err != nil || len(pin) != 0 {
		t.Fatalf("confirmed reset kept the identity: %x, %v", pin, err)
	}
	if cached, err := engine.store.records.LoadBundle(ctx, "peer-0"); err != nil || cached != nil {
		t.Fatalf("confirmed reset kept the bundle: %v", err)
	}
}
