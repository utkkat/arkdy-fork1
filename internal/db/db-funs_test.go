package db

import (
	"context"
	"database/sql"
	"errors"
	"testing"
)

func TestRatchetTransactionRollback(t *testing.T) {
	for _, mode := range []string{"error", "cancel", "panic"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			s, err := NewEphemeralRatchetStore(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			if err := s.SaveSession(ctx, "peer", []byte("before")); err != nil {
				t.Fatal(err)
			}
			failure := errors.New("save failed")
			var panicked any
			func() {
				defer func() { panicked = recover() }()
				err = s.WithTx(ctx, func(tx *sql.Tx) error {
					if err := s.SaveSession(ctx, "peer", []byte("after")); err != nil {
						return err
					}
					if _, err := tx.ExecContext(ctx, `INSERT INTO ratchet_identities(address, key_wrapped) VALUES (?, ?)`, "peer", []byte("pin")); err != nil {
						return err
					}
					switch mode {
					case "cancel":
						cancel()
						return nil
					case "panic":
						panic(failure)
					default:
						return failure
					}
				})
			}()
			switch mode {
			case "panic":
				if panicked != failure {
					t.Fatalf("panic = %v, want %v", panicked, failure)
				}
			case "cancel":
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("cancellation error = %v", err)
				}
			default:
				if !errors.Is(err, failure) {
					t.Fatalf("callback error = %v", err)
				}
			}
			ctx = context.Background()
			wrapped, found, err := s.LoadSession(ctx, "peer")
			if err != nil || !found || string(wrapped) != "before" {
				t.Fatalf("session after rollback: %q, found=%v, error=%v", wrapped, found, err)
			}
			if _, found, err := s.LoadIdentity(ctx, "peer"); err != nil || found {
				t.Fatalf("callback write survived rollback: found=%v, error=%v", found, err)
			}
			if err := s.WithTx(ctx, func(_ *sql.Tx) error {
				return s.SaveSession(ctx, "peer", []byte("retry"))
			}); err != nil {
				t.Fatalf("transaction after rollback: %v", err)
			}
			wrapped, found, err = s.LoadSession(ctx, "peer")
			if err != nil || !found || string(wrapped) != "retry" {
				t.Fatalf("committed retry: %q, found=%v, error=%v", wrapped, found, err)
			}
		})
	}
}

func TestRatchetStoreDatabaseOwnership(t *testing.T) {
	ctx := context.Background()
	database, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	borrowed, err := NewRatchetStore(ctx, database)
	if err != nil {
		t.Fatal(err)
	}
	if err := borrowed.Close(); err != nil {
		t.Fatal(err)
	}
	if err := database.PingContext(ctx); err != nil {
		t.Fatalf("store closed the caller's database: %v", err)
	}
	owned, err := NewEphemeralRatchetStore(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := owned.Close(); err != nil {
		t.Fatal(err)
	}
	if err := owned.db.PingContext(ctx); err == nil {
		t.Fatal("ephemeral database is still open")
	}
}
