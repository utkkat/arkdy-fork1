# Ratchet storage

`internal/db/db-funs.go` owns all database operations through `db.RatchetStore`:
schema creation, connections, transactions, metadata, encrypted records and
bundle caching. `internal/ratchet` generates keys, encrypts/decrypts records and
adapts them to libsignal. It does not execute SQL or manage SQL transactions.
The existing `*sql.DB` constructor argument and `*sql.Tx` save callbacks remain
available for compatibility and atomic message persistence.

`internal/ratchet.Open` is the production constructor. It requires the already
unlocked 32-byte vault master key and a persistent SQLite handle:

```go
ratchetDB, err := db.CreateRatchetDB()
if err != nil {
    return err
}
engine, err := ratchet.Open(ctx, ratchetDB, masterKey)
if err != nil {
    ratchetDB.Close()
    return err
}
defer ratchetDB.Close()
defer engine.Close()
```

`New()` and `NewEphemeral()` are ephemeral constructors for tests and experiments.
They generate a temporary storage key and lose all state when closed.

`Engine` is a compatibility alias for `RatchetEngine`; both constructors use the
same implementation. Closing an engine closes only a database created internally
by the ephemeral constructor. A database passed to `Open` remains caller-owned.

The engine stores its identity private key, sessions, remote identity pins,
OPKs and SPKs encrypted with AES-256-GCM using the vault master key. Associated
data binds each ciphertext to its record type and ID. Session updates, identity
updates and OPK consumption are performed inside one SQLite transaction.

## Atomic message persistence

Use `EncryptAndSave` for an outbox write and `DecryptAndSave` for an incoming
message write. The callback must use the supplied `*sql.Tx`, and the message
or outbox table must live in the **same SQLite database** passed to `ratchet.Open`.
The current project creates `localdb_msgs.db`, `localdb_ratchet.db` and
`localdb_outbox.db` separately; writes across those separate files are not
atomic. To get the atomic guarantee, put the relevant message/outbox tables in
the same database file/handle as the Ratchet state (or consolidate the local
storage schema before wiring these callbacks into the client).

## Identity verification and reset

`Establish` enforces trust-on-first-use and rejects a changed pinned identity.
For an identity verified out of band, call `EstablishVerified` with the exact
serialized 33-byte identity key. `ResetPeer` requires `confirmed=true`; the UI
should only pass this after the user explicitly confirms that the peer's
identity/session is being reset.

## Prekeys

Bundles are persisted per remote and reuse their OPK only while that OPK remains
available. OPKs are replenished automatically when fewer than 20 unallocated
keys remain. `RotateSignedPreKey` creates a new SPK while retaining previous
SPKs. `PruneSignedPreKeysBefore` is intentionally explicit: call it only after
the publication/handshake retention window has elapsed, using the timestamp
unit returned by libsignal's `SignedPreKey.Timestamp`.
