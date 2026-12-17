package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

type Message struct {
	MsgID     string
	ChatID    string
	Seq       int64
	Status    string
	Sealed    []byte
	Direction string
}

type General struct {
	Username          string
	IKWrapped         []byte
	StoragePub        []byte
	StorageKeyWrapped []byte
	MyMailbox         string
	IntroQueueKeys    []byte
}

type Contact struct {
	ChatID        string
	Username      string
	IKPinned      []byte
	TheirMailbox  string
	TheirSendID   string
	MyRecvID      string
	MyKeyWrapped  []byte
	DirectAllowed bool
}

type RatchetState struct {
	ChatID             string
	StateWrapped       []byte
	SkippedKeysWrapped []byte
}

type Prekey struct {
	KeyID       int64
	Type        string
	PrivWrapped []byte
}

type OutboxMessage struct {
	MsgID     string
	ChatID    string
	Envelope  []byte
	Attempts  int
	NextRetry int64
}

func AddMessage(db *sql.DB, msg Message) error {
	_, err := db.Exec(`
		INSERT INTO msgs
		(msg_id, chat_id, seq, status, direction, sealed)
		VALUES (?, ?, ?, ?, ?, ?)
	`,
		msg.MsgID,
		msg.ChatID,
		msg.Seq,
		msg.Status,
		msg.Direction,
		msg.Sealed,
	)

	return err
}

func GetMessage(db *sql.DB, chatID, msgID string) (*Message, error) {
	var msg Message

	err := db.QueryRow(`
		SELECT msg_id, chat_id, seq, status, sealed
		FROM msgs
		WHERE chat_id = ? AND msg_id = ?
	`, chatID, msgID).Scan(
		&msg.MsgID,
		&msg.ChatID,
		&msg.Seq,
		&msg.Status,
		&msg.Sealed,
	)

	if err != nil {
		return nil, err
	}

	return &msg, nil
}

func GetChatMessages(
	db *sql.DB,
	chatID string,
	beforeSeq int64,
	limit int,
) ([]Message, error) {
	if limit <= 0 {
		limit = 50
	}

	var rows *sql.Rows
	var err error

	if beforeSeq > 0 {
		rows, err = db.Query(`
			SELECT msg_id, chat_id, seq, status, sealed
			FROM msgs
			WHERE chat_id = ? AND seq < ?
			ORDER BY seq DESC
			LIMIT ?
		`, chatID, beforeSeq, limit)
	} else {
		rows, err = db.Query(`
			SELECT msg_id, chat_id, seq, status, sealed
			FROM msgs
			WHERE chat_id = ?
			ORDER BY seq DESC
			LIMIT ?
		`, chatID, limit)
	}

	if err != nil {
		return nil, err
	}
	defer rows.Close()

	messages := make([]Message, 0)

	for rows.Next() {
		var msg Message

		if err := rows.Scan(
			&msg.MsgID,
			&msg.ChatID,
			&msg.Seq,
			&msg.Status,
			&msg.Sealed,
		); err != nil {
			return nil, err
		}

		messages = append(messages, msg)
	}

	if err := rows.Err(); err != nil {
		return nil, err
	}

	return messages, nil
}

func UpdateMessageStatus(
	db *sql.DB,
	chatID, msgID, status string,
) error {
	result, err := db.Exec(`
		UPDATE msgs
		SET status = ?
		WHERE chat_id = ? AND msg_id = ?
	`, status, chatID, msgID)

	if err != nil {
		return err
	}

	return checkAffected(result)
}

func UpdateMessageSealed(
	db *sql.DB,
	chatID, msgID string,
	sealed []byte,
) error {
	result, err := db.Exec(`
		UPDATE msgs
		SET sealed = ?
		WHERE chat_id = ? AND msg_id = ?
	`, sealed, chatID, msgID)

	if err != nil {
		return err
	}

	return checkAffected(result)
}

func DeleteMessage(db *sql.DB, chatID, msgID string) error {
	result, err := db.Exec(`
		DELETE FROM msgs
		WHERE chat_id = ? AND msg_id = ?
	`, chatID, msgID)

	if err != nil {
		return err
	}

	return checkAffected(result)
}

func SaveGeneral(db *sql.DB, data General) error {
	_, err := db.Exec(`
		INSERT INTO general (
			id, username, ik_wrapped, storage_pub,
			storage_key_wrapped, my_mailbox, intro_queue_keys
		)
		VALUES (1, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			username = excluded.username,
			ik_wrapped = excluded.ik_wrapped,
			storage_pub = excluded.storage_pub,
			storage_key_wrapped = excluded.storage_key_wrapped,
			my_mailbox = excluded.my_mailbox,
			intro_queue_keys = excluded.intro_queue_keys
	`,
		data.Username,
		data.IKWrapped,
		data.StoragePub,
		data.StorageKeyWrapped,
		data.MyMailbox,
		data.IntroQueueKeys,
	)

	return err
}

func GetGeneral(db *sql.DB) (*General, error) {
	var data General

	err := db.QueryRow(`
		SELECT username, ik_wrapped, storage_pub,
			   storage_key_wrapped, my_mailbox, intro_queue_keys
		FROM general
		WHERE id = 1
	`).Scan(
		&data.Username,
		&data.IKWrapped,
		&data.StoragePub,
		&data.StorageKeyWrapped,
		&data.MyMailbox,
		&data.IntroQueueKeys,
	)

	if err != nil {
		return nil, err
	}

	return &data, nil
}

func AddContact(db *sql.DB, contact Contact) error {
	_, err := db.Exec(`
		INSERT INTO contacts (
			chat_id, username, ik_pinned,
			their_mailbox, their_send_id,
			my_recv_id, my_key_wrapped, direct_allowed
		)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
	`,
		contact.ChatID,
		contact.Username,
		contact.IKPinned,
		contact.TheirMailbox,
		contact.TheirSendID,
		contact.MyRecvID,
		contact.MyKeyWrapped,
		contact.DirectAllowed,
	)

	return err
}

func GetContact(db *sql.DB, chatID string) (*Contact, error) {
	var contact Contact

	err := db.QueryRow(`
		SELECT chat_id, username, ik_pinned,
			   their_mailbox, their_send_id,
			   my_recv_id, my_key_wrapped, direct_allowed
		FROM contacts
		WHERE chat_id = ?
	`, chatID).Scan(
		&contact.ChatID,
		&contact.Username,
		&contact.IKPinned,
		&contact.TheirMailbox,
		&contact.TheirSendID,
		&contact.MyRecvID,
		&contact.MyKeyWrapped,
		&contact.DirectAllowed,
	)

	if err != nil {
		return nil, err
	}

	return &contact, nil
}

func GetAllContacts(db *sql.DB) ([]Contact, error) {
	rows, err := db.Query(`
		SELECT chat_id, username, ik_pinned,
			   their_mailbox, their_send_id,
			   my_recv_id, my_key_wrapped, direct_allowed
		FROM contacts
		ORDER BY username
	`)

	if err != nil {
		return nil, err
	}
	defer rows.Close()

	contacts := make([]Contact, 0)

	for rows.Next() {
		var c Contact

		if err := rows.Scan(
			&c.ChatID,
			&c.Username,
			&c.IKPinned,
			&c.TheirMailbox,
			&c.TheirSendID,
			&c.MyRecvID,
			&c.MyKeyWrapped,
			&c.DirectAllowed,
		); err != nil {
			return nil, err
		}

		contacts = append(contacts, c)
	}

	return contacts, rows.Err()
}

func UpdateContact(db *sql.DB, contact Contact) error {
	result, err := db.Exec(`
		UPDATE contacts SET
			username = ?,
			ik_pinned = ?,
			their_mailbox = ?,
			their_send_id = ?,
			my_recv_id = ?,
			my_key_wrapped = ?,
			direct_allowed = ?
		WHERE chat_id = ?
	`,
		contact.Username,
		contact.IKPinned,
		contact.TheirMailbox,
		contact.TheirSendID,
		contact.MyRecvID,
		contact.MyKeyWrapped,
		contact.DirectAllowed,
		contact.ChatID,
	)

	if err != nil {
		return err
	}

	return checkAffected(result)
}

func DeleteContact(db *sql.DB, chatID string) error {
	result, err := db.Exec(`
		DELETE FROM contacts WHERE chat_id = ?
	`, chatID)

	if err != nil {
		return err
	}

	return checkAffected(result)
}

func SaveRatchet(db *sql.DB, state RatchetState) error {
	_, err := db.Exec(`
		INSERT INTO ratchet (
			chat_id, state_wrapped, skipped_keys_wrapped
		)
		VALUES (?, ?, ?)
		ON CONFLICT(chat_id) DO UPDATE SET
			state_wrapped = excluded.state_wrapped,
			skipped_keys_wrapped = excluded.skipped_keys_wrapped
	`,
		state.ChatID,
		state.StateWrapped,
		state.SkippedKeysWrapped,
	)

	return err
}

func GetRatchet(db *sql.DB, chatID string) (*RatchetState, error) {
	var state RatchetState

	err := db.QueryRow(`
		SELECT chat_id, state_wrapped, skipped_keys_wrapped
		FROM ratchet
		WHERE chat_id = ?
	`, chatID).Scan(
		&state.ChatID,
		&state.StateWrapped,
		&state.SkippedKeysWrapped,
	)

	if err != nil {
		return nil, err
	}

	return &state, nil
}

func DeleteRatchet(db *sql.DB, chatID string) error {
	result, err := db.Exec(`
		DELETE FROM ratchet WHERE chat_id = ?
	`, chatID)

	if err != nil {
		return err
	}

	return checkAffected(result)
}

func AddPrekey(db *sql.DB, key Prekey) error {
	if key.Type != "SPK" && key.Type != "OPK" {
		return errors.New("invalid prekey type")
	}

	_, err := db.Exec(`
		INSERT INTO prekeys (key_id, type, priv_wrapped)
		VALUES (?, ?, ?)
	`,
		key.KeyID,
		key.Type,
		key.PrivWrapped,
	)

	return err
}

func GetPrekey(db *sql.DB, keyID int64) (*Prekey, error) {
	var key Prekey

	err := db.QueryRow(`
		SELECT key_id, type, priv_wrapped
		FROM prekeys
		WHERE key_id = ?
	`, keyID).Scan(
		&key.KeyID,
		&key.Type,
		&key.PrivWrapped,
	)

	if err != nil {
		return nil, err
	}

	return &key, nil
}

func GetPrekeysByType(db *sql.DB, keyType string) ([]Prekey, error) {
	rows, err := db.Query(`
		SELECT key_id, type, priv_wrapped
		FROM prekeys
		WHERE type = ?
		ORDER BY key_id
	`, keyType)

	if err != nil {
		return nil, err
	}
	defer rows.Close()

	keys := make([]Prekey, 0)

	for rows.Next() {
		var key Prekey

		if err := rows.Scan(
			&key.KeyID,
			&key.Type,
			&key.PrivWrapped,
		); err != nil {
			return nil, err
		}

		keys = append(keys, key)
	}

	return keys, rows.Err()
}

func DeletePrekey(db *sql.DB, keyID int64) error {
	result, err := db.Exec(`
		DELETE FROM prekeys WHERE key_id = ?
	`, keyID)

	if err != nil {
		return err
	}

	return checkAffected(result)
}

func AddOutboxMessage(db *sql.DB, msg OutboxMessage) error {
	_, err := db.Exec(`
		INSERT INTO outbox (
			msg_id, chat_id, envelope, attempts, next_retry
		)
		VALUES (?, ?, ?, ?, ?)
	`,
		msg.MsgID,
		msg.ChatID,
		msg.Envelope,
		msg.Attempts,
		msg.NextRetry,
	)

	return err
}

func GetOutboxMessage(db *sql.DB, msgID string) (*OutboxMessage, error) {
	var msg OutboxMessage

	err := db.QueryRow(`
		SELECT msg_id, chat_id, envelope, attempts, next_retry
		FROM outbox
		WHERE msg_id = ?
	`, msgID).Scan(
		&msg.MsgID,
		&msg.ChatID,
		&msg.Envelope,
		&msg.Attempts,
		&msg.NextRetry,
	)

	if err != nil {
		return nil, err
	}

	return &msg, nil
}

func GetPendingOutbox(db *sql.DB, currentTime int64) ([]OutboxMessage, error) {
	rows, err := db.Query(`
		SELECT msg_id, chat_id, envelope, attempts, next_retry
		FROM outbox
		WHERE next_retry <= ?
		ORDER BY next_retry ASC
	`, currentTime)

	if err != nil {
		return nil, err
	}
	defer rows.Close()

	messages := make([]OutboxMessage, 0)

	for rows.Next() {
		var msg OutboxMessage

		if err := rows.Scan(
			&msg.MsgID,
			&msg.ChatID,
			&msg.Envelope,
			&msg.Attempts,
			&msg.NextRetry,
		); err != nil {
			return nil, err
		}

		messages = append(messages, msg)
	}

	return messages, rows.Err()
}

func UpdateOutboxRetry(
	db *sql.DB,
	msgID string,
	attempts int,
	nextRetry int64,
) error {
	result, err := db.Exec(`
		UPDATE outbox
		SET attempts = ?, next_retry = ?
		WHERE msg_id = ?
	`, attempts, nextRetry, msgID)

	if err != nil {
		return err
	}

	return checkAffected(result)
}

func DeleteOutboxMessage(db *sql.DB, msgID string) error {
	result, err := db.Exec(`
		DELETE FROM outbox WHERE msg_id = ?
	`, msgID)

	if err != nil {
		return err
	}

	return checkAffected(result)
}

func checkAffected(result sql.Result) error {
	affected, err := result.RowsAffected()
	if err != nil {
		return err
	}

	if affected == 0 {
		return sql.ErrNoRows
	}

	return nil
}

func GetNextSeq(db *sql.DB, chatID string) (int64, error) {
	var seq int64

	err := db.QueryRow(`
        SELECT COALESCE(MAX(seq), 0) + 1
        FROM msgs
        WHERE chat_id = ?
    `, chatID).Scan(&seq)

	return seq, err
}

// RatchetStore persists opaque, encrypted ratchet records. Cryptography and
// libsignal serialization belong to ratchet. The caller must serialize access
// to this store, including the entire WithTx callback.
type RatchetStore struct {
	db    *sql.DB
	tx    *sql.Tx
	owned bool
}

type ratchetExecutor interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

type RatchetLocalIdentity struct {
	Registration    int64
	IdentityWrapped []byte
}

type RatchetBundle struct {
	PreKeyID       uint32
	SignedPreKeyID uint32
	Data           []byte
}

// NewRatchetStore initializes the schema without taking ownership of database.
func NewRatchetStore(ctx context.Context, database *sql.DB) (*RatchetStore, error) {
	if database == nil {
		return nil, errors.New("ratchet database is nil")
	}
	s := &RatchetStore{db: database}
	if err := s.createSchema(ctx); err != nil {
		return nil, fmt.Errorf("create ratchet schema: %w", err)
	}
	return s, nil
}

// NewEphemeralRatchetStore creates an owned, in-memory database for experiments
// and tests. Close releases its connection and all stored records.
func NewEphemeralRatchetStore(ctx context.Context) (*RatchetStore, error) {
	database, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		return nil, err
	}
	database.SetMaxOpenConns(1)
	s, err := NewRatchetStore(ctx, database)
	if err != nil {
		_ = database.Close()
		return nil, err
	}
	s.owned = true
	return s, nil
}

// Close closes only databases created by NewEphemeralRatchetStore.
func (s *RatchetStore) Close() error {
	if s.owned {
		return s.db.Close()
	}
	return nil
}

func (s *RatchetStore) executor() ratchetExecutor {
	if s.tx != nil {
		return s.tx
	}
	return s.db
}

// WithTx routes every store operation and the callback's writes through the
// same transaction. An error, cancellation or panic rolls back all writes.
// The callback must not commit or roll back tx itself.
func (s *RatchetStore) WithTx(ctx context.Context, fn func(*sql.Tx) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.tx != nil {
		return errors.New("ratchet transaction is already active")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin ratchet transaction: %w", err)
	}
	s.tx = tx
	defer func() {
		s.tx = nil
		_ = tx.Rollback()
	}()
	if err := fn(tx); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit ratchet transaction: %w", err)
	}
	return nil
}

func (s *RatchetStore) createSchema(ctx context.Context) error {
	statements := []string{
		`CREATE TABLE IF NOT EXISTS ratchet_meta (
			id INTEGER PRIMARY KEY CHECK(id = 1),
			registration INTEGER NOT NULL,
			identity_wrapped BLOB NOT NULL,
			next_prekey_id INTEGER NOT NULL,
			next_signed_prekey_id INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS ratchet_sessions (
			address TEXT PRIMARY KEY,
			record_wrapped BLOB NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS ratchet_identities (
			address TEXT PRIMARY KEY,
			key_wrapped BLOB NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS ratchet_prekeys (
			key_id INTEGER PRIMARY KEY,
			record_wrapped BLOB NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS ratchet_signed_prekeys (
			key_id INTEGER PRIMARY KEY,
			record_wrapped BLOB NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS ratchet_bundles (
			remote TEXT PRIMARY KEY,
			opk_id INTEGER NOT NULL UNIQUE,
			spk_id INTEGER NOT NULL,
			data BLOB NOT NULL
		)`,
	}
	for _, statement := range statements {
		if _, err := s.db.ExecContext(ctx, statement); err != nil {
			return err
		}
	}
	return nil
}

// LoadLocalIdentity returns nil when no local identity has been stored yet.
func (s *RatchetStore) LoadLocalIdentity(ctx context.Context) (*RatchetLocalIdentity, error) {
	var local RatchetLocalIdentity
	err := s.executor().QueryRowContext(ctx, `SELECT registration, identity_wrapped FROM ratchet_meta WHERE id = 1`).Scan(&local.Registration, &local.IdentityWrapped)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &local, nil
}

func (s *RatchetStore) SaveLocalIdentity(ctx context.Context, registration uint32, wrapped []byte, nextPreKeyID, nextSignedPreKeyID uint64) error {
	_, err := s.executor().ExecContext(ctx, `INSERT INTO ratchet_meta
		(id, registration, identity_wrapped, next_prekey_id, next_signed_prekey_id)
		VALUES (1, ?, ?, ?, ?)`, registration, wrapped, nextPreKeyID, nextSignedPreKeyID)
	return err
}

func (s *RatchetStore) CountRecords(ctx context.Context) (int, error) {
	var count int
	err := s.executor().QueryRowContext(ctx, `SELECT
		(SELECT COUNT(*) FROM ratchet_sessions) +
		(SELECT COUNT(*) FROM ratchet_identities) +
		(SELECT COUNT(*) FROM ratchet_prekeys) +
		(SELECT COUNT(*) FROM ratchet_signed_prekeys)`).Scan(&count)
	return count, err
}

func (s *RatchetStore) CountSignedPreKeys(ctx context.Context) (int, error) {
	var count int
	err := s.executor().QueryRowContext(ctx, `SELECT COUNT(*) FROM ratchet_signed_prekeys`).Scan(&count)
	return count, err
}

func (s *RatchetStore) SaveIdentity(ctx context.Context, address string, wrapped []byte) error {
	_, err := s.executor().ExecContext(ctx, `INSERT INTO ratchet_identities(address, key_wrapped)
		VALUES (?, ?) ON CONFLICT(address) DO UPDATE SET key_wrapped = excluded.key_wrapped`, address, wrapped)
	return err
}

func (s *RatchetStore) LoadIdentity(ctx context.Context, address string) ([]byte, bool, error) {
	return s.loadOptionalRecord(ctx, `SELECT key_wrapped FROM ratchet_identities WHERE address = ?`, address)
}

func (s *RatchetStore) DeleteIdentity(ctx context.Context, address string) error {
	_, err := s.executor().ExecContext(ctx, `DELETE FROM ratchet_identities WHERE address = ?`, address)
	return err
}

func (s *RatchetStore) LoadSession(ctx context.Context, address string) ([]byte, bool, error) {
	return s.loadOptionalRecord(ctx, `SELECT record_wrapped FROM ratchet_sessions WHERE address = ?`, address)
}

func (s *RatchetStore) SaveSession(ctx context.Context, address string, wrapped []byte) error {
	_, err := s.executor().ExecContext(ctx, `INSERT INTO ratchet_sessions(address, record_wrapped)
		VALUES (?, ?) ON CONFLICT(address) DO UPDATE SET record_wrapped = excluded.record_wrapped`, address, wrapped)
	return err
}

func (s *RatchetStore) ContainsSession(ctx context.Context, address string) (bool, error) {
	return s.containsRecord(ctx, `SELECT 1 FROM ratchet_sessions WHERE address = ?`, address)
}

func (s *RatchetStore) DeleteSession(ctx context.Context, address string) error {
	_, err := s.executor().ExecContext(ctx, `DELETE FROM ratchet_sessions WHERE address = ?`, address)
	return err
}

func (s *RatchetStore) DeleteAllSessions(ctx context.Context) error {
	_, err := s.executor().ExecContext(ctx, `DELETE FROM ratchet_sessions`)
	return err
}

func (s *RatchetStore) LoadPreKey(ctx context.Context, id uint32) ([]byte, error) {
	var wrapped []byte
	err := s.executor().QueryRowContext(ctx, `SELECT record_wrapped FROM ratchet_prekeys WHERE key_id = ?`, id).Scan(&wrapped)
	return wrapped, err
}

func (s *RatchetStore) SavePreKey(ctx context.Context, id uint32, wrapped []byte) error {
	_, err := s.executor().ExecContext(ctx, `INSERT INTO ratchet_prekeys(key_id, record_wrapped)
		VALUES (?, ?) ON CONFLICT(key_id) DO UPDATE SET record_wrapped = excluded.record_wrapped`, id, wrapped)
	return err
}

func (s *RatchetStore) ContainsPreKey(ctx context.Context, id uint32) (bool, error) {
	return s.containsRecord(ctx, `SELECT 1 FROM ratchet_prekeys WHERE key_id = ?`, id)
}

func (s *RatchetStore) RemovePreKey(ctx context.Context, id uint32) error {
	if _, err := s.executor().ExecContext(ctx, `DELETE FROM ratchet_prekeys WHERE key_id = ?`, id); err != nil {
		return err
	}
	_, err := s.executor().ExecContext(ctx, `DELETE FROM ratchet_bundles WHERE opk_id = ?`, id)
	return err
}

func (s *RatchetStore) LoadSignedPreKey(ctx context.Context, id uint32) ([]byte, error) {
	var wrapped []byte
	err := s.executor().QueryRowContext(ctx, `SELECT record_wrapped FROM ratchet_signed_prekeys WHERE key_id = ?`, id).Scan(&wrapped)
	return wrapped, err
}

func (s *RatchetStore) SignedPreKeyIDs(ctx context.Context) ([]uint32, error) {
	rows, err := s.executor().QueryContext(ctx, `SELECT key_id FROM ratchet_signed_prekeys ORDER BY key_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []uint32
	for rows.Next() {
		var id uint32
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return ids, rows.Close()
}

func (s *RatchetStore) SaveSignedPreKey(ctx context.Context, id uint32, wrapped []byte) error {
	_, err := s.executor().ExecContext(ctx, `INSERT INTO ratchet_signed_prekeys(key_id, record_wrapped)
		VALUES (?, ?) ON CONFLICT(key_id) DO UPDATE SET record_wrapped = excluded.record_wrapped`, id, wrapped)
	return err
}

func (s *RatchetStore) ContainsSignedPreKey(ctx context.Context, id uint32) (bool, error) {
	return s.containsRecord(ctx, `SELECT 1 FROM ratchet_signed_prekeys WHERE key_id = ?`, id)
}

func (s *RatchetStore) RemoveSignedPreKey(ctx context.Context, id uint32) error {
	_, err := s.executor().ExecContext(ctx, `DELETE FROM ratchet_signed_prekeys WHERE key_id = ?`, id)
	return err
}

func (s *RatchetStore) LoadBundle(ctx context.Context, remote string) (*RatchetBundle, error) {
	var bundle RatchetBundle
	err := s.executor().QueryRowContext(ctx, `SELECT opk_id, spk_id, data FROM ratchet_bundles WHERE remote = ?`, remote).Scan(&bundle.PreKeyID, &bundle.SignedPreKeyID, &bundle.Data)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &bundle, nil
}

func (s *RatchetStore) SaveBundle(ctx context.Context, remote string, bundle RatchetBundle) error {
	_, err := s.executor().ExecContext(ctx, `INSERT INTO ratchet_bundles(remote, opk_id, spk_id, data) VALUES (?, ?, ?, ?)`, remote, bundle.PreKeyID, bundle.SignedPreKeyID, bundle.Data)
	return err
}

func (s *RatchetStore) DeleteBundle(ctx context.Context, remote string) error {
	_, err := s.executor().ExecContext(ctx, `DELETE FROM ratchet_bundles WHERE remote = ?`, remote)
	return err
}

func (s *RatchetStore) DeleteBundlesForSignedPreKey(ctx context.Context, id uint32) error {
	_, err := s.executor().ExecContext(ctx, `DELETE FROM ratchet_bundles WHERE spk_id = ?`, id)
	return err
}

func (s *RatchetStore) AvailablePreKeyID(ctx context.Context) (uint32, error) {
	var id uint32
	err := s.executor().QueryRowContext(ctx, `SELECT p.key_id FROM ratchet_prekeys p
		LEFT JOIN ratchet_bundles b ON b.opk_id = p.key_id
		WHERE b.opk_id IS NULL ORDER BY p.key_id LIMIT 1`).Scan(&id)
	return id, err
}

func (s *RatchetStore) CountAvailablePreKeys(ctx context.Context) (int, error) {
	var count int
	err := s.executor().QueryRowContext(ctx, `SELECT COUNT(*) FROM ratchet_prekeys p
		LEFT JOIN ratchet_bundles b ON b.opk_id = p.key_id WHERE b.opk_id IS NULL`).Scan(&count)
	return count, err
}

func (s *RatchetStore) NextPreKeyID(ctx context.Context) (uint32, error) {
	var id uint32
	err := s.executor().QueryRowContext(ctx, `SELECT next_prekey_id FROM ratchet_meta WHERE id = 1`).Scan(&id)
	return id, err
}

func (s *RatchetStore) SetNextPreKeyID(ctx context.Context, id uint64) error {
	_, err := s.executor().ExecContext(ctx, `UPDATE ratchet_meta SET next_prekey_id = ? WHERE id = 1`, id)
	return err
}

func (s *RatchetStore) LatestSignedPreKeyID(ctx context.Context) (uint32, error) {
	var id uint32
	err := s.executor().QueryRowContext(ctx, `SELECT COALESCE(MAX(key_id), 0) FROM ratchet_signed_prekeys`).Scan(&id)
	return id, err
}

func (s *RatchetStore) NextSignedPreKeyID(ctx context.Context) (uint32, error) {
	var id uint32
	err := s.executor().QueryRowContext(ctx, `SELECT next_signed_prekey_id FROM ratchet_meta WHERE id = 1`).Scan(&id)
	return id, err
}

func (s *RatchetStore) SetNextSignedPreKeyID(ctx context.Context, id uint64) error {
	_, err := s.executor().ExecContext(ctx, `UPDATE ratchet_meta SET next_signed_prekey_id = ? WHERE id = 1`, id)
	return err
}

func (s *RatchetStore) loadOptionalRecord(ctx context.Context, query string, args ...any) ([]byte, bool, error) {
	var wrapped []byte
	err := s.executor().QueryRowContext(ctx, query, args...).Scan(&wrapped)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	return wrapped, err == nil, err
}

func (s *RatchetStore) containsRecord(ctx context.Context, query string, args ...any) (bool, error) {
	var one int
	err := s.executor().QueryRowContext(ctx, query, args...).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}
