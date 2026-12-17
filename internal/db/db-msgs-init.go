package db

import (
    "database/sql"
    _ "modernc.org/sqlite"
)

func CreateMsgsDB() (*sql.DB, error) {
    db, err := sql.Open("sqlite", "localdb_msgs.db")
    if err != nil {
        return nil, err
    }

    _, err = db.Exec(`
        CREATE TABLE IF NOT EXISTS msgs (
            msg_id TEXT NOT NULL,
            chat_id TEXT NOT NULL,

            seq INTEGER NOT NULL,

            status TEXT NOT NULL,
            direction TEXT NOT NULL,

            enc BLOB NOT NULL,
            sealed BLOB NOT NULL,

            UNIQUE(chat_id, msg_id),
            UNIQUE(chat_id, seq)
        );
    `)

    if err != nil {
        db.Close()
        return nil, err
    }

    return db, nil
}