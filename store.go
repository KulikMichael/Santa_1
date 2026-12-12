package main

import (
	_ "modernc.org/sqlite"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

const (
	insertSQL = `
INSERT INTO trades (
	time, symbol, price, buy
) VALUES (
	?, ?, ?, ?
)
`



const schema = `
CREATE TABLE IF NOT EXISTS users (
	id TEXT PRIMARY KEY NOT NULL,
	login TEXT NOT NULL,
	password_hash BLOB NOT NULL,
);

CREATE TABLE IF NOT EXISTS rooms (
	id TEXT PRIMARY KEY NOT NULL,
	name TEXT NOT NULL,
	id_user_main TEXT NOT NULL REFERENCES users(id),
	drawn INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS userrooms (
	id INTEGER PRIMARY KEY,
	id_room TEXT NOT NULL REFERENCES rooms(id),
	id_user_client TEXT NOT NULL REFERENCES users(id),
	id_recipient TEXT REFERENCES users(id),

	UNIQUE (id_room, id_user_client)
);

CREATE TABLE IF NOT EXISTS ancets (
	id INTEGER PRIMARY KEY,
    id_room TEXT NOT NULL REFERENCES rooms(id),
    id_user TEXT NOT NULL REFERENCES users(id),
    name TEXT NOT NULL,
    text TEXT NOT NULL,

    UNIQUE (id_room, id_user)
);
`
type User struct {
    ID           string `json:"id"`
    Login        string `json:"login"`
    PasswordHash []byte `json:"-"`
}

type Room struct {
    ID      string `json:"id"`
    Name    string `json:"name"`
    OwnerID string `json:"id_user_main"`
    Drawn   bool   `json:"drawn"`
}

type UserRoom struct {
    ID          int64          `json:"id"`
    RoomID      string         `json:"id_room"`
    UserID      string         `json:"id_user_client"`
    RecipientID sql.NullString `json:"-"`
}

type Ancet struct {
    ID     int64  `json:"id"`
    RoomID string `json:"id_room"`
    UserID string `json:"id_user"`
    Name   string `json:"name"`
    Text   string `json:"text"`
}



const (
    insertUserSQL = `
        INSERT INTO users (id, login, password_hash)
        VALUES (?, ?, ?)
    `

    insertRoomSQL = `
        INSERT INTO rooms (id, name, id_user_main)
        VALUES (?, ?, ?)
    `

    insertUserRoomSQL = `
        INSERT INTO userrooms (id_room, id_user_client)
        VALUES (?, ?)
    `

    insertAncetSQL = `
        INSERT INTO ancets (id_room, id_user, name, text)
        VALUES (?, ?, ?, ?)
    `
)