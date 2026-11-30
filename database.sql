PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS users(
    user_id INTEGER PRIMARY KEY AUTOINCREMENT,
    first_name TEXT NOT NULL,
    last_name TEXT NOT NULL,
    username TEXT NOT NULL UNIQUE,
    kdf_salt BLOB NOT NULL CHECK(length(kdf_salt) = 16),
    password_verifier BLOB NOT NULL CHECK(length(password_verifier) = 32),
    wrapped_dek BLOB NOT NULL CHECK(length(wrapped_dek) = 32),
    wrap_nonce BLOB NOT NULL CHECK(length(wrap_nonce) = 12),
    wrap_tag BLOB NOT NULL CHECK(length(wrap_tag) = 16)
);

CREATE TABLE IF NOT EXISTS accounts(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    ciphertext BLOB NOT NULL,
    nonce BLOB NOT NULL CHECK(length(nonce) = 12),
    auth_tag BLOB NOT NULL CHECK(length(auth_tag) = 16),
    FOREIGN KEY(user_id) REFERENCES users(user_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_accounts_user_id ON accounts(user_id);
