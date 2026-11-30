#include <openssl/evp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "application.h"
#include "database.h"

static int statement_has_schema(sqlite3 *db, const char *sql)
{
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db, sql, -1, &stmt, NULL);
    sqlite3_finalize(stmt);
    return rc == SQLITE_OK ? 0 : -1;
}

int initialize_database(sqlite3 *db)
{
    static const char schema[] =
        "CREATE TABLE IF NOT EXISTS users("
        "user_id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "first_name TEXT NOT NULL,"
        "last_name TEXT NOT NULL,"
        "username TEXT NOT NULL UNIQUE,"
        "kdf_salt BLOB NOT NULL CHECK(length(kdf_salt) = 16),"
        "password_verifier BLOB NOT NULL CHECK(length(password_verifier) = 32),"
        "wrapped_dek BLOB NOT NULL CHECK(length(wrapped_dek) = 32),"
        "wrap_nonce BLOB NOT NULL CHECK(length(wrap_nonce) = 12),"
        "wrap_tag BLOB NOT NULL CHECK(length(wrap_tag) = 16)"
        ");"
        "CREATE TABLE IF NOT EXISTS accounts("
        "id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "user_id INTEGER NOT NULL,"
        "ciphertext BLOB NOT NULL,"
        "nonce BLOB NOT NULL CHECK(length(nonce) = 12),"
        "auth_tag BLOB NOT NULL CHECK(length(auth_tag) = 16),"
        "FOREIGN KEY(user_id) REFERENCES users(user_id)"
        ");";
    char *error_message = NULL;

    if (sqlite3_exec(db, schema, NULL, NULL, &error_message) != SQLITE_OK)
    {
        fprintf(stderr, "Failed to initialize database: %s\n",
                error_message != NULL ? error_message : sqlite3_errmsg(db));
        sqlite3_free(error_message);
        return -1;
    }

    if (statement_has_schema(db, "SELECT kdf_salt, password_verifier, wrapped_dek, wrap_nonce, wrap_tag FROM users LIMIT 0") != 0 ||
        statement_has_schema(db, "SELECT ciphertext, nonce, auth_tag FROM accounts LIMIT 0") != 0)
    {
        fprintf(stderr,
                "Database schema is incompatible with encrypted storage; automatic migration is not supported.\n"
                "Use a fresh database only if the existing data is disposable.\n");
        return -1;
    }

    return 0;
}

int delete_account_by_id(sqlite3 *db, int64_t id, const VaultSession *session)
{
    sqlite3_stmt *stmt = NULL;

    if (db == NULL || session == NULL || !session->unlocked)
    {
        fprintf(stderr, "Cannot delete account: database unavailable or vault locked.\n");
        return -1;
    }

    int rc = sqlite3_prepare_v2(db,
        "DELETE FROM accounts WHERE user_id = ? AND id = ?", -1, &stmt, NULL);
    if (rc != SQLITE_OK)
    {
        fprintf(stderr, "Failed to prepare account deletion: %s\n", sqlite3_errmsg(db));
        goto cleanup;
    }

    rc = sqlite3_bind_int64(stmt, 1, session->user_id);
    if (rc != SQLITE_OK)
    {
        fprintf(stderr, "Failed to bind account owner: %s\n", sqlite3_errmsg(db));
        goto cleanup;
    }

    rc = sqlite3_bind_int64(stmt, 2, id);
    if (rc != SQLITE_OK)
    {
        fprintf(stderr, "Failed to bind account id: %s\n", sqlite3_errmsg(db));
        goto cleanup;
    }

    rc = sqlite3_step(stmt);
    if (rc != SQLITE_DONE)
    {
        fprintf(stderr, "Failed to delete account: %s\n", sqlite3_errmsg(db));
        goto cleanup;
    }

    sqlite3_finalize(stmt);
    return 0;

cleanup:
    sqlite3_finalize(stmt);
    return -1;
}

static int read_encrypted_account(sqlite3_stmt *stmt, const VaultSession *session, Account *account)
{
    const unsigned char *ciphertext = sqlite3_column_blob(stmt, 2);
    int ciphertext_length = sqlite3_column_bytes(stmt, 2);
    const unsigned char *nonce = sqlite3_column_blob(stmt, 3);
    int nonce_length = sqlite3_column_bytes(stmt, 3);
    const unsigned char *tag = sqlite3_column_blob(stmt, 4);
    int tag_length = sqlite3_column_bytes(stmt, 4);

    account->id = sqlite3_column_int64(stmt, 0);
    account->user_id = sqlite3_column_int64(stmt, 1);

    if (ciphertext == NULL || ciphertext_length <= 0 || nonce == NULL || tag == NULL)
        return -1;

    return decrypt_account(session, account->user_id, account->id,
                           ciphertext, (size_t)ciphertext_length,
                           nonce, (size_t)nonce_length, tag, (size_t)tag_length,
                           &account->site, &account->username, &account->password);
}

Account *get_account_by_id(sqlite3 *db, int64_t id, const VaultSession *session)
{
    sqlite3_stmt *stmt = NULL;
    Account *account = calloc(1, sizeof(*account));

    if (account == NULL || session == NULL || !session->unlocked)
    {
        free(account);
        return NULL;
    }

    if (sqlite3_prepare_v2(db,
            "SELECT id, user_id, ciphertext, nonce, auth_tag FROM accounts WHERE id = ? AND user_id = ?",
            -1, &stmt, NULL) != SQLITE_OK)
    {
        fprintf(stderr, "Failed to prepare account lookup: %s\n", sqlite3_errmsg(db));
        sqlite3_finalize(stmt);
        free(account);
        return NULL;
    }

    if (sqlite3_bind_int64(stmt, 1, id) != SQLITE_OK ||
        sqlite3_bind_int64(stmt, 2, session->user_id) != SQLITE_OK)
    {
        fprintf(stderr, "Failed to bind account lookup: %s\n", sqlite3_errmsg(db));
        sqlite3_finalize(stmt);
        free(account);
        return NULL;
    }

    int rc = sqlite3_step(stmt);
    if (rc != SQLITE_ROW)
    {
        if (rc == SQLITE_DONE)
            fprintf(stderr, "\n\t\tAccount with Id = %lld hasn't been found.\n", (long long)id);
        else
            fprintf(stderr, "Failed to read account: %s\n", sqlite3_errmsg(db));
        sqlite3_finalize(stmt);
        free(account);
        return NULL;
    }

    if (read_encrypted_account(stmt, session, account) != 0)
    {
        fprintf(stderr, "Account data failed authentication or decryption.\n");
        sqlite3_finalize(stmt);
        clear_account(account);
        free(account);
        return NULL;
    }

    sqlite3_finalize(stmt);
    return account;
}

Account *get_all_accounts(sqlite3 *db, int *size, const VaultSession *session)
{
    sqlite3_stmt *stmt = NULL;
    Account *accounts = NULL;
    int count = 0;
    int capacity = 0;

    *size = 0;
    if (session == NULL || !session->unlocked)
        return NULL;
    if (sqlite3_prepare_v2(db,
            "SELECT id, user_id, ciphertext, nonce, auth_tag FROM accounts WHERE user_id = ? ORDER BY id",
            -1, &stmt, NULL) != SQLITE_OK ||
        sqlite3_bind_int64(stmt, 1, session->user_id) != SQLITE_OK)
    {
        fprintf(stderr, "Failed to prepare account listing: %s\n", sqlite3_errmsg(db));
        sqlite3_finalize(stmt);
        return NULL;
    }

    int rc;
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW)
    {
        if (count == capacity)
        {
            int new_capacity = capacity == 0 ? 4 : capacity * 2;
            Account *new_accounts = realloc(accounts, sizeof(*accounts) * (size_t)new_capacity);
            if (new_accounts == NULL)
            {
                fprintf(stderr, "Failed to allocate account list.\n");
                rc = SQLITE_NOMEM;
                break;
            }
            accounts = new_accounts;
            memset(accounts + capacity, 0, sizeof(*accounts) * (size_t)(new_capacity - capacity));
            capacity = new_capacity;
        }

        if (read_encrypted_account(stmt, session, &accounts[count]) != 0)
        {
            fprintf(stderr, "Account data failed authentication or decryption.\n");
            rc = SQLITE_ERROR;
            break;
        }
        count++;
    }

    if (rc != SQLITE_DONE)
    {
        if (rc != SQLITE_NOMEM && rc != SQLITE_ERROR)
            fprintf(stderr, "Failed to read account list: %s\n", sqlite3_errmsg(db));
        for (int i = 0; i < count; i++)
            clear_account(&accounts[i]);
        if (count < capacity)
            clear_account(&accounts[count]);
        free(accounts);
        sqlite3_finalize(stmt);
        return NULL;
    }

    sqlite3_finalize(stmt);
    if (count == 0)
    {
        free(accounts);
        fprintf(stderr, "\n\tNo accounts have been found.\n");
        return NULL;
    }

    *size = count;
    return accounts;
}

int get_user_vault(sqlite3 *db, const char *username, int64_t *user_id, VaultRecord *record)
{
    static const char *sql =
        "SELECT user_id, kdf_salt, password_verifier, wrapped_dek, wrap_nonce, wrap_tag "
        "FROM users WHERE username = ?";
    const int expected_lengths[] = {
        VAULT_SALT_LENGTH, VAULT_KEY_LENGTH, VAULT_KEY_LENGTH,
        VAULT_NONCE_LENGTH, VAULT_TAG_LENGTH
    };
    unsigned char *destinations[] = {
        record->salt, record->verifier, record->wrapped_key, record->wrap_nonce, record->wrap_tag
    };
    sqlite3_stmt *stmt = NULL;

    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK ||
        sqlite3_bind_text(stmt, 1, username, -1, SQLITE_TRANSIENT) != SQLITE_OK)
    {
        fprintf(stderr, "Failed to prepare vault lookup: %s\n", sqlite3_errmsg(db));
        sqlite3_finalize(stmt);
        return -1;
    }

    int rc = sqlite3_step(stmt);
    if (rc == SQLITE_DONE)
    {
        sqlite3_finalize(stmt);
        return 1;
    }
    if (rc != SQLITE_ROW)
    {
        fprintf(stderr, "Failed to read vault record: %s\n", sqlite3_errmsg(db));
        sqlite3_finalize(stmt);
        return -1;
    }

    *user_id = sqlite3_column_int64(stmt, 0);
    for (int i = 0; i < 5; i++)
    {
        const void *blob = sqlite3_column_blob(stmt, i + 1);
        if (blob == NULL || sqlite3_column_bytes(stmt, i + 1) != expected_lengths[i])
        {
            fprintf(stderr, "Stored vault record is malformed.\n");
            sqlite3_finalize(stmt);
            return -1;
        }
        memcpy(destinations[i], blob, (size_t)expected_lengths[i]);
    }

    sqlite3_finalize(stmt);
    return 0;
}

int save_user(sqlite3 *db, const User *user, const VaultRecord *record)
{
    static const char *sql =
        "INSERT INTO users (first_name, last_name, username, kdf_salt, password_verifier, "
        "wrapped_dek, wrap_nonce, wrap_tag) VALUES (?, ?, ?, ?, ?, ?, ?, ?)";
    sqlite3_stmt *stmt = NULL;

    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK)
    {
        fprintf(stderr, "Failed to prepare user registration: %s\n", sqlite3_errmsg(db));
        sqlite3_finalize(stmt);
        return -1;
    }

    int rc =
        sqlite3_bind_text(stmt, 1, user->first_name, -1, SQLITE_TRANSIENT) |
        sqlite3_bind_text(stmt, 2, user->last_name, -1, SQLITE_TRANSIENT) |
        sqlite3_bind_text(stmt, 3, user->username, -1, SQLITE_TRANSIENT) |
        sqlite3_bind_blob(stmt, 4, record->salt, sizeof(record->salt), SQLITE_TRANSIENT) |
        sqlite3_bind_blob(stmt, 5, record->verifier, sizeof(record->verifier), SQLITE_TRANSIENT) |
        sqlite3_bind_blob(stmt, 6, record->wrapped_key, sizeof(record->wrapped_key), SQLITE_TRANSIENT) |
        sqlite3_bind_blob(stmt, 7, record->wrap_nonce, sizeof(record->wrap_nonce), SQLITE_TRANSIENT) |
        sqlite3_bind_blob(stmt, 8, record->wrap_tag, sizeof(record->wrap_tag), SQLITE_TRANSIENT);
    if (rc != SQLITE_OK)
    {
        fprintf(stderr, "Failed to bind user registration: %s\n", sqlite3_errmsg(db));
        sqlite3_finalize(stmt);
        return -1;
    }

    rc = sqlite3_step(stmt);
    if (rc != SQLITE_DONE)
    {
        if ((rc & 0xff) == SQLITE_CONSTRAINT)
            fprintf(stderr, "Username %s already exists.\n", user->username);
        else
            fprintf(stderr, "Failed to register user: %s\n", sqlite3_errmsg(db));
        sqlite3_finalize(stmt);
        return -1;
    }

    sqlite3_finalize(stmt);
    return 0;
}

int save_account(sqlite3 *db, Account *account, const VaultSession *session)
{
    sqlite3_stmt *stmt = NULL;
    EncryptedAccount encrypted = {0};
    int64_t account_id;
    int rc = -1;

    if (session == NULL || !session->unlocked || account->user_id != session->user_id)
        return -1;

    if (sqlite3_exec(db, "BEGIN IMMEDIATE", NULL, NULL, NULL) != SQLITE_OK)
    {
        fprintf(stderr, "Failed to begin account insert: %s\n", sqlite3_errmsg(db));
        return -1;
    }

    if (sqlite3_prepare_v2(db,
            "INSERT INTO accounts (user_id, ciphertext, nonce, auth_tag) VALUES (?, X'', zeroblob(12), zeroblob(16))",
            -1, &stmt, NULL) != SQLITE_OK ||
        sqlite3_bind_int64(stmt, 1, account->user_id) != SQLITE_OK ||
        sqlite3_step(stmt) != SQLITE_DONE)
    {
        fprintf(stderr, "Failed to create account row: %s\n", sqlite3_errmsg(db));
        goto rollback;
    }
    sqlite3_finalize(stmt);
    stmt = NULL;

    account_id = sqlite3_last_insert_rowid(db);
    if (encrypt_account(session, account->user_id, account_id, account->site, account->username,
                        account->password, &encrypted) != 0)
    {
        fprintf(stderr, "Failed to encrypt account data.\n");
        goto rollback;
    }

    if (sqlite3_prepare_v2(db,
            "UPDATE accounts SET ciphertext = ?, nonce = ?, auth_tag = ? WHERE id = ? AND user_id = ?",
            -1, &stmt, NULL) != SQLITE_OK ||
        sqlite3_bind_blob(stmt, 1, encrypted.ciphertext, (int)encrypted.ciphertext_length, SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_bind_blob(stmt, 2, encrypted.nonce, sizeof(encrypted.nonce), SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_bind_blob(stmt, 3, encrypted.tag, sizeof(encrypted.tag), SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_bind_int64(stmt, 4, account_id) != SQLITE_OK ||
        sqlite3_bind_int64(stmt, 5, account->user_id) != SQLITE_OK ||
        sqlite3_step(stmt) != SQLITE_DONE ||
        sqlite3_changes(db) != 1)
    {
        fprintf(stderr, "Failed to save encrypted account: %s\n", sqlite3_errmsg(db));
        goto rollback;
    }

    sqlite3_finalize(stmt);
    stmt = NULL;
    if (sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) != SQLITE_OK)
    {
        fprintf(stderr, "Failed to commit encrypted account: %s\n", sqlite3_errmsg(db));
        goto rollback;
    }

    account->id = account_id;
    rc = 0;
    goto cleanup;

rollback:
    sqlite3_finalize(stmt);
    stmt = NULL;
    sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
cleanup:
    sqlite3_finalize(stmt);
    encrypted_account_clear(&encrypted);
    return rc;
}

int update_account(sqlite3 *db, const Account *account, const VaultSession *session)
{
    sqlite3_stmt *stmt = NULL;
    EncryptedAccount encrypted = {0};

    if (session == NULL || !session->unlocked || account->user_id != session->user_id ||
        encrypt_account(session, account->user_id, account->id, account->site, account->username,
                        account->password, &encrypted) != 0)
    {
        fprintf(stderr, "Failed to encrypt updated account data.\n");
        return -1;
    }

    if (sqlite3_prepare_v2(db,
            "UPDATE accounts SET ciphertext = ?, nonce = ?, auth_tag = ? WHERE id = ? AND user_id = ?",
            -1, &stmt, NULL) != SQLITE_OK ||
        sqlite3_bind_blob(stmt, 1, encrypted.ciphertext, (int)encrypted.ciphertext_length, SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_bind_blob(stmt, 2, encrypted.nonce, sizeof(encrypted.nonce), SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_bind_blob(stmt, 3, encrypted.tag, sizeof(encrypted.tag), SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_bind_int64(stmt, 4, account->id) != SQLITE_OK ||
        sqlite3_bind_int64(stmt, 5, account->user_id) != SQLITE_OK ||
        sqlite3_step(stmt) != SQLITE_DONE ||
        sqlite3_changes(db) != 1)
    {
        fprintf(stderr, "Failed to update encrypted account: %s\n", sqlite3_errmsg(db));
        sqlite3_finalize(stmt);
        encrypted_account_clear(&encrypted);
        return -1;
    }

    sqlite3_finalize(stmt);
    encrypted_account_clear(&encrypted);
    printf("\n\t\tAccount updated successfully!\n");
    return 0;
}
