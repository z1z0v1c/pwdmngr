#ifndef HEADER_FILE_DATABASE_H
#define HEADER_FILE_DATABASE_H

#include <stddef.h>
#include <sqlite3.h>
#include "models.h"
#include "password.h"

int initialize_database(sqlite3 *db);
int delete_account_by_id(sqlite3 *db, int64_t id, int64_t user_id,
                         const VaultSession *session);
Account *get_account_by_id(sqlite3 *db, int64_t id, int64_t user_id,
                           const VaultSession *session);
Account *get_all_accounts(sqlite3 *db, int *size, int64_t user_id,
                          const VaultSession *session);
int get_user_vault(sqlite3 *db, const char *username, int64_t *user_id, VaultRecord *record);
int save_user(sqlite3 *db, const User *user, const VaultRecord *record);
int save_account(sqlite3 *db, Account *account, int64_t user_id,
                 const VaultSession *session);
int update_account(sqlite3 *db, const Account *account, int64_t user_id,
                   const VaultSession *session);

#endif
