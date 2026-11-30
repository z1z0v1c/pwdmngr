#ifndef HEADER_FILE_APPLICATION_H
#define HEADER_FILE_APPLICATION_H

#include <sqlite3.h>
#include "password.h"

int add_account_data(sqlite3 *db, const VaultSession *session);
int delete_account(sqlite3 *db, const VaultSession *session);
int edit_account(sqlite3 *db, const VaultSession *session);
int list_all_accounts(sqlite3 *db, const VaultSession *session);
int login(sqlite3 *db, VaultSession *session);
int register_user(sqlite3 *db);

#endif
