#include <stdio.h>
#include <stdlib.h>
#include <sqlite3.h>
#include <string.h>
#include "application.h"
#include "database.h"
#include "helper.h"
#include "password.h"

static int close_database(sqlite3 *db)
{
    if (db == NULL)
        return SQLITE_OK;

    int rc = sqlite3_close(db);
    if (rc != SQLITE_OK)
        fprintf(stderr, "Error closing database: %s\n", sqlite3_errmsg(db));
    return rc;
}

int main(void)
{
    sqlite3 *db = NULL;
    VaultSession session = {0};
    int rc = sqlite3_open("pwdmngr.db", &db);

    if (rc)
    {
        fprintf(stderr, "Error opening database: %s\n",
                db != NULL ? sqlite3_errmsg(db) : sqlite3_errstr(rc));
        close_database(db);
        return 1;
    }

    if (initialize_database(db) != 0)
    {
        close_database(db);
        return 1;
    }

    printf("1) register\n2) login\n3) quit\n");

    int running = 1;
    int option;

    // Login loop
    while (running)
    {
        if (get_int(":", &option) != 0)
        {
            vault_lock(&session);
            close_database(db);
            free_password();
            return 1;
        }

        switch (option)
        {
        case 1:
            register_user(db);
            break;
        case 2:
            running = login(db, &session);
            break;
        case 3:
            vault_lock(&session);
            return close_database(db) == SQLITE_OK ? 0 : 1;
        default:
            break;
        }
    }

    printf("\n1) generate password\n2) add account\n3) edit account\n"
            "4) delete account\n5) all accounts\n6) quit\n");

    // Main loop
    running = 1;
    int input_error = 0;
    while (running)
    {
        if (get_int(":", &option) != 0)
        {
            input_error = 1;
            break;
        }

        switch (option)
        {
        case 1:
            free_password();
            generate_password();
            break;
        case 2:
            add_account_data(db, &session);
            break;
        case 3:
            edit_account(db, &session);
            break;
        case 4:
            delete_account(db, &session);
            break;
        case 5:
            list_all_accounts(db, &session);
            break;
        case 6:
            running = 0;
            break;
        default:
            break;
        }
    }

    int close_status = close_database(db);
    vault_lock(&session);
    free_password();

    return input_error || close_status != SQLITE_OK;
}
