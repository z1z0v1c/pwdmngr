#include <stdio.h>
#include <stdlib.h>
#include <sqlite3.h>
#include <string.h>
#include "application.h"
#include "database.h"
#include "helper.h"
#include "models.h"
#include "password.h"

#define MAX_LENGTH 30

int login(sqlite3 *db)
{
    char *username = get_string("\tUsername: ", MAX_LENGTH);
    unsigned char *password_from_db = NULL;
    size_t password_length = 0;
    int fetch_status = get_users_password(db, username, &password_from_db, &password_length);

    if (fetch_status != 0)
    {
        if (fetch_status == 1)
            printf("\tError: Invalid username. Authentication failed.\n");
        else
            fprintf(stderr, "\tError: Could not retrieve stored password.\n");
        free(username);
        return 1;
    }

    char *master_password = get_password("\tMaster password: ", MAX_LENGTH);
    int needs_rehash = 0;
    int password_matches = verify_password(master_password, password_from_db, password_length, &needs_rehash);

    if (password_matches < 0)
    {
        fprintf(stderr, "\tError: Password verification failed.\n");
        free_all(3, username, master_password, password_from_db);
        return 1;
    }
    if (password_matches == 0)
    {
        printf("\tError: Invalid password. Authentication failed.\n");
        free_all(3, username, master_password, password_from_db);
        return 1;
    }

    if (needs_rehash)
    {
        unsigned char *upgraded_hash = NULL;
        size_t upgraded_hash_length = 0;

        if (hash_password(master_password, &upgraded_hash, &upgraded_hash_length) != 0)
        {
            fprintf(stderr, "\tError: Could not upgrade the stored password hash.\n");
            free_all(3, username, master_password, password_from_db);
            return 1;
        }

        if (update_user_password(db, username, upgraded_hash, upgraded_hash_length) != 0)
        {
            fprintf(stderr, "\tError: Could not save the upgraded password hash.\n");
            free_all(4, username, master_password, password_from_db, upgraded_hash);
            return 1;
        }

        free(upgraded_hash);
    }

    const int user_id = get_users_id(db, username);

    // Convert user_id to a string
    char user[3];
    sprintf(user, "%d", user_id);

    // Track session
    setenv("SESSION_ID", user, 1);

    free_all(3, username, master_password, password_from_db);

    return 0;
}

int register_user(sqlite3 *db)
{
    User *user = (User *)malloc(sizeof(User));
    user->password = NULL;

    user->first_name = get_string("\tFirst name: ", MAX_LENGTH);
    user->last_name = get_string("\tLast name: ", MAX_LENGTH);
    user->username = get_string("\tUsername: ", MAX_LENGTH);
    char *master_password = get_password("\tMaster password: ", MAX_LENGTH);

    unsigned char *hash = NULL;
    size_t length = 0;

    if (hash_password(master_password, &hash, &length) != 0)
    {
        fprintf(stderr, "\tError: Could not securely hash the master password.\n");
        free(master_password);
        free_user(user);
        return 1;
    }

    user->password = hash;

    int success = save_user(db, user);

    free(master_password);
    free_user(user);

    return success;
}

int add_account_data(sqlite3 *db)
{
    Account *account = (Account *)malloc(sizeof(Account));

    account->site = get_string("\tSite: ", MAX_LENGTH);
    account->username = get_string("\tUsername: ", MAX_LENGTH);

    char *entered_password = get_string("\tPassword (enter * to use generated one): ", MAX_LENGTH);

    if (strcmp(entered_password, "*") == 0)
    {
        if (is_password_generated == 0)
        {
            printf("\tError: Password not generated.\n");

            // Password not assigned, can't use free_account
            free_all(4, account->site, account->username, account, entered_password);

            return 1;
        }
        else
        {
            account->password = generated_password;

            // The generated password has been used, a new one and no freeing is needed
            is_password_generated = 0;
        }

        // The entered password is not needed
        free(entered_password);
    }
    else
    {
        account->password = entered_password;
    }

    account->user_id = atoi(getenv("SESSION_ID"));

    save_account(db, account);

    free_account(account);

    return 0;
}

int delete_account(sqlite3 *db)
{
    int *id = get_int("Account id: ");

    delete_account_by_id(db, *id);

    free(id);

    return 0;
}

int edit_account(sqlite3 *db)
{
    int *id = get_int("Account id: ");

    Account *account = get_account_by_id(db, *id);

    if (account == NULL)
    {
        free(id);
        return 1;
    }

    // Free for the new data
    free(account->username);
    free(account->password);

    account->username = get_string("\tUsername: ", MAX_LENGTH);
    char *entered_password = get_string("\tPassword (enter * to use generated): ", MAX_LENGTH);

    if (strcmp(entered_password, "*") == 0)
    {
        if (is_password_generated == 0)
        {
            account->password = get_string("Password not generated! Enter another one: ", MAX_LENGTH);
        }
        else
        {
            account->password = generated_password;

            // The generated password has been used, a new one and no freeing is needed
            is_password_generated = 0;
        }

        // The entered password is not needed
        free(entered_password);
    }
    else
    {
        account->password = entered_password;
    }

    update_account(db, account);

    free_account(account);
    free(id);

    return 0;
}

int list_all_accounts(sqlite3 *db)
{
    int user_id = atoi(getenv("SESSION_ID"));
    int size;

    Account *user_accounts = get_all_accounts(db, user_id, &size);

    if (user_accounts == NULL)
    {
        return 1;
    }

    print_accounts(user_accounts, size);

    free(user_accounts);

    return 0;
}
