#include <openssl/crypto.h>
#include <stdio.h>
#include <stdlib.h>
#include <sqlite3.h>
#include <string.h>
#include "application.h"
#include "database.h"
#include "generator.h"
#include "helper.h"
#include "models.h"
#include "password.h"

#define MAX_LENGTH 30

static void clear_string(char *value)
{
    if (value != NULL)
    {
        OPENSSL_cleanse(value, strlen(value) + 1);
        free(value);
    }
}

void free_application_password(Application *app)
{
    if (app != NULL)
        free_generated_password(&app->generated_password);
}

int prompt_generate_password(Application *app)
{
    if (app == NULL)
        return 1;

    char *use_upcase = get_string("\tInclude uppercase letters? (y/n): ", 3);
    char *use_lwcase = get_string("\tInclude lowercase letters? (y/n): ", 3);
    char *use_num = get_string("\tInclude numbers? (y/n): ", 3);
    char *use_spec = get_string("\tInclude special characters? (y/n): ", 3);

    if (use_upcase == NULL || use_lwcase == NULL ||
        use_num == NULL || use_spec == NULL)
    {
        free_all(4, use_upcase, use_lwcase, use_num, use_spec);
        return 1;
    }

    PasswordOptions options = {
        strcmp(use_upcase, "y") == 0,
        strcmp(use_lwcase, "y") == 0,
        strcmp(use_num, "y") == 0,
        strcmp(use_spec, "y") == 0
    };
    free_all(4, use_upcase, use_lwcase, use_num, use_spec);

    if (!options.use_uppercase && !options.use_lowercase &&
        !options.use_numbers && !options.use_symbols)
    {
        printf("\tError: At least one character type has to be included.\n");
        return 1;
    }

    int length = 0;
    if (get_int("\tSpecify length: ", &length) != 0 || length <= 0)
    {
        if (length <= 0)
            fprintf(stderr, "\tError: Password length must be positive.\n");
        return 1;
    }

    free_application_password(app);
    if (generate_password((size_t)length, &options, &app->generated_password) != 0)
    {
        fprintf(stderr, "\tError: Could not generate password.\n");
        return 1;
    }

    char *reveal = get_string(
        "\n\tReveal generated password? WARNING: it will be visible in terminal output (y/n): ", 3);
    if (reveal == NULL)
    {
        free_application_password(app);
        return 1;
    }

    if (strcmp(reveal, "y") == 0)
        printf("\t%s\n", app->generated_password);

    clear_string(reveal);
    return 0;
}

int login(Application *app)
{
    if (app == NULL || app->db == NULL)
        return 1;

    VaultSession *session = &app->session;
    char *username = get_string("\tUsername: ", MAX_LENGTH);
    char *master_password;
    VaultRecord record = {0};
    int64_t user_id = 0;
    if (username == NULL)
        return 1;

    vault_lock(session);
    int fetch_status = get_user_vault(app->db, username, &user_id, &record);

    if (fetch_status != 0)
    {
        if (fetch_status == 1)
            printf("\tError: Invalid username. Authentication failed.\n");
        else
            fprintf(stderr, "\tError: Could not retrieve vault credentials.\n");
        free(username);
        OPENSSL_cleanse(&record, sizeof(record));
        return 1;
    }

    master_password = get_password("\tMaster password: ", MAX_LENGTH);
    if (master_password == NULL)
    {
        fprintf(stderr, "\tError: Could not read master password.\n");
        free(username);
        OPENSSL_cleanse(&record, sizeof(record));
        vault_lock(session);
        return 1;
    }
    int unlock_status = vault_unlock(master_password, username, &record, session);
    clear_string(master_password);
    OPENSSL_cleanse(&record, sizeof(record));

    if (unlock_status < 0)
    {
        fprintf(stderr, "\tError: Could not unlock the encrypted vault.\n");
        free(username);
        vault_lock(session);
        return 1;
    }
    if (unlock_status == 0)
    {
        printf("\tError: Invalid password. Authentication failed.\n");
        free(username);
        return 1;
    }

    session->user_id = user_id;
    free(username);
    return 0;
}

int register_user(Application *app)
{
    if (app == NULL || app->db == NULL)
        return 1;

    User *user = calloc(1, sizeof(User));
    VaultRecord record = {0};
    VaultSession session = {0};
    char *master_password;

    if (user == NULL)
        return 1;
    user->first_name = get_string("\tFirst name: ", MAX_LENGTH);
    if (user->first_name == NULL)
    {
        free_user(user);
        return 1;
    }

    user->last_name = get_string("\tLast name: ", MAX_LENGTH);
    if (user->last_name == NULL)
    {
        free_user(user);
        return 1;
    }

    user->username = get_string("\tUsername: ", MAX_LENGTH);
    if (user->username == NULL)
    {
        free_user(user);
        return 1;
    }

    master_password = get_password("\tMaster password: ", MAX_LENGTH);
    if (master_password == NULL)
    {
        fprintf(stderr, "\tError: Could not read master password.\n");
        free_user(user);
        vault_lock(&session);
        OPENSSL_cleanse(&record, sizeof(record));
        return 1;
    }

    if (vault_create(master_password, user->username, &record, &session) != 0)
    {
        fprintf(stderr, "\tError: Could not create encrypted vault keys.\n");
        clear_string(master_password);
        free_user(user);
        vault_lock(&session);
        OPENSSL_cleanse(&record, sizeof(record));
        return 1;
    }

    clear_string(master_password);
    int success = save_user(app->db, user, &record);
    free_user(user);
    vault_lock(&session);
    OPENSSL_cleanse(&record, sizeof(record));

    return success;
}

int add_account_data(Application *app)
{
    if (app == NULL || app->db == NULL)
        return 1;

    const VaultSession *session = &app->session;
    Account *account = calloc(1, sizeof(Account));

    if (account == NULL || !session->unlocked)
    {
        free(account);
        fprintf(stderr, "\tError: Vault is locked.\n");
        return 1;
    }
    account->site = get_string("\tSite: ", MAX_LENGTH);
    if (account->site == NULL)
    {
        free_account(account);
        return 1;
    }

    account->username = get_string("\tUsername: ", MAX_LENGTH);
    if (account->username == NULL)
    {
        free_account(account);
        return 1;
    }

    char *entered_password = get_string("\tPassword (enter * to use generated one): ", MAX_LENGTH);
    if (entered_password == NULL)
    {
        free_account(account);
        return 1;
    }

    if (strcmp(entered_password, "*") == 0)
    {
        if (app->generated_password == NULL)
        {
            printf("\tError: Password not generated.\n");

            free_account(account);
            clear_string(entered_password);

            return 1;
        }
        else
        {
            account->password = app->generated_password;
            app->generated_password = NULL;
        }

        clear_string(entered_password);
    }
    else
    {
        account->password = entered_password;
    }

    account->user_id = session->user_id;

    int result = save_account(app->db, account, session->user_id, session);
    if (result != 0)
        fprintf(stderr, "\tError: Could not save encrypted account.\n");

    free_account(account);

    return result;
}

int delete_account(Application *app)
{
    if (app == NULL || app->db == NULL)
        return 1;

    int id;
    if (get_int("Account id: ", &id) != 0)
        return 1;

    return delete_account_by_id(app->db, id, app->session.user_id, &app->session);
}

int edit_account(Application *app)
{
    if (app == NULL || app->db == NULL)
        return 1;

    int id;
    if (get_int("Account id: ", &id) != 0)
        return 1;

    Account *account = get_account_by_id(app->db, id, app->session.user_id, &app->session);

    if (account == NULL)
        return 1;

    // Free for the new data
    clear_string(account->username);
    account->username = NULL;
    clear_string(account->password);
    account->password = NULL;

    account->username = get_string("\tUsername: ", MAX_LENGTH);
    if (account->username == NULL)
    {
        free_account(account);
        return 1;
    }

    char *entered_password = get_string("\tPassword (enter * to use generated): ", MAX_LENGTH);
    if (entered_password == NULL)
    {
        free_account(account);
        return 1;
    }

    if (strcmp(entered_password, "*") == 0)
    {
        if (app->generated_password == NULL)
        {
            account->password = get_string("Password not generated! Enter another one: ", MAX_LENGTH);
            if (account->password == NULL)
            {
                clear_string(entered_password);
                free_account(account);
                return 1;
            }
        }
        else
        {
            account->password = app->generated_password;
            app->generated_password = NULL;
        }

        clear_string(entered_password);
    }
    else
    {
        account->password = entered_password;
    }

    int result = update_account(app->db, account, app->session.user_id, &app->session);

    free_account(account);

    return result;
}

int list_all_accounts(Application *app)
{
    if (app == NULL || app->db == NULL)
        return 1;

    int size;

    Account *user_accounts = get_all_accounts(app->db, &size, app->session.user_id, &app->session);

    if (user_accounts == NULL)
    {
        return 1;
    }

    char *reveal = get_string(
        "\tReveal stored passwords? WARNING: they will be visible in terminal output (y/n): ", 3);
    if (reveal == NULL)
    {
        free_account_list(user_accounts, (size_t)size);
        return 1;
    }

    int reveal_passwords = strcmp(reveal, "y") == 0;
    free(reveal);
    int result = print_accounts(user_accounts, size, reveal_passwords);
    free_account_list(user_accounts, (size_t)size);
    return result == 0 ? 0 : 1;
}
