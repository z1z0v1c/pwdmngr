#include <stdlib.h>
#include <string.h>
#include <openssl/crypto.h>
#include "models.h"

static void clear_string(char *value)
{
    if (value != NULL)
    {
        OPENSSL_cleanse(value, strlen(value) + 1);
        free(value);
    }
}

void clear_account(Account *account)
{
    if (account == NULL)
        return;

    clear_string(account->site);
    clear_string(account->username);
    clear_string(account->password);
    OPENSSL_cleanse(account, sizeof(*account));
}

void free_account(Account *account)
{
    if (account == NULL)
        return;

    clear_account(account);
    free(account);
}

void free_account_list(Account *accounts, size_t count)
{
    if (accounts == NULL)
        return;

    for (size_t i = 0; i < count; i++)
        clear_account(&accounts[i]);
    free(accounts);
}

void free_user(User *user)
{
    if (user == NULL)
        return;

    free(user->first_name);
    free(user->last_name);
    free(user->username);
    free(user);
}
