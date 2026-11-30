#include <stdlib.h>
#include <string.h>
#include <openssl/crypto.h>
#include "models.h"

static void clear_string(char *value)
{
    if (value != NULL)
    {
        OPENSSL_cleanse(value, strlen(value));
        free(value);
    }
}

void free_account(Account *account)
{
    if (account == NULL)
        return;

    clear_string(account->site);
    clear_string(account->username);
    clear_string(account->password);
    free(account);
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
