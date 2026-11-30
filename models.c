#include <stdlib.h>
#include "models.h"

void free_account(Account *account)
{
    free(account->site);
    free(account->username);
    free(account->password);
    free(account);
}

void free_user(User *user)
{
    free(user->first_name);
    free(user->last_name);
    free(user->username);
    free(user->password);
    free(user);
}
