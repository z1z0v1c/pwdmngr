#ifndef HEADER_FILE_MODELS_H
#define HEADER_FILE_MODELS_H

#include <stdint.h>

typedef struct
{
    int64_t id;
    int64_t user_id;
    char *site;
    char *username;
    char *password;
} Account;

typedef struct
{
    char *first_name;
    char *last_name;
    char *username;
} User;

void free_account(Account *account);
void free_user(User *user);

#endif
