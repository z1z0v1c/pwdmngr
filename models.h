#ifndef HEADER_FILE_MODELS_H
#define HEADER_FILE_MODELS_H

typedef struct
{
    int id;
    int user_id;
    char *site;
    char *username;
    char *password;
} Account;

typedef struct
{
    char *first_name;
    char *last_name;
    char *username;
    unsigned char *password;
} User;

void free_account(Account *account);
void free_user(User *user);

#endif
