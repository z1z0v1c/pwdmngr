#ifndef HEADER_FILE_APPLICATION_H
#define HEADER_FILE_APPLICATION_H

#include <sqlite3.h>
#include "password.h"

typedef struct Application
{
    sqlite3 *db;
    VaultSession session;
    char *generated_password;
} Application;

int add_account_data(Application *app);
int delete_account(Application *app);
int edit_account(Application *app);
int list_all_accounts(Application *app);
int login(Application *app);
int register_user(Application *app);
int prompt_generate_password(Application *app);
void free_application_password(Application *app);

#endif
