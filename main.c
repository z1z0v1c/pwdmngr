#include <stdio.h>
#include <stdlib.h>
#include <sqlite3.h>
#include <string.h>
#include "application.h"
#include "database.h"
#include "generator.h"
#include "helper.h"

int main(void)
{
    sqlite3 *db;
    int rc = sqlite3_open("pwdmngr.db", &db);

    if (rc)
    {
        fprintf(stderr, "Error opening database: %s\n", sqlite3_errmsg(db));
        return 1;
    }

    printf("1) register\n2) login\n3) quit\n");

    int running = 1;
    int *option = NULL;

    // Login loop
    while (running)
    {
        if (option != NULL)
        {
            free(option);
        }

        option = get_int(":"); 

        switch (*option)
        {
        case 1:
            register_user(db);
            break;
        case 2:
            running = login(db);
            break;
        case 3:
            sqlite3_close(db);
            free(option);
            return 0;
        default:
            break;
        }
    }

    printf("\n1) generate password\n2) add account\n3) edit account\n"
            "4) delete account\n5) all accounts\n6) quit\n");

    // Main loop
    running = 1;
    while (running)
    {
        if (option != NULL)
        {
            free(option);
        }

        option = get_int(":"); 

        switch (*option)
        {
        case 1:
            free_password();
            generate_password();
            break;
        case 2:
            add_account_data(db);
            break;
        case 3:
            edit_account(db);
            break;
        case 4:
            delete_account(db);
            break;
        case 5:
            list_all_accounts(db);
            break;
        case 6:
            running = 0;
            break;
        default:
            break;
        }
    }

    sqlite3_close(db);
    free_password();
    free(option);

    return 0;
}
