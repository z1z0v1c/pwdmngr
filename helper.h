#ifndef HEADER_FILE_HELPER_H
#define HEADER_FILE_HELPER_H

#include "models.h"

// Free memory for all args 
void free_all(int count, ...);

int *get_int(char *tip);

// Get password from the standard input masked with asterisks
char *get_password(char *tip, int len);

char *get_string(char* tip, int length);

// Formatted printing of all users accounts
void print_accounts(Account *user_accounts, int size, int reveal_passwords);

#endif
