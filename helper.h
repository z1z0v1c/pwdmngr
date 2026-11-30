#ifndef HEADER_FILE_HELPER_H
#define HEADER_FILE_HELPER_H

#include "models.h"

// Free memory for all args 
void free_all(int count, ...);

// Returns 0 on success and -1 when input cannot be read.
int get_int(const char *tip, int *result);

// Get password from the standard input masked with asterisks
char *get_password(char *tip, int len);

char *get_string(const char *tip, int length);

// Formatted printing of all users accounts
void print_accounts(Account *user_accounts, int size, int reveal_passwords);

#endif
