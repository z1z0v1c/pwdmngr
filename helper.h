#ifndef HEADER_FILE_HELPER_H
#define HEADER_FILE_HELPER_H

#include <stddef.h>
#include "account.h"

// Free memory for all args 
void free_all(int count, ...);

int *get_int(char *tip);

// Get password from the standard input masked with asterisks
char *get_password(char *tip, int len);

char *get_string(char* tip, int length);

// Compute hash and store it to the "hash" buffer
int hash_password(const char *password, unsigned char **hash, size_t *length);
int verify_password(const char *password, const unsigned char *hash, size_t length, int *needs_rehash);

// Formatted printing of all users accounts
void print_accounts(Account *user_accounts, int size);

#endif
