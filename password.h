#ifndef HEADER_FILE_PASSWORD_H
#define HEADER_FILE_PASSWORD_H

#include <stddef.h>

extern int is_password_generated;
extern char *generated_password;

int generate_password(void);
void free_password(void);
int hash_password(const char *password, unsigned char **hash, size_t *length);
int verify_password(const char *password, const unsigned char *hash, size_t length, int *needs_rehash);

#endif
