#ifndef HEADER_FILE_GENERATOR_H
#define HEADER_FILE_GENERATOR_H

#include <stddef.h>

typedef struct
{
    int use_uppercase;
    int use_lowercase;
    int use_numbers;
    int use_symbols;
} PasswordOptions;

int generate_password(size_t length, const PasswordOptions *options, char **password);
void free_generated_password(char **password);

#endif
