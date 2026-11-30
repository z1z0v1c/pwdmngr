#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/crypto.h>
#include <openssl/rand.h>
#include "generator.h"

#define LOWEST '!'
#define HIGHEST '~'

static int secure_random_byte(unsigned char *byte)
{
    if (RAND_priv_bytes(byte, 1) == 1)
        return 0;

    if (RAND_bytes(byte, 1) == 1)
        return 0;

    return -1;
}

void free_generated_password(char **password)
{
    if (password == NULL || *password == NULL)
        return;

    OPENSSL_cleanse(*password, strlen(*password) + 1);
    free(*password);
    *password = NULL;
}

int generate_password(size_t length, const PasswordOptions *options, char **password)
{
    if (options == NULL || password == NULL || length == 0 || length == SIZE_MAX ||
        (!options->use_uppercase && !options->use_lowercase &&
         !options->use_numbers && !options->use_symbols))
        return 1;

    free_generated_password(password);
    char *generated = malloc(length + 1);
    if (generated == NULL)
        return 1;

    for (size_t i = 0; i < length; i++)
    {
        unsigned char random_byte;
        char character;

        do
        {
            if (secure_random_byte(&random_byte) != 0)
            {
                OPENSSL_cleanse(generated, length + 1);
                free(generated);
                return 1;
            }
        } while (random_byte >= 188);

        character = (char)(random_byte % (HIGHEST - LOWEST + 1) + LOWEST);

        if (!options->use_uppercase && character >= 'A' && character <= 'Z')
        {
            i--;
            continue;
        }
        if (!options->use_lowercase && character >= 'a' && character <= 'z')
        {
            i--;
            continue;
        }
        if (!options->use_numbers && character >= '0' && character <= '9')
        {
            i--;
            continue;
        }
        if (!options->use_symbols &&
            ((character <= '/') || (character >= ':' && character <= '@') ||
             (character >= '[' && character <= '`') || character >= '{'))
        {
            i--;
            continue;
        }

        generated[i] = character;
    }

    generated[length] = '\0';
    *password = generated;
    return 0;
}
