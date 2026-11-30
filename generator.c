#include <openssl/crypto.h>
#include <openssl/rand.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "generator.h"
#include "helper.h"

#define LOWEST '!'
#define HIGHEST '~'

int is_password_generated = 0;
char *generated_password = NULL;

static int secure_random_byte(unsigned char *byte)
{
    if (RAND_priv_bytes(byte, 1) == 1)
        return 0;

    if (RAND_bytes(byte, 1) == 1)
        return 0;

    return -1;
}

void free_password(void)
{
    if (generated_password != NULL)
    {
        OPENSSL_cleanse(generated_password, strlen(generated_password) + 1);
        free(generated_password);
        generated_password = NULL;
    }
    is_password_generated = 0;
}

int generate_password(void)
{
    char *use_upcase = get_string("\tInclude uppercase letters? (y/n): ", 3);
    char *use_lwcase = get_string("\tInclude lowercase letters? (y/n): ", 3);
    char *use_num = get_string("\tInclude numbers? (y/n): ", 3);
    char *use_spec = get_string("\tInclude special characters? (y/n): ", 3);

    if (use_upcase == NULL || use_lwcase == NULL || use_num == NULL || use_spec == NULL)
    {
        free_all(4, use_upcase, use_lwcase, use_num, use_spec);
        return 1;
    }

    if (strcmp(use_upcase, "n") == 0 &&
        strcmp(use_lwcase, "n") == 0 &&
        strcmp(use_num, "n") == 0 &&
        strcmp(use_spec, "n") == 0)
    {
        printf("\tError: At least one character type has to be included.\n");

        free_all(4, use_upcase, use_lwcase, use_num, use_spec);

        return 1;
    }

    int length;
    if (get_int("\tSpecify length: ", &length) != 0)
    {
        free_all(4, use_upcase, use_lwcase, use_num, use_spec);
        return 1;
    }
    if (length <= 0)
    {
        fprintf(stderr, "\tError: Password length must be positive.\n");
        free_all(4, use_upcase, use_lwcase, use_num, use_spec);
        return 1;
    }

    generated_password = malloc((size_t)length + 1);
    if (generated_password == NULL)
    {
        perror("Could not allocate generated password");
        free_all(4, use_upcase, use_lwcase, use_num, use_spec);
        return 1;
    }

    for (int i = 0; i < length; i++)
    {
        unsigned char random_byte;

        do
        {
            if (secure_random_byte(&random_byte) != 0)
            {
                fprintf(stderr, "Secure random number generation failed\n");
                free_all(4, use_upcase, use_lwcase, use_num, use_spec);
                OPENSSL_cleanse(generated_password, (size_t)length + 1);
                free(generated_password);
                generated_password = NULL;
                is_password_generated = 0;
                return 1;
            }
        } while (random_byte >= 188);

        char character = (char)(random_byte % (HIGHEST - LOWEST + 1) + LOWEST);

        if (strcmp(use_upcase, "n") == 0 && (character >= 'A' && character <= 'Z'))
        {
            i--;
            continue;
        }

        if (strcmp(use_lwcase, "n") == 0 && (character >= 'a' && character <= 'z'))
        {
            i--;
            continue;
        }

        if (strcmp(use_num, "n") == 0 && (character >= '0' && character <= '9'))
        {
            i--;
            continue;
        }

        if (strcmp(use_spec, "n") == 0 &&
            ((character <= '/' || character >= '{') ||
             (character >= ':' && character <= '@') ||
             (character >= '[' && character <= '`')))
        {
            i--;
            continue;
        }

        generated_password[i] = character;
    }

    generated_password[length] = '\0';

    is_password_generated = 1;

    char *reveal = get_string(
        "\n\tReveal generated password? WARNING: it will be visible in terminal output (y/n): ", 3);
    if (reveal == NULL)
    {
        free_all(4, use_upcase, use_lwcase, use_num, use_spec);
        OPENSSL_cleanse(generated_password, (size_t)length + 1);
        free(generated_password);
        generated_password = NULL;
        is_password_generated = 0;
        return 1;
    }

    if (strcmp(reveal, "y") == 0)
    {
        printf("\t%s\n", generated_password);
    }

    free_all(5, use_upcase, use_lwcase, use_num, use_spec, reveal);

    return 0;
}
