#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "password.h"
#include "helper.h"

#define LOWEST '!'
#define HIGHEST '~'

int is_password_generated = 0;
char *generated_password = NULL;

static int secure_random_bytes(unsigned char *bytes, int length)
{
    if (RAND_priv_bytes(bytes, length) == 1)
        return 0;

    if (RAND_bytes(bytes, length) == 1)
        return 0;

    return -1;
}

void free_password(void)
{
    if (is_password_generated)
    {
        free(generated_password);
    }
}

int generate_password(void)
{
    char *use_upcase = get_string("\tInclude uppercase letters? (y/n): ", 3);
    char *use_lwcase = get_string("\tInclude lowercase letters? (y/n): ", 3);
    char *use_num = get_string("\tInclude numbers? (y/n): ", 3);
    char *use_spec = get_string("\tInclude special characters? (y/n): ", 3);

    if (strcmp(use_upcase, "n") == 0 &&
        strcmp(use_lwcase, "n") == 0 &&
        strcmp(use_num, "n") == 0 &&
        strcmp(use_spec, "n") == 0)
    {
        printf("\tError: At least one character type has to be included.\n");

        free_all(4, use_upcase, use_lwcase, use_num, use_spec);

        return 1;
    }

    int *length = get_int("\tSpecify length: ");

    generated_password = malloc(sizeof(char) * *length + 1);
    memset(generated_password, 0, *length + 1);

    for (int i = 0; i < *length; i++)
    {
        unsigned char random_byte;

        do
        {
            if (secure_random_bytes(&random_byte, 1) != 0)
            {
                fprintf(stderr, "Secure random number generation failed\n");
                free_all(5, length, use_upcase, use_lwcase, use_num, use_spec);
                free(generated_password);
                generated_password = NULL;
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

    generated_password[*length] = '\0';

    is_password_generated = 1;

    char *reveal = get_string(
        "\n\tReveal generated password? WARNING: it will be visible in terminal output (y/n): ", 3);
    if (strcmp(reveal, "y") == 0)
    {
        printf("\t%s\n", generated_password);
    }

    free_all(6, length, use_upcase, use_lwcase, use_num, use_spec, reveal);

    return 0;
}

#define SCRYPT_SALT_LENGTH 16
#define SCRYPT_KEY_LENGTH 32
#define SCRYPT_RECORD_LENGTH 101
#define SCRYPT_N 32768
#define SCRYPT_R 8
#define SCRYPT_P 1
#define SCRYPT_MAX_MEMORY (64 * 1024 * 1024)

static void encode_hex(const unsigned char *input, size_t length, char *output)
{
    static const char digits[] = "0123456789abcdef";

    for (size_t i = 0; i < length; i++)
    {
        output[i * 2] = digits[input[i] >> 4];
        output[i * 2 + 1] = digits[input[i] & 0x0f];
    }
}

static int decode_hex(const char *input, size_t length, unsigned char *output)
{
    for (size_t i = 0; i < length; i++)
    {
        unsigned char high = input[i * 2];
        unsigned char low = input[i * 2 + 1];
        int high_value = high >= '0' && high <= '9' ? high - '0' :
                         high >= 'a' && high <= 'f' ? high - 'a' + 10 : -1;
        int low_value = low >= '0' && low <= '9' ? low - '0' :
                        low >= 'a' && low <= 'f' ? low - 'a' + 10 : -1;

        if (high_value < 0 || low_value < 0)
            return -1;

        output[i] = (unsigned char)((high_value << 4) | low_value);
    }

    return 0;
}

static int derive_scrypt_key(const char *password, const unsigned char *salt, unsigned char *key)
{
    return EVP_PBE_scrypt(password, strlen(password), salt, SCRYPT_SALT_LENGTH,
                          SCRYPT_N, SCRYPT_R, SCRYPT_P, SCRYPT_MAX_MEMORY,
                          key, SCRYPT_KEY_LENGTH) == 1 ? 0 : -1;
}

int hash_password(const char *password, unsigned char **hash, size_t *length)
{
    unsigned char salt[SCRYPT_SALT_LENGTH];
    unsigned char key[SCRYPT_KEY_LENGTH];
    char *record;

    if (password == NULL || hash == NULL || length == NULL)
        return -1;

    *hash = NULL;
    *length = 0;

    if (secure_random_bytes(salt, sizeof(salt)) != 0 ||
        derive_scrypt_key(password, salt, key) != 0)
    {
        OPENSSL_cleanse(key, sizeof(key));
        return -1;
    }

    record = malloc(SCRYPT_RECORD_LENGTH + 1);
    if (record == NULL)
    {
        OPENSSL_cleanse(key, sizeof(key));
        return -1;
    }

    memcpy(record, "SC1$", 4);
    encode_hex(salt, sizeof(salt), record + 4);
    record[36] = '$';
    encode_hex(key, sizeof(key), record + 37);
    record[SCRYPT_RECORD_LENGTH] = '\0';

    OPENSSL_cleanse(key, sizeof(key));
    *hash = (unsigned char *)record;
    *length = SCRYPT_RECORD_LENGTH;
    return 0;
}

int verify_password(const char *password, const unsigned char *hash, size_t length, int *needs_rehash)
{
    unsigned char salt[SCRYPT_SALT_LENGTH];
    unsigned char expected_key[SCRYPT_KEY_LENGTH];
    unsigned char actual_key[SCRYPT_KEY_LENGTH];
    unsigned char legacy_hash[EVP_MAX_MD_SIZE];
    unsigned int legacy_hash_length = 0;

    if (password == NULL || hash == NULL || needs_rehash == NULL)
        return -1;

    *needs_rehash = 0;

    if (length == SHA256_DIGEST_LENGTH)
    {
        if (EVP_Digest(password, strlen(password), legacy_hash, &legacy_hash_length,
                       EVP_sha256(), NULL) != 1)
            return -1;

        if (legacy_hash_length == SHA256_DIGEST_LENGTH &&
            CRYPTO_memcmp(hash, legacy_hash, SHA256_DIGEST_LENGTH) == 0)
        {
            *needs_rehash = 1;
            OPENSSL_cleanse(legacy_hash, sizeof(legacy_hash));
            return 1;
        }

        OPENSSL_cleanse(legacy_hash, sizeof(legacy_hash));
        return 0;
    }

    if (length != SCRYPT_RECORD_LENGTH || memcmp(hash, "SC1$", 4) != 0 ||
        hash[36] != '$' ||
        decode_hex((const char *)hash + 4, SCRYPT_SALT_LENGTH, salt) != 0 ||
        decode_hex((const char *)hash + 37, SCRYPT_KEY_LENGTH, expected_key) != 0)
        return 0;

    if (derive_scrypt_key(password, salt, actual_key) != 0)
        return -1;

    int matches = CRYPTO_memcmp(expected_key, actual_key, sizeof(actual_key)) == 0;
    OPENSSL_cleanse(actual_key, sizeof(actual_key));
    OPENSSL_cleanse(expected_key, sizeof(expected_key));

    return matches;
}
