#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "password.h"
#include "helper.h"

#define LOWEST '!'
#define HIGHEST '~'

int is_password_generated = 0;
char *generated_password = NULL;

static int random_bytes(unsigned char *bytes, int length);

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
            if (random_bytes(&random_byte, 1) != 0)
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

#define SCRYPT_SALT_LENGTH 16
#define SCRYPT_OUTPUT_LENGTH (VAULT_KEY_LENGTH * 2)
#define SCRYPT_N 32768
#define SCRYPT_R 8
#define SCRYPT_P 1
#define SCRYPT_MAX_MEMORY (64 * 1024 * 1024)
#define ACCOUNT_PAYLOAD_VERSION 1

static int derive_master_keys(const char *master_password, const unsigned char *salt,
                              unsigned char *material)
{
    return EVP_PBE_scrypt(master_password, strlen(master_password), salt, SCRYPT_SALT_LENGTH,
                          SCRYPT_N, SCRYPT_R, SCRYPT_P, SCRYPT_MAX_MEMORY,
                          material, SCRYPT_OUTPUT_LENGTH) == 1 ? 0 : -1;
}

static int random_bytes(unsigned char *bytes, int length)
{
    if (RAND_priv_bytes(bytes, length) == 1)
        return 0;

    return RAND_bytes(bytes, length) == 1 ? 0 : -1;
}

static void write_u32(unsigned char *output, uint32_t value)
{
    output[0] = (unsigned char)(value >> 24);
    output[1] = (unsigned char)(value >> 16);
    output[2] = (unsigned char)(value >> 8);
    output[3] = (unsigned char)value;
}

static uint32_t read_u32(const unsigned char *input)
{
    return ((uint32_t)input[0] << 24) |
           ((uint32_t)input[1] << 16) |
           ((uint32_t)input[2] << 8) |
           (uint32_t)input[3];
}

static void write_u64(unsigned char *output, uint64_t value)
{
    for (int i = 7; i >= 0; i--)
    {
        output[i] = (unsigned char)value;
        value >>= 8;
    }
}

static int make_account_aad(int64_t user_id, int64_t account_id, unsigned char aad[34])
{
    static const unsigned char context[] = "pwdmngr-account-v1";

    if (user_id <= 0 || account_id <= 0)
        return -1;

    memcpy(aad, context, sizeof(context) - 1);
    write_u64(aad + sizeof(context) - 1, (uint64_t)user_id);
    write_u64(aad + sizeof(context) - 1 + 8, (uint64_t)account_id);
    return (int)(sizeof(context) - 1 + 16);
}

static int make_wrap_aad(const char *username, unsigned char **aad, size_t *aad_length)
{
    static const unsigned char context[] = "pwdmngr-dek-wrap-v1";
    size_t username_length = strlen(username);

    if (username_length > INT_MAX - sizeof(context))
        return -1;

    *aad_length = sizeof(context) - 1 + username_length;
    *aad = malloc(*aad_length);
    if (*aad == NULL)
        return -1;

    memcpy(*aad, context, sizeof(context) - 1);
    memcpy(*aad + sizeof(context) - 1, username, username_length);
    return 0;
}

static int gcm_encrypt(const unsigned char key[VAULT_KEY_LENGTH],
                       const unsigned char nonce[VAULT_NONCE_LENGTH],
                       const unsigned char *aad, size_t aad_length,
                       const unsigned char *plaintext, size_t plaintext_length,
                       unsigned char *ciphertext, unsigned char tag[VAULT_TAG_LENGTH])
{
    EVP_CIPHER_CTX *ctx = NULL;
    int output_length = 0;
    int final_length = 0;
    int ok = -1;

    if (aad_length > INT_MAX || plaintext_length > INT_MAX)
        return -1;

    ctx = EVP_CIPHER_CTX_new();
    if (ctx == NULL)
        goto cleanup;

    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1 ||
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, VAULT_NONCE_LENGTH, NULL) != 1 ||
        EVP_EncryptInit_ex(ctx, NULL, NULL, key, nonce) != 1 ||
        EVP_EncryptUpdate(ctx, NULL, &output_length, aad, (int)aad_length) != 1 ||
        EVP_EncryptUpdate(ctx, ciphertext, &output_length, plaintext, (int)plaintext_length) != 1 ||
        EVP_EncryptFinal_ex(ctx, ciphertext + output_length, &final_length) != 1 ||
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, VAULT_TAG_LENGTH, tag) != 1)
        goto cleanup;

    if ((size_t)(output_length + final_length) != plaintext_length)
        goto cleanup;

    ok = 0;

cleanup:
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

static int gcm_decrypt(const unsigned char key[VAULT_KEY_LENGTH],
                       const unsigned char nonce[VAULT_NONCE_LENGTH],
                       const unsigned char *aad, size_t aad_length,
                       const unsigned char *ciphertext, size_t ciphertext_length,
                       const unsigned char tag[VAULT_TAG_LENGTH],
                       unsigned char *plaintext)
{
    EVP_CIPHER_CTX *ctx = NULL;
    int output_length = 0;
    int final_length = 0;
    int ok = -1;

    if (aad_length > INT_MAX || ciphertext_length > INT_MAX)
        return -1;

    ctx = EVP_CIPHER_CTX_new();
    if (ctx == NULL)
        goto cleanup;

    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1 ||
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, VAULT_NONCE_LENGTH, NULL) != 1 ||
        EVP_DecryptInit_ex(ctx, NULL, NULL, key, nonce) != 1 ||
        EVP_DecryptUpdate(ctx, NULL, &output_length, aad, (int)aad_length) != 1 ||
        EVP_DecryptUpdate(ctx, plaintext, &output_length, ciphertext, (int)ciphertext_length) != 1 ||
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, VAULT_TAG_LENGTH, (void *)tag) != 1 ||
        EVP_DecryptFinal_ex(ctx, plaintext + output_length, &final_length) != 1)
        goto cleanup;

    if ((size_t)(output_length + final_length) != ciphertext_length)
        goto cleanup;

    ok = 0;

cleanup:
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

int vault_create(const char *master_password, const char *username, VaultRecord *record,
                 VaultSession *session)
{
    unsigned char key_material[SCRYPT_OUTPUT_LENGTH];
    unsigned char *aad = NULL;
    size_t aad_length = 0;
    int status = -1;

    if (master_password == NULL || username == NULL || record == NULL || session == NULL)
        return -1;

    memset(record, 0, sizeof(*record));
    memset(session, 0, sizeof(*session));

    if (random_bytes(record->salt, sizeof(record->salt)) != 0 ||
        derive_master_keys(master_password, record->salt, key_material) != 0 ||
        random_bytes(session->data_key, sizeof(session->data_key)) != 0 ||
        random_bytes(record->wrap_nonce, sizeof(record->wrap_nonce)) != 0 ||
        make_wrap_aad(username, &aad, &aad_length) != 0)
        goto cleanup;

    memcpy(record->verifier, key_material, VAULT_KEY_LENGTH);
    if (gcm_encrypt(key_material + VAULT_KEY_LENGTH, record->wrap_nonce, aad, aad_length,
                    session->data_key, sizeof(session->data_key), record->wrapped_key,
                    record->wrap_tag) != 0)
        goto cleanup;

    session->unlocked = 1;
    status = 0;

cleanup:
    if (status != 0)
        vault_lock(session);
    OPENSSL_cleanse(key_material, sizeof(key_material));
    free(aad);
    return status;
}

int vault_unlock(const char *master_password, const char *username, const VaultRecord *record,
                 VaultSession *session)
{
    unsigned char key_material[SCRYPT_OUTPUT_LENGTH];
    unsigned char *aad = NULL;
    size_t aad_length = 0;
    int status = -1;

    if (master_password == NULL || username == NULL || record == NULL || session == NULL)
        return -1;

    memset(session, 0, sizeof(*session));

    if (derive_master_keys(master_password, record->salt, key_material) != 0)
        goto cleanup;

    if (CRYPTO_memcmp(key_material, record->verifier, VAULT_KEY_LENGTH) != 0)
    {
        status = 0;
        goto cleanup;
    }

    if (make_wrap_aad(username, &aad, &aad_length) != 0 ||
        gcm_decrypt(key_material + VAULT_KEY_LENGTH, record->wrap_nonce, aad, aad_length,
                    record->wrapped_key, sizeof(record->wrapped_key), record->wrap_tag,
                    session->data_key) != 0)
        goto cleanup;

    session->unlocked = 1;
    status = 1;

cleanup:
    if (status != 1)
        vault_lock(session);
    OPENSSL_cleanse(key_material, sizeof(key_material));
    free(aad);
    return status;
}

void vault_lock(VaultSession *session)
{
    if (session != NULL)
        OPENSSL_cleanse(session, sizeof(*session));
}

int encrypt_account(const VaultSession *session, int64_t user_id, int64_t account_id,
                    const char *site, const char *username, const char *password,
                    EncryptedAccount *encrypted)
{
    size_t site_length;
    size_t username_length;
    size_t password_length;
    size_t payload_length;
    unsigned char *payload = NULL;
    unsigned char aad[34];
    int aad_length;
    int status = -1;

    if (session == NULL || !session->unlocked || site == NULL || username == NULL ||
        password == NULL || encrypted == NULL)
        return -1;

    memset(encrypted, 0, sizeof(*encrypted));
    site_length = strlen(site);
    username_length = strlen(username);
    password_length = strlen(password);

    if (site_length > UINT32_MAX || username_length > UINT32_MAX ||
        password_length > UINT32_MAX || site_length > SIZE_MAX - 13 ||
        username_length > SIZE_MAX - 13 - site_length ||
        password_length > SIZE_MAX - 13 - site_length - username_length)
        return -1;

    payload_length = 13 + site_length + username_length + password_length;
    if (payload_length > INT_MAX)
        return -1;

    payload = malloc(payload_length);
    encrypted->ciphertext = malloc(payload_length);
    if (payload == NULL || encrypted->ciphertext == NULL)
        goto cleanup;

    payload[0] = ACCOUNT_PAYLOAD_VERSION;
    write_u32(payload + 1, (uint32_t)site_length);
    write_u32(payload + 5, (uint32_t)username_length);
    write_u32(payload + 9, (uint32_t)password_length);
    memcpy(payload + 13, site, site_length);
    memcpy(payload + 13 + site_length, username, username_length);
    memcpy(payload + 13 + site_length + username_length, password, password_length);

    aad_length = make_account_aad(user_id, account_id, aad);
    if (aad_length < 0 ||
        random_bytes(encrypted->nonce, sizeof(encrypted->nonce)) != 0 ||
        gcm_encrypt(session->data_key, encrypted->nonce, aad, (size_t)aad_length,
                    payload, payload_length, encrypted->ciphertext, encrypted->tag) != 0)
        goto cleanup;

    encrypted->ciphertext_length = payload_length;
    status = 0;

cleanup:
    if (payload != NULL)
    {
        OPENSSL_cleanse(payload, payload_length);
        free(payload);
    }
    if (status != 0)
        encrypted_account_clear(encrypted);
    return status;
}

int decrypt_account(const VaultSession *session, int64_t user_id, int64_t account_id,
                    const unsigned char *ciphertext, size_t ciphertext_length,
                    const unsigned char *nonce, size_t nonce_length,
                    const unsigned char *tag, size_t tag_length,
                    char **site, char **username, char **password)
{
    unsigned char *payload = NULL;
    unsigned char aad[34];
    size_t site_length = 0;
    size_t username_length = 0;
    size_t password_length = 0;
    int aad_length;
    int status = -1;

    if (site != NULL)
        *site = NULL;
    if (username != NULL)
        *username = NULL;
    if (password != NULL)
        *password = NULL;

    if (session == NULL || !session->unlocked || ciphertext == NULL || ciphertext_length < 13 ||
        nonce == NULL || nonce_length != VAULT_NONCE_LENGTH ||
        tag == NULL || tag_length != VAULT_TAG_LENGTH ||
        site == NULL || username == NULL || password == NULL ||
        ciphertext_length > INT_MAX)
        return -1;

    payload = malloc(ciphertext_length);
    if (payload == NULL)
        return -1;

    aad_length = make_account_aad(user_id, account_id, aad);
    if (aad_length < 0 ||
        gcm_decrypt(session->data_key, nonce, aad, (size_t)aad_length,
                    ciphertext, ciphertext_length, tag, payload) != 0)
        goto cleanup;

    if (payload[0] != ACCOUNT_PAYLOAD_VERSION)
        goto cleanup;

    site_length = read_u32(payload + 1);
    username_length = read_u32(payload + 5);
    password_length = read_u32(payload + 9);
    if (site_length > ciphertext_length - 13 ||
        username_length > ciphertext_length - 13 - site_length ||
        password_length != ciphertext_length - 13 - site_length - username_length)
        goto cleanup;

    *site = malloc(site_length + 1);
    *username = malloc(username_length + 1);
    *password = malloc(password_length + 1);
    if (*site == NULL || *username == NULL || *password == NULL)
        goto cleanup;

    memcpy(*site, payload + 13, site_length);
    (*site)[site_length] = '\0';
    memcpy(*username, payload + 13 + site_length, username_length);
    (*username)[username_length] = '\0';
    memcpy(*password, payload + 13 + site_length + username_length, password_length);
    (*password)[password_length] = '\0';
    status = 0;

cleanup:
    OPENSSL_cleanse(payload, ciphertext_length);
    free(payload);
    if (status != 0)
    {
        if (*site != NULL)
            OPENSSL_cleanse(*site, site_length + 1);
        if (*username != NULL)
            OPENSSL_cleanse(*username, username_length + 1);
        if (*password != NULL)
            OPENSSL_cleanse(*password, password_length + 1);
        free(*site);
        free(*username);
        free(*password);
        *site = NULL;
        *username = NULL;
        *password = NULL;
    }
    return status;
}

void encrypted_account_clear(EncryptedAccount *encrypted)
{
    if (encrypted != NULL)
    {
        free(encrypted->ciphertext);
        OPENSSL_cleanse(encrypted, sizeof(*encrypted));
    }
}
