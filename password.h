#ifndef HEADER_FILE_PASSWORD_H
#define HEADER_FILE_PASSWORD_H

#include <stddef.h>
#include <stdint.h>

extern int is_password_generated;
extern char *generated_password;

enum
{
    VAULT_SALT_LENGTH = 16,
    VAULT_KEY_LENGTH = 32,
    VAULT_NONCE_LENGTH = 12,
    VAULT_TAG_LENGTH = 16
};

typedef struct
{
    unsigned char salt[VAULT_SALT_LENGTH];
    unsigned char verifier[VAULT_KEY_LENGTH];
    unsigned char wrapped_key[VAULT_KEY_LENGTH];
    unsigned char wrap_nonce[VAULT_NONCE_LENGTH];
    unsigned char wrap_tag[VAULT_TAG_LENGTH];
} VaultRecord;

typedef struct
{
    unsigned char data_key[VAULT_KEY_LENGTH];
    int64_t user_id;
    int unlocked;
} VaultSession;

typedef struct
{
    unsigned char *ciphertext;
    size_t ciphertext_length;
    unsigned char nonce[VAULT_NONCE_LENGTH];
    unsigned char tag[VAULT_TAG_LENGTH];
} EncryptedAccount;

int generate_password(void);
void free_password(void);
int vault_create(const char *master_password, const char *username, VaultRecord *record, VaultSession *session);
int vault_unlock(const char *master_password, const char *username, const VaultRecord *record, VaultSession *session);
void vault_lock(VaultSession *session);
int encrypt_account(const VaultSession *session, int64_t user_id, int64_t account_id,
                    const char *site, const char *username, const char *password,
                    EncryptedAccount *encrypted);
int decrypt_account(const VaultSession *session, int64_t user_id, int64_t account_id,
                    const unsigned char *ciphertext, size_t ciphertext_length,
                    const unsigned char *nonce, size_t nonce_length,
                    const unsigned char *tag, size_t tag_length,
                    char **site, char **username, char **password);
void encrypted_account_clear(EncryptedAccount *encrypted);

#endif
