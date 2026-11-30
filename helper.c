#include <openssl/evp.h>
#include <openssl/crypto.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>
#include <unistd.h>
#include "application.h"
#include "helper.h"

static char get_char()
{
    char character = 0;
    struct termios old_attributes = {0};

    // Get the current terminal I/O attributes
    if (tcgetattr(0, &old_attributes) < 0)
    {
        perror("Can't get terminal I/O attributes.");
    }

    // Disable canonical input mode (line by line).
    old_attributes.c_lflag &= ~ICANON;

    // Disable the display of entered characters
    old_attributes.c_lflag &= ~ECHO;

    // Read only one character at the time
    old_attributes.c_cc[VMIN] = 1;

    // No timeout
    old_attributes.c_cc[VTIME] = 0;

    // Replace the terminal I/O attributes
    if (tcsetattr(0, TCSANOW, &old_attributes) < 0)
    {
        perror("Can't set terminal I/O attributes.");
    }

    // Read a single character
    if (read(0, &character, 1) < 0)
        perror("Can't read a character.");

    // Restore the old attributes
    old_attributes.c_lflag |= ICANON;
    old_attributes.c_lflag |= ECHO;
    if (tcsetattr(0, TCSADRAIN, &old_attributes) < 0)
    {
        perror("Can't set terminal I/O attributes.");
    }

    return character;
}

void free_all(int count, ...)
{
    va_list args;

    // Initialize the variable argument list
    va_start(args, count);

    // Iterate over the arguments and add them to the total
    for (int i = 0; i < count; i++)
    {
        char *ptr = va_arg(args, char *);
        if (ptr != NULL)
        {
            free(ptr);
        }
    }

    // Clean up the variable argument list
    va_end(args);
}

int *get_int(char *message)
{
    int *num;

    // Loop until number is entered
    while (1)
    {
        num = (int *)malloc(sizeof(int));

        printf("%s", message);

        // Scan the input and exit if a number is entered
        if (scanf("%d", num) == 1)
        {
            break;
        }

        free(num);

        int c;
        while ((c = getchar()) != '\n' && c != EOF)
            ;
    }

    return num;
}

char *get_password(char *message, int len)
{
    char *password = malloc(len + 1);
    int i = 0;

    printf("%s", message);
    fflush(stdout);

    while (1)
    {
        // Get single character
        char c = get_char();

        // Break the loop if the user has pressed enter
        if (c == '\n' || c == '\r')
        {
            password[i] = 0;
            break;
        }

        // User has pressed backspace or delete
        if (c == 127 || c == 8)
        {
            if (i > 0)
            {
                printf("\b \b");
                i--;
            }
        }
        else // Save the character and mask it with an asterisk
        {
            password[i] = c;
            i++;
            printf("*");
            fflush(stdout);
        }
    }

    printf("%s", "\n");

    return password;
}

char *get_string(char *message, int len)
{
    char *str = malloc(len + 1);

    printf("%s", message);

    scanf("%s", str);

    return str;
}

#define SCRYPT_SALT_LENGTH 16
#define SCRYPT_KEY_LENGTH 32
#define SCRYPT_RECORD_LENGTH 101
#define SCRYPT_N 32768
#define SCRYPT_R 8
#define SCRYPT_P 1
#define SCRYPT_MAX_MEMORY (64 * 1024 * 1024)

static int secure_random_bytes(unsigned char *bytes, int length)
{
    if (RAND_priv_bytes(bytes, length) == 1)
        return 0;

    if (RAND_bytes(bytes, length) == 1)
        return 0;

    return -1;
}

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

void print_accounts(Account *user_accounts, int size)
{
    int max_id_width = strlen("Id");
    int max_site_width = strlen("Site");
    int max_username_width = strlen("Username");
    int max_password_width = strlen("Password");

    // Determine maximum column widths
    for (int i = 0; i < size; i++)
    {
        int id_width = snprintf(NULL, 0, "%d", user_accounts[i].id);
        if (id_width > max_id_width)
        {
            max_id_width = id_width;
        }

        int site_width = strlen(user_accounts[i].site);
        if (site_width > max_site_width)
        {
            max_site_width = site_width;
        }

        int username_width = strlen(user_accounts[i].username);
        if (username_width > max_username_width)
        {
            max_username_width = username_width;
        }

        int password_width = strlen(user_accounts[i].password);
        if (password_width > max_password_width)
        {
            max_password_width = password_width;
        }
    }

    // Allocate memory for the arrays and initialize all the characters with dashes
    char *id_dashes = malloc(max_id_width + 1);
    memset(id_dashes, '-', max_id_width);       
    id_dashes[max_id_width] = '\0';

    char *site_dashes = malloc(max_site_width + 1);
    memset(site_dashes, '-', max_site_width);
    site_dashes[max_site_width] = '\0';

    char *username_dashes = malloc(max_username_width + 1);
    memset(username_dashes, '-', max_username_width);
    username_dashes[max_username_width] = '\0';

    char *password_dashes = malloc(max_password_width + 1);
    memset(password_dashes, '-', max_password_width);
    password_dashes[max_password_width] = '\0';

    // Print the table with dynamically adjusted column widths
    printf("\n\t+----+-%*s-+-%*s-+-%*s-+-%*s-+", 
            max_id_width, id_dashes, max_site_width, site_dashes, max_username_width,
            username_dashes, max_password_width, password_dashes);

    printf("\n\t| %-2s | %-*s | %-*s | %-*s | %-*s |",
            "No", max_id_width, "Id", max_site_width, "Site", max_username_width, 
            "Username", max_password_width, "Password");

    printf("\n\t+----+-%*s-+-%*s-+-%*s-+-%*s-+",
            max_id_width, id_dashes, max_site_width, site_dashes, max_username_width, 
            username_dashes, max_password_width, password_dashes);

    for (int i = 0; i < size; i++)
    {
        printf("\n\t| %-2d | %-*d | %-*s | %-*s | %-*s |", 
                i + 1, max_id_width, user_accounts[i].id, max_site_width, user_accounts[i].site,
                max_username_width, user_accounts[i].username, max_password_width, user_accounts[i].password);

        free(user_accounts[i].site);
        free(user_accounts[i].username);
        free(user_accounts[i].password);
    }

    printf("\n\t+----+-%*s-+-%*s-+-%*s-+-%*s-+",
            max_id_width, id_dashes, max_site_width, site_dashes, max_username_width,
            username_dashes, max_password_width, password_dashes);

    printf("%s", "\n");

    free_all(4, id_dashes, site_dashes, username_dashes, password_dashes);
}
