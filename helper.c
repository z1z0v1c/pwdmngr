#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>
#include <unistd.h>
#include <openssl/crypto.h>
#include "application.h"
#include "helper.h"

static int get_char(void)
{
    int character;
    struct termios old_attributes = {0};

    if (!isatty(STDIN_FILENO))
    {
        character = getchar();
        if (character == EOF && ferror(stdin))
            perror("Can't read a character.");
        return character;
    }

    if (tcgetattr(STDIN_FILENO, &old_attributes) < 0)
    {
        perror("Can't get terminal I/O attributes.");
        return EOF;
    }

    struct termios password_attributes = old_attributes;
    password_attributes.c_lflag &= ~(ICANON | ECHO);
    password_attributes.c_cc[VMIN] = 1;
    password_attributes.c_cc[VTIME] = 0;

    if (tcsetattr(STDIN_FILENO, TCSANOW, &password_attributes) < 0)
    {
        perror("Can't set terminal I/O attributes.");
        return EOF;
    }

    character = getchar();

    if (tcsetattr(STDIN_FILENO, TCSADRAIN, &old_attributes) < 0)
    {
        perror("Can't restore terminal I/O attributes.");
        return EOF;
    }

    if (character == EOF && ferror(stdin))
        perror("Can't read a character.");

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
            OPENSSL_cleanse(ptr, strlen(ptr) + 1);
            free(ptr);
        }
    }

    // Clean up the variable argument list
    va_end(args);
}

int get_int(const char *message, int *result)
{
    if (message == NULL || result == NULL)
        return -1;

    while (1)
    {
        char input[128];

        printf("%s", message);
        fflush(stdout);

        if (fgets(input, sizeof(input), stdin) == NULL)
        {
            if (ferror(stdin))
                perror("Could not read integer input");
            else
                fprintf(stderr, "End of input while reading integer.\n");
            return -1;
        }

        if (ferror(stdin))
        {
            perror("Could not read integer input");
            return -1;
        }

        if (strchr(input, '\n') == NULL && !feof(stdin))
        {
            int c;
            while ((c = getchar()) != '\n' && c != EOF)
                ;
            if (ferror(stdin))
            {
                perror("Could not discard excess integer input");
                return -1;
            }
            fprintf(stderr, "Invalid integer. Please try again.\n");
            continue;
        }

        errno = 0;
        char *end = NULL;
        long value = strtol(input, &end, 10);
        int no_digits = end == input;
        while (end != NULL && isspace((unsigned char)*end))
            end++;

        if (no_digits || errno == ERANGE || value < INT_MIN || value > INT_MAX ||
            end == NULL || *end != '\0')
        {
            fprintf(stderr, "Invalid integer. Please try again.\n");
            continue;
        }

        *result = (int)value;
        return 0;
    }
}

char *get_password(char *message, int len)
{
    if (len <= 0)
        return NULL;

    char *password = malloc((size_t)len + 1);
    if (password == NULL)
        return NULL;

    size_t i = 0;
    int too_long = 0;

    printf("%s", message);
    fflush(stdout);

    while (1)
    {
        // Get single character
        int c = get_char();

        if (c == EOF)
        {
            OPENSSL_cleanse(password, (size_t)len + 1);
            free(password);
            return NULL;
        }

        // Break the loop if the user has pressed enter
        if (c == '\n' || c == '\r')
        {
            break;
        }

        // User has pressed backspace or delete
        if (c == 127 || c == 8)
        {
            if (i > 0)
            {
                printf("\b \b");
                i--;
                password[i] = '\0';
            }
        }
        else if (i < (size_t)len)
        {
            password[i] = (char)c;
            i++;
            printf("*");
            fflush(stdout);
        }
        else
        {
            too_long = 1;
        }
    }

    printf("%s", "\n");

    if (too_long)
    {
        fprintf(stderr, "Password exceeds the maximum length of %d characters.\n", len);
        OPENSSL_cleanse(password, (size_t)len + 1);
        free(password);
        return NULL;
    }

    password[i] = '\0';
    return password;
}

char *get_string(const char *message, int len)
{
    if (message == NULL || len <= 0 || len > INT_MAX - 2)
    {
        fprintf(stderr, "Invalid maximum string length.\n");
        return NULL;
    }

    char *str = malloc((size_t)len + 2);
    if (str == NULL)
    {
        perror("Could not allocate input buffer");
        return NULL;
    }

    printf("%s", message);
    fflush(stdout);

    if (fgets(str, len + 2, stdin) == NULL)
    {
        if (ferror(stdin))
            perror("Could not read input");
        else
            fprintf(stderr, "End of input while reading string.\n");
        OPENSSL_cleanse(str, (size_t)len + 2);
        free(str);
        return NULL;
    }
    if (ferror(stdin))
    {
        perror("Could not read input");
        OPENSSL_cleanse(str, (size_t)len + 2);
        free(str);
        return NULL;
    }

    char *newline = strchr(str, '\n');
    size_t input_length = newline == NULL ? strlen(str) : (size_t)(newline - str);
    if (newline != NULL)
        *newline = '\0';

    if (input_length > (size_t)len)
    {
        if (newline == NULL)
        {
            int c;
            while ((c = getchar()) != '\n' && c != EOF)
                ;
            if (ferror(stdin))
                perror("Could not discard excess input");
        }

        fprintf(stderr, "Input exceeds the maximum length of %d characters.\n", len);
        OPENSSL_cleanse(str, (size_t)len + 2);
        free(str);
        return NULL;
    }

    return str;
}

int print_accounts(Account *user_accounts, int size, int reveal_passwords)
{
    if (size < 0 || (size > 0 && user_accounts == NULL))
    {
        fprintf(stderr, "Invalid account list.\n");
        return -1;
    }

    int max_id_width = strlen("Id");
    int max_site_width = strlen("Site");
    int max_username_width = strlen("Username");
    int max_password_width = strlen("Password");

    // Determine maximum column widths
    for (int i = 0; i < size; i++)
    {
        int id_width = snprintf(NULL, 0, "%lld", (long long)user_accounts[i].id);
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

        int password_width = reveal_passwords
                                 ? (int)strlen(user_accounts[i].password)
                                 : (int)strlen("[hidden]");
        if (password_width > max_password_width)
        {
            max_password_width = password_width;
        }
    }

    char *id_dashes = malloc(max_id_width + 1);
    char *site_dashes = malloc(max_site_width + 1);
    char *username_dashes = malloc(max_username_width + 1);
    char *password_dashes = malloc(max_password_width + 1);
    if (id_dashes == NULL || site_dashes == NULL ||
        username_dashes == NULL || password_dashes == NULL)
    {
        fprintf(stderr, "Could not allocate account table formatting.\n");
        free(id_dashes);
        free(site_dashes);
        free(username_dashes);
        free(password_dashes);
        return -1;
    }

    memset(id_dashes, '-', max_id_width);
    id_dashes[max_id_width] = '\0';

    memset(site_dashes, '-', max_site_width);
    site_dashes[max_site_width] = '\0';

    memset(username_dashes, '-', max_username_width);
    username_dashes[max_username_width] = '\0';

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
        printf("\n\t| %-2d | %-*lld | %-*s | %-*s | %-*s |",
               i + 1, max_id_width, (long long)user_accounts[i].id,
               max_site_width, user_accounts[i].site,
               max_username_width, user_accounts[i].username,
               max_password_width, reveal_passwords ? user_accounts[i].password : "[hidden]");
    }

    printf("\n\t+----+-%*s-+-%*s-+-%*s-+-%*s-+",
           max_id_width, id_dashes, max_site_width, site_dashes, max_username_width,
           username_dashes, max_password_width, password_dashes);

    printf("%s", "\n");

    free_all(4, id_dashes, site_dashes, username_dashes, password_dashes);
    return 0;
}
