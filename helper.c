#include <openssl/crypto.h>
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
        char c = get_char();

        if (c == '\0')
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
            password[i] = c;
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

char *get_string(char *message, int len)
{
    char *str = malloc(len + 1);

    printf("%s", message);

    scanf("%s", str);

    return str;
}

void print_accounts(Account *user_accounts, int size, int reveal_passwords)
{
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

        int password_width = reveal_passwords ? (int)strlen(user_accounts[i].password) : (int)strlen("[hidden]");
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
        printf("\n\t| %-2d | %-*lld | %-*s | %-*s | %-*s |",
                i + 1, max_id_width, (long long)user_accounts[i].id,
                max_site_width, user_accounts[i].site,
                max_username_width, user_accounts[i].username,
                max_password_width, reveal_passwords ? user_accounts[i].password : "[hidden]");

        OPENSSL_cleanse(user_accounts[i].site, strlen(user_accounts[i].site));
        OPENSSL_cleanse(user_accounts[i].username, strlen(user_accounts[i].username));
        OPENSSL_cleanse(user_accounts[i].password, strlen(user_accounts[i].password));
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
