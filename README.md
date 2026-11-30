# pwdmngr

![GitHub Workflow Status](https://img.shields.io/github/actions/workflow/status/z1z0v1c/pwdmngr/makefile.yml?branch=main)
![Valgrind](https://img.shields.io/badge/valgrind-%20checked-success)
![Last Commit](https://img.shields.io/github/last-commit/z1z0v1c/pwdmngr)

A simple password management tool written in **C** that uses **SQLite** for data
storage. Developed for **Linux** systems as a learning project.

[![C](https://img.shields.io/badge/language-C-darkgrey.svg)](https://en.wikipedia.org/wiki/C_(programming_language))
[![SQLite](https://img.shields.io/badge/database-SQLite-blue.svg)](https://www.sqlite.org/)
[![Linux](https://img.shields.io/badge/platform-Linux-red.svg)](https://www.linux.org/)

## Features

- User registration and login system with credential validation
- Master passwords use scrypt to derive a verifier and a key-encryption key
- Account site names, usernames, and passwords are encrypted with AES-256-GCM
- A random per-user data key is wrapped by the master-password-derived key
- Password generation with customizable options:
  - Configurable password length
  - Character type selection
- Account management:
  - Save new accounts
  - Edit existing accounts
  - Delete accounts
  - List all stored accounts
- Option to use generated passwords or custom ones
- Generated passwords stay hidden unless explicitly revealed; revealing displays
  them in terminal output
- Stored account passwords are hidden in listings unless explicitly revealed
- Memory leak detection through Valgrind integration

## Project Structure

The application includes the following files:

| Source file   | Header file    | Description                                    |
|---------------|----------------|------------------------------------------------|
| main.c        | -              | Entry point, database setup, and main menu     |
| application.c | application.h  | User-facing application operations             |
| password.c    | password.h     | Key derivation and AES-GCM encryption          |
| database.c    | database.h     | Database operations                            |
| models.c      | models.h       | Account/user data structures and cleanup       |
| helper.c      | helper.h       | Input, memory management, and account display  |
| generator.c   | generator.h    | Password generation                            |

Additional files:
- `database.sql`: SQL schema for database creation
- `Makefile`: Builds the project

## Error Handling

- Provides clear notifications for login errors, specifying which credential is incorrect
- Attempting to use an ungenerated password will notify the user and cancel changes
- Trying to edit a non-existent account will show a warning
- Deleting a non-existent account fails silently
- Memory is managed properly in all edge cases

## Requirements & Installation

1. Install the development dependencies automatically:

   ```bash
   make install
   ```

   This supports Fedora, Debian/Ubuntu, Arch Linux, and openSUSE/SLES.

   To also install Valgrind:

   ```bash
   make install INCLUDE_VALGRIND=1
   ```

   The optional flag also accepts `true` or `yes`.

   The application initializes the encrypted `users` and `accounts` schema on
   startup, including when `pwdmngr.db` is a new or empty file.

   Existing databases using the previous plaintext account schema are not migrated.
   Back up any database you need to keep; only replace it with a fresh database if
   its data is disposable.

2. Build and run the application:

   ```bash
   make
   ./pwdmngr
   ```

3. (Optional) Run with Valgrind for memory leak detection:
   ```bash
   make valgrind
   ```

   Results will be available in `valgrind.log` after exiting the application.
