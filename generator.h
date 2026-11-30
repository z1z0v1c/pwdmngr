#ifndef HEADER_FILE_GENERATOR_H
#define HEADER_FILE_GENERATOR_H

extern int is_password_generated;
extern char *generated_password;

int generate_password(void);
void free_password(void);

#endif
