#ifndef HEADER_FILE_GENERATOR_H
#define HEADER_FILE_GENERATOR_H

struct Application;

int generate_password(struct Application *app);
void free_password(struct Application *app);

#endif
