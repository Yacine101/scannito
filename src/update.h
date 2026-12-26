/* Keeps the program itself, and so its built-in rules, current with its GitHub repository. */
#ifndef SC_UPDATE_H
#define SC_UPDATE_H
#include "util.h"

typedef enum { UP_CURRENT, UP_DONE, UP_MANUAL, UP_LEFT, UP_FAILED } UpState;
/* UP_MANUAL: the user has to finish it. UP_LEFT: this copy is not ours to replace.
 * msg gets one sentence; cmd gets a command to run, or stays empty. dir is the data directory. */
UpState self_update(const char *dir, Buf *msg, Buf *cmd);
const char *build_commit(void); /* commit this was built from; "" if unknown, ends in "+" if it had local changes */
#endif
