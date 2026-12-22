#include <stdio.h>
#include <stdlib.h>
#include <string.h>
void greet(const char *name) {
    char b[16];
    strcpy(b, name); /* EXPECT CWE-120 */
    printf(b); /* EXPECT CWE-134 */
}
int main(int argc, char **argv) {
    char line[64], cmd[128];
    gets(line); /* EXPECT CWE-242 */
    snprintf(cmd, sizeof cmd, "ls %s", argv[1]);
    system(cmd); /* EXPECT CWE-78 */
    FILE *f = fopen(argv[1], "r");
    recv(sock, line, 64, 0);
    unlink(line); /* EXPECT CWE-22 */
    char *p = malloc(10);
    free(p);
    p[0] = 'x'; /* EXPECT CWE-416 */
    char *q = malloc(10);
    free(q);
    free(q); /* EXPECT CWE-415 */
    return f != NULL;
}
