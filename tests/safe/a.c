#include <stdio.h>
#include <string.h>
/* gets(x); strcpy(a, b); */
static const char *fmt = "%s\n";
#define MSG "hi %d\n"
void show(const char *name) {
    char b[16];
    snprintf(b, sizeof b, "%s", name);
    strcpy(b, "ok");
    printf("%s", b);
    printf(MSG, 1);
    system("ls -l");
    puts("system(cmd) gets(line)");
    char *p = malloc(4);
    if (!p) { free(p); return; }
    free(p);
    p = NULL;
    for (struct n *c = head, *nx; c; c = nx) { nx = c->next; free(c); }
}
