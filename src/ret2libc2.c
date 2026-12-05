/* ret2libc2：无 "/bin/sh"，需先调用 gets 把字符串写入 bss */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

char buf2[100];

void secure(void) {
    system("echo nothing");
}

int main(void) {
    char s[100];
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stdin, NULL, _IOLBF, 0);
    puts("RET2LIBC 2 >_<");
    gets(s);
    strncpy(buf2, s, 0x64u);
    return 0;
}
