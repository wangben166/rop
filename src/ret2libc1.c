/* ret2libc1：ELF 中同时有 system@plt 和 "/bin/sh" 字符串 */
#include <stdio.h>
#include <stdlib.h>

void secure(void) {
    system("/bin/sh");       /* 保证 system 被链接，且 rodata 中存在 /bin/sh */
}

int main(void) {
    char s[100];
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stdin, NULL, _IOLBF, 0);
    puts("RET2LIBC >_<");
    gets(s);                 /* 漏洞点 */
    return 0;
}
