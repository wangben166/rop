/* ret2syscall：源码重建 */
#include <stdio.h>

int main(void) {
    char s[100];
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stdin, NULL, _IOLBF, 0);
    puts("This time, no system() and NO SHELLCODE!!!");
    puts("What do you plan to do?");
    gets(s);                 /* 漏洞点 */
    return 0;
}
