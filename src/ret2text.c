/* ret2text：源码重建，对应 CTF-Wiki bamboofox-ret2text */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

void secure(void) {
    int input;
    int secret;
    srand(time(NULL));
    secret = rand();
    scanf("%d", &input);
    if (input == secret) {
        system("/bin/sh");
    }
}

int main(void) {
    char s[100];
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stdin, NULL, _IOLBF, 0);
    puts("There is something amazing here, do you know anything?");
    gets(s);                 /* 漏洞点：无长度检查 */
    printf("Maybe I will tell you next time !");
    return 0;
}
