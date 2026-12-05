/* 64 位 ret2shellcode：用 mprotect 把 bss 所在页改成 RWX，现代 Ubuntu 可用 */
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>

char buf2[104];

int main(void) {
    char src[104];
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stdin, NULL, _IOLBF, 0);

    void *addr = (void *)((unsigned long)buf2 & -(long)getpagesize());
    if (mprotect(addr, getpagesize(), PROT_READ | PROT_WRITE | PROT_EXEC) >= 0) {
        puts("No system for you this time !!!");
        printf("buf2 address: %p\n", buf2);
        gets(src);                       /* 漏洞点 */
        strncpy(buf2, src, 0x64u);       /* 把 payload 前 100 字节复制到 RWX 的 buf2 */
        printf("bye bye ~");
        return 0;
    }
    perror("mprotect failed");
    return 1;
}
