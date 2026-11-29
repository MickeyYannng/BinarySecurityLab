/* 课程实验用 ret2dlresolve 靶场 (64 位, No RELRO)
 *
 * 提供两个原语（模拟真实题目中常见的组合）：
 *   1) 任意 8 字节写：程序先让攻击者给出目标地址，再向该地址写 8 字节；
 *   2) 栈溢出：0x80 字节缓冲区，read 0x200 字节。
 *
 * 只导入 read/puts/setvbuf，没有 system，也没有 "/bin/sh"。
 * 另以内联汇编预留一个 pop rdi; ret gadget（真实题目中由编译器自然产生，
 * 这里为了让实验聚焦 ret2dlresolve 本体而显式提供）。
 */
#include <unistd.h>
#include <stdio.h>

char stage[0x200];          /* 攻击者可写：放置伪造字符串 */

__asm__(".section .text\n"
        ".global gadget_pop3\n"
        ".type gadget_pop3,@function\n"
        "gadget_pop3:\n"
        "  pop %rdi\n"
        "  pop %rsi\n"
        "  pop %rdx\n"
        "  ret\n"
        ".global gadget_pop_rdi\n"
        ".type gadget_pop_rdi,@function\n"
        "gadget_pop_rdi:\n"
        "  pop %rdi\n"
        "  ret\n"
        ".previous\n");

int main(void)
{
    char buf[0x80];
    long *dst;

    setvbuf(stdout, 0, 2, 0);
    setvbuf(stdin, 0, 2, 0);
    puts("welcome to dlresolve lab");

    read(0, stage, 0x200);      /* (1) 填充 stage */
    read(0, &dst, 8);           /* (2) 读入目标地址 */
    read(0, dst, 8);            /* (3) 向目标地址写 8 字节 */
    read(0, buf, 0x200);        /* (4) 栈溢出 */

    return 0;
}
