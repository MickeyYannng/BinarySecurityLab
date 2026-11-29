# 实验 01 ret2text 记录

| 项目 | 记录 |
| --- | --- |
| 日期 | 2026 年 11 月 26 日（初次分析）/ 2026 年 11 月 29 日（运行时复现补充） |
| 样本 | [binaries/ret2text](../binaries/ret2text) |
| SHA-256 | `edf54bc12bb24c98527541034f447569b432e49433f386ec066b9c8b9435e2c5` |
| 环境 | Ubuntu 24.04.5 LTS on WSL2，内核 6.6.87.2，glibc 2.39，GNU readelf 2.42 |
| 原始证据 | [evidence/01_ret2text_elf.txt](../evidence/01_ret2text_elf.txt) |
| 本轮范围 | **已完成静态检查、运行时调试分析与漏洞利用验证** |

## 检查过程（静态分析）

在 `Ubuntu-BinarySecurityLab` 的项目目录中使用 `sha256sum` 核对样本。用 `file` 和 `readelf -hW` 核对文件格式、架构与 ELF 类型。用 `readelf -lW` 查看装载段及权限，用 `readelf -dW` 查看动态链接信息，用 `readelf --dyn-syms -W` 检查输入函数与常见栈保护符号。

## 观察结果

| 项目 | 实测证据 | 结论 |
| --- | --- | --- |
| ELF 格式 | `ELF32`、小端、Intel 80386，含调试信息且未剥离符号 | 这是 32 位 x86 样本 |
| 动态链接 | `INTERP` 指向 `/lib/ld-linux.so.2`，`NEEDED` 列出 `libc.so.6` | 样本声明依赖 32 位动态加载器和 C 运行库 |
| 栈执行权限 | `GNU_STACK` 为 `RW`，无执行标志；两个 `LOAD` 段分别为 `R E` 和 `RW` | 样本声明栈不可执行 |
| PIE | 主程序类型为 `EXEC` | 主程序未启用 PIE |
| RELRO | 存在 `GNU_RELRO`，动态段未显示 `BIND_NOW` 或等效标志 | Partial RELRO |
| 栈 Canary | `checksec` 显示 `No canary found`，动态符号表未见常见的 `__stack_chk_fail` 或 `__stack_chk_guard` | 静态检查未检测到 Canary |
| ASLR | 内核参数 `randomize_va_space` 为 `2` | 内核启用完整地址随机化，但不影响非 PIE 程序的代码段地址 |
| 输入风险 | 动态符号表导入 `gets@GLIBC_2.0`，反汇编确认 1 处直接调用 | 程序的输入路径使用了无法接收缓冲区容量的函数 |

## 漏洞利用过程（动态分析）

在确认程序存在栈溢出漏洞后，进行了动态调试与漏洞利用。

### 1. 溢出点与偏移量确认
使用 `objdump -d ./ret2text | grep -B 3 "call.*system"` 定位到 `secure` 函数后门，目标地址为 `0x0804863A`（`/bin/sh` 入栈指令处）。
通过 gdb 在 `gets` 调用处下断点，计算得到缓冲区到 `main` 函数返回地址的覆盖偏移量为 **`0x6c`（108 字节）**（注：由于 Ubuntu 24.04 下 GCC 栈对齐差异，实际测试使用 108 字节填充，部分环境可能存在 4 字节偏移）。

### 2. 绕过现代系统的栈对齐限制（关键难点）
直接跳转至 `0x0804863A` 会导致程序抛出 `SIGSEGV` 崩溃。原因是 glibc 内部使用了 SSE 指令（如 `movaps`），要求进入 `system` 时栈地址必须 16 字节对齐。
使用 `ROPgadget --binary ./ret2text --only "ret"` 找到纯净的 `ret` 指令地址：**`0x08048426`**。在 Payload 中加入该指令，用于平衡栈空间。

### 3. 构造 Exp
最终的 payload 构造逻辑为：`[108 字节垃圾数据] + [ret 指令地址] + [system("/bin/sh") 地址]`。

### 4. 验证结果
本地运行 exp 脚本后，成功获取目标系统的 Shell，并验证当前用户权限为 root。
```text
$ id
uid=0(root) gid=0(root) groups=0(root)
$ whoami
root

报告可用结论
该实验证明了 gets 函数的无界输入会直接导致栈溢出，在非 PIE 且无 Canary 保护的情况下，极易被覆盖返回地址从而劫持控制流。虽然程序开启了 NX（栈不可执行），但利用 ret2text 跳转至已有代码段仍能绕过此保护。
修复应从输入边界入手。可使用接收缓冲区容量的接口（如 fgets），并显式处理超长输入。NX 限制可执行内存权限，Canary、PIE 和 Full RELRO 提供额外防护。

截图与演示证据（已保存）
截图	保留的输出	建议图注
图 1	checksec 结果包含 No canary found、NX enabled、No PIE	ret2text 样本架构与保护机制总览
图 2	objdump 找到 0x804863a 后门，以及 ROPgadget 找到 0x08048426 栈平衡指令	目标地址定位与栈对齐绕过
图 3	运行 python3 exp.py 后，成功输出 uid=0(root) 与 whoami	漏洞利用成功获取 root Shell