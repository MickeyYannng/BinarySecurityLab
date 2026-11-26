# 实验 01 ret2text 记录

| 项目 | 记录 |
| --- | --- |
| 日期 | 2026 年 11 月 26 日 |
| 样本 | [binaries/ret2text](../binaries/ret2text) |
| SHA-256 | `edf54bc12bb24c98527541034f447569b432e49433f386ec066b9c8b9435e2c5` |
| 环境 | Ubuntu 24.04.5 LTS on WSL2，内核 6.6.87.2，glibc 2.39，GNU readelf 2.42 |
| 原始证据 | [evidence/01_ret2text_elf.txt](../evidence/01_ret2text_elf.txt) |
| 本轮范围 | 静态检查样本与读取内核配置。未启动样本，未验证运行时行为 |

## 检查过程

在 `Ubuntu-BinarySecurityLab` 的项目目录中使用 `sha256sum` 核对样本。用 `file` 和 `readelf -hW` 核对文件格式、架构与 ELF 类型。用 `readelf -lW` 查看装载段及权限，用 `readelf -dW` 查看动态链接信息，用 `readelf --dyn-syms -W` 检查输入函数与常见栈保护符号。最后读取 `/proc/sys/kernel/randomize_va_space` 记录环境设置。

## 观察结果

| 项目 | 实测证据 | 结论 |
| --- | --- | --- |
| ELF 格式 | `ELF32`、小端、Intel 80386，含调试信息且未剥离符号 | 这是 32 位 x86 样本 |
| 动态链接 | `INTERP` 指向 `/lib/ld-linux.so.2`，`NEEDED` 列出 `libc.so.6` | 样本声明依赖 32 位动态加载器和 C 运行库 |
| 栈执行权限 | `GNU_STACK` 为 `RW`，无执行标志；两个 `LOAD` 段分别为 `R E` 和 `RW` | 样本声明栈不可执行，列出的装载段无同时可写、可执行的段 |
| PIE | 主程序类型为 `EXEC` | 主程序未启用 PIE |
| RELRO | 存在 `GNU_RELRO`，动态段未显示 `BIND_NOW` 或等效标志 | Partial RELRO |
| 栈 Canary | `checksec` 显示 `No canary found`，动态符号表未见常见的 `__stack_chk_fail` 或 `__stack_chk_guard` | 静态检查未检测到 Canary |
| ASLR | 内核参数 `randomize_va_space` 为 `2` | 当前内核启用完整用户态地址随机化策略。该设置与主程序的 PIE 状态分别记录 |
| 输入风险 | 动态符号表导入 `gets@GLIBC_2.0`，静态检查在 `main` 中确认了 1 处对 `gets@plt` 的直接调用 | 程序的输入路径使用了无法接收目标缓冲区容量的函数 |

## 输入路径复核

使用 `objdump -d --disassemble=main binaries/ret2text` 检查 `main`，仅汇总指向 `gets@plt` 的直接调用。终端输出如下。

```text
Direct calls from main to gets@plt: 1
```

图 3 中的动态符号说明样本导入了 `gets`。上述复核进一步确认 `main` 中存在实际调用。样本未启动，静态证据支持的是无界输入风险。

## 报告可用结论

课件第 17 页将 NX 作为观察重点。对本地附件应按实测结果写为「栈不可执行，主程序未启用 PIE，启用 Partial RELRO」。内核启用 ASLR 仍可影响共享库和栈等区域，主程序的 PIE 状态需单独说明。

修复应从输入边界入手。可使用接收缓冲区容量的接口（如 `fgets`），并显式处理超长输入、读取失败和换行。NX 限制可执行内存的权限，Canary、PIE 和 Full RELRO 提供额外防护。修复后可用正常输入、达到允许长度的输入、超长输入、EOF 和读取失败检查行为。

## 截图与演示证据

通过可见的 Windows Terminal 窗口现场执行 `file`、`checksec` 和 `readelf`。使用的是 Ubuntu 软件包 `checksec 2.6.0-2`。窗口按下 Enter 切换到下一屏，可手动截取命令和对应结果。

| 截图 | 保留的输出 | 建议图注 |
| --- | --- | --- |
| 图 1 | `file` 的 ELF32 x86 结果，以及 `checksec` 整行 | ret2text 样本架构与保护机制总览 |
| 图 2 | `GNU_STACK` 的 `RW`、`GNU_RELRO` 以及无匹配的动态绑定标志 | ret2text 栈执行权限与 Partial RELRO 的判定依据 |
| 图 3（可选） | `gets@GLIBC_2.0` 和内核参数 `2` | ret2text 的输入函数导入与 WSL2 内核 ASLR 设置 |

已手动截取三张图，当前项目中尚未找到图片文件。归档时可按顺序保存为 `evidence/01_ret2text_checksec.png`、`evidence/01_ret2text_readelf.png` 和 `evidence/01_ret2text_gets_aslr.png`。图 1 与图 2 支撑防护结论，图 3 支撑符号导入与环境设置。课件另要求提交 MP4，静态检查可作为后续演示的一部分。
