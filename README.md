# BinarySecurityLab

《软件与系统安全》实验 2A 工作区。课程要求、选题口径和提交清单见 [实验 2A 计划](docs/实验2A计划.md)。

| 路径 | 用途 |
| --- | --- |
| `binaries/` | 已提供的六个基础案例原始 ELF 文件 |
| `experiments/01_ret2text/` 至 `experiments/06_ret2libc3/` | 基础案例预留目录 |
| `experiments/07_advanced/01_medium_ret2csu/` | 中级案例 ret2csu |
| `experiments/07_advanced/02_advanced_ret2dlresolve/` | 高级案例 ret2dlresolve |
| `binaries/advanced/` | 中级和高级附件存放目录 |
| `evidence/` | 环境记录、日志和截图 |
| `docs/` | 实验计划、分析与报告 |
| `scripts/` | 环境检查及测试脚本预留目录 |
| `.lab-env/` | E 盘本地环境文件，已加入 Git 忽略 |

当前进度：实验 01 ret2text、02 ret2shellcode、03 ret2syscall、04 ret2libc1、05 ret2libc2、06 ret2libc3 已全部完成，各自留有记录（见 `docs/`）；基础案例收官，下一题进入进阶（ret2csu 或 ret2dlresolve）。
