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

当前进度：实验 01 ret2text、02 ret2shellcode、03 ret2syscall 已完成，分别留有 [记录](docs/实验01-ret2text记录.md)、[记录](docs/实验02-ret2shellcode记录.md) 与 [记录](docs/实验03-ret2syscall记录.md)；下一题从 ret2libc1 开始。
