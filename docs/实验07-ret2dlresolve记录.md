# 实验 07（高级 ROP）ret2dlresolve 记录

| 项目 | 记录 |
| --- | --- |
| 日期 | 2026 年 11 月 29 日 |
| 选题依据 | 课件第 5 页："高级的 ROP 题目任选其一，写出实验过程"（CTF-Wiki `x86/advanced-rop` 中的 ret2dlresolve） |
| 参考条目 | <https://ctf-wiki.org/pwn/linux/user-mode/stackoverflow/x86/advanced-rop/ret2dlresolve/> |
| 附件样本 | [experiments/07_advanced/02_advanced_ret2dlresolve/blinkroot](../experiments/07_advanced/02_advanced_ret2dlresolve/blinkroot)（2015 HITCON Quals）、随附 `libc.so.6`（glibc 2.27） |
| 自建靶场 | [lab/dlresolve_lab.c](../experiments/07_advanced/02_advanced_ret2dlresolve/lab/dlresolve_lab.c) + `lab/dlresolve_lab`（64 位、No RELRO、No PIE、无 Canary） |
| 主利用脚本 | [exp_dlresolve.py](../experiments/07_advanced/02_advanced_ret2dlresolve/exp_dlresolve.py)（`--selftest` 非交互自检） |
| 证据 | [ret2dlresolve_evidence.txt](../experiments/07_advanced/02_advanced_ret2dlresolve/evidence/ret2dlresolve_evidence.txt)、[blinkroot_fake_linkmap.txt](../experiments/07_advanced/02_advanced_ret2dlresolve/evidence/blinkroot_fake_linkmap.txt) |
| 环境 | Ubuntu 24.04.5 LTS on WSL2，内核 6.6.87.2，glibc 2.39（x86_64），pwntools 4.15.1 |

## 结论

- **原理已复现并拿到 shell**：在自建 64 位靶场上，用 ret2dlresolve 让动态链接器解析出程序**从未导入**的 `execve` 并执行 `execve("/bin/sh", NULL, NULL)`，得到 `uid=0(root)` 的 shell。全程**不需要泄露 libc 地址**（证据 2）。
- **blinkroot 分析完整、机制已验证**：该样本是 64 位、No RELRO、No PIE，只有一个"16 字节写（16 字节对齐）+ 写后调用 `puts@plt`"的原语。把 `GOT[1]`（link_map 指针）改写成 data 段里的伪造 link_map 后，`_dl_fixup` 确实使用伪造的 `l_info`、自制 `l_scope` 与自制 GNU hash 完成符号查找，并按我们写入的 `st_value` 跳转（证据 1 中它跳到了 `main`）。
- **为什么 blinkroot 不在本机直接给 shell**：它只有一次写，且在调用解析器之前 `close(0/1/2)`，没有任何泄露通道；而伪造 scope 里要出现真实 libc 的 link_map（才能解析出真正的 `system`），必须已知其 ASLR 随机地址。因此在本机 glibc 2.39 上，单次写无法直接解析真实 `system`。这一点在记录里如实写明，完整取 shell 的演示放在自建靶场完成。
- 高级选题的**技术本体**（伪造重定位表项 / 修改 `.dynamic` / 伪造 link_map 三条思路）均已落到实验中：blinkroot 走思路 3，自建靶场走思路 2。

## 一、动态链接与 `_dl_runtime_resolve`

程序第一次调用某个 PLT 函数时，PLT 桩会做两件事：

```text
puts@plt:
  jmp  QWORD PTR [puts@got]     ; 未解析时指向下一条
  push 0x0                      ; 该函数在 .rela.plt 中的下标
  jmp  plt0
plt0:
  push QWORD PTR [GOT+8]        ; link_map
  jmp  QWORD PTR [GOT+16]       ; _dl_runtime_resolve
```

于是 `_dl_runtime_resolve(link_map, reloc_index)` 被调用，内部再调用 `_dl_fixup(link_map, reloc_index)`。用 gdb 反汇编本机 glibc 2.39 的 `_dl_fixup`（`ld.so` 中，`0x7ffff7fd7ae0`），可以把它读成：

```text
mov  rax,[l+0x70]      ; l_info[DT_SYMTAB] -> .dynamic 条目
mov  r8,[rax+8]        ; d_un -> 符号表地址
mov  rdx,[l+0x68]      ; l_info[DT_STRTAB] -> .dynamic 条目
mov  rdi,[rdx+8]       ; d_un -> 字符串表地址
mov  rdx,[l+0xf8]      ; l_info[DT_JMPREL] -> .dynamic 条目
mov  rdx,[rdx+8]       ; d_un -> 重定位表地址
lea  r13,[rdx+index*24] ; 重定位项 = JMPREL + index*sizeof(Rela)
mov  rsi,[r13+8]       ; r_info
mov  r14,[r13]         ; r_offset
shr  rdx,32            ; sym_index
lea  rdx,[r8+sym_index*24] ; &sym
mov  rax,[l+0x208]     ; l_info[DT_VERSYM]（注意下标是 57）
...                     ; 版本检查（l_info[57] 为 0 则跳过）
mov  rdx,[rdx]         ; sym->st_name
mov  rcx,[l+0x3c8]     ; l_scope
call _dl_lookup_symbol_x(name, l, &sym, l_scope, ...)
```

由此得到几个写利用时要用的硬事实（都已在本机核对）：

| 事实 | 值 / 位置 | 用途 |
| --- | --- | --- |
| `l_info[DT_STRTAB]` | link_map `+0x68`，指向 `.dynamic` 中的条目 | 改 `.dynamic` 即可改字符串表 |
| `l_info[DT_SYMTAB]` | `+0x70` | 伪造符号表 |
| `l_info[DT_JMPREL]` | `+0xf8` | 伪造重定位表 |
| `l_info[DT_VERSYM]` | `+0x208`（下标 57） | 置 0 跳过版本检查 |
| `l_info[DT_GNU_HASH]` | `+0x2d8`（下标 83） | scope 内查找用 |
| `l_scope` | link_map `+0x3c8` | 伪造 scope |
| 重定位项步长 | 24 字节，`reloc = JMPREL + index*24` | 64 位 Rela |
| 解析结果 | `result->l_addr + sym->st_value` | 匹配到哪个 map 就取哪个的基址 |

## 二、blinkroot：思路 3（伪造 link_map）

### 2.1 保护机制与漏洞

`checksec` 结果（证据 1）：`amd64`、**No RELRO**、**No PIE (0x400000)**、`NX enabled`、`Canary found`、未 stripped。

漏洞在 `main`：

```text
40059d: mov  rax,QWORD PTR [data]        ; rax = data[0:8] = offset
4005a4: mov  QWORD PTR [rsp],0x10        ; 固定值 0x10
4005ab: mov  esi,0x600bc8                ; data+8
4005b1: lea  rdx,[rax+0x600bc0]          ; dst = data + offset（须 16 字节对齐）
4005b8: movlps xmm0,[rsp]                ; xmm0 低 8 字节 = 0x10
4005bc: movhps xmm0,[rsi]                ; xmm0 高 8 字节 = data[8:16]（可控）
4005bf: movaps [rdx],xmm0                ; 写 16 字节
4005c2: mov  edi,0x600bd0
4005c7: call puts@plt                    ; 写后唯一一次库函数调用
```

即：**向 `0x600bc0 + offset`（16 字节对齐）写 `{0x10, data[8:16]}`**，随后 `puts@plt`。而 `puts` 之前程序已经 `close(0/1/2)`，所以既没有输出也没有第二次输入。

写前的内存布局决定了唯一可行的落点：

| dst（16 对齐） | dst 处写入 0x10 的后果 | dst+8 处（可控） | 结论 |
| --- | --- | --- | --- |
| `0x600b40` | `GOT[0]`（`_DYNAMIC`）被改成 0x10，运行期无人使用 | `GOT[1]` = link_map → 改成伪造值 | **唯一可行** |
| `0x600b50` | `GOT[2]`（`_dl_runtime_resolve`）被毁 → 解析必崩 | `_exit@got` | 不可行 |
| `0x600b60` | `puts@got` = 0x10 → 调用即崩 | `__stack_chk_fail@got` | 不可行 |

`.dynamic` 的条目全部位于 `+8 (mod 16)`，`movaps` 根本写不进去，所以"思路 2 改 `.dynamic`"在 blinkroot 上不可用；只剩**改写 `GOT[1]`、让解析器拿伪造 link_map**这一条路。

### 2.2 伪造 link_map 的构造

`data`（`0x600bc0`，1024 字节）在写原语执行后仍是我们发送的内容，把 fake link_map 放在 `0x600be0`：

| 偏移 | 内容 |
| --- | --- |
| `+0x00` | `l_addr = 0` |
| `+0x40 + 5*8` | `l_info[5]` → 伪造 Dyn `{5, fake_strtab}` |
| `+0x40 + 6*8` | `l_info[6]` → 伪造 Dyn `{6, fake_symtab}` |
| `+0x40 + 23*8` | `l_info[23]` → 伪造 Dyn `{23, fake_rela - 24}`（使 `+1*24` 落在 fake_rela） |
| `+0x40 + 57*8` | `l_info[57] = 0`，跳过版本检查 |
| `+0x40 + 83*8` | `l_info[83]` → 伪造 Dyn `{GNU_HASH, fake_hash}` |
| `+0x2f8 / +0x300` | `l_searchlist = {fake_rlist, 1}`（`l_scope=0` 时的回退） |
| `+0x3c8` | `l_scope` → 自制 `r_scope_elem {r_list, 1, next=0}`，`r_list[0]` 指向 fake link_map 自身 |

再在 `data` 里补齐：fake `Elf64_Rela`（`r_offset=puts@got`、`r_info=(0<<32)|7`）、fake `Elf64_Sym`（`st_name=0`、`st_info=0x12`、`st_shndx=1`、`st_value=目标地址`）、字符串 `"system\0"`、以及一张最小 GNU hash 表（`nbuckets=1, symoffset=0, bloom_size=1, bloom/chain 全放行`）。

### 2.3 机制验证结果

用该 payload 运行（`offset = -0x80`，即把 `GOT[1]` 改成 `0x600be0`），gdb 在 `0x400550`（`main`）断下：

```text
Breakpoint 1, 0x0000000000400550 in main ()
#0  0x0000000000400550 in main ()
```

说明 `_dl_runtime_resolve(fake_link_map, 1)` 完整走了我们伪造的 `l_info`、自制 scope 和 GNU hash，把 `"system"` 匹配到 fake 符号，并按 `st_value = 0x400550` 跳转。**思路 3 的机制在 glibc 2.39 上成立。**

同一机制若想解析真实 `system`，最终地址是 `匹配到的 map->l_addr + st_value`；只有真实 libc 的 link_map 才有 `l_addr = libc 基址`。而它的地址是 ASLR 随机的，blinkroot 又没有任何泄露通道，所以单次写无法直接完成"解析真实 system"。实验里如实记录这一边界，并用自建靶场完成完整取 shell。

## 三、自建靶场：思路 2（修改 `.dynamic`）→ 真实 shell

### 3.1 靶场设计

为了让"课程大作业"能在本机稳定复现，靶场给两个常见原语：

```c
char stage[0x200];              // 攻击者可写，用来放伪造字符串
long *dst;
read(0, stage, 0x200);          // ① 填 stage
read(0, &dst, 8);               // ② 给出目标地址
read(0, dst, 8);                // ③ 向目标写 8 字节（改 DT_STRTAB）
read(0, buf, 0x200);            // ④ 栈溢出（buf -> ret = 136）
```

并以内联汇编显式提供 `pop rdi; pop rsi; pop rdx; ret`（真实题目中这类 gadget 通常由编译器/库自然产生）。靶场为 64 位、No RELRO、No PIE、无 Canary，只导入 `read/puts/setvbuf/__libc_start_main`，没有 `system`、没有 `execve`、也没有 `/bin/sh`（证据 2 的导入表）。

### 3.2 利用思路

No RELRO 下 `.dynamic` 可写，而 `_dl_fixup` 在解析时才读取 `l_info[DT_STRTAB]` 指向条目的 `d_un`。于是：

1. 在 `stage` 写入 `"execve\0"` 与 `"/bin/sh\0"`；
2. 把 `.dynamic` 中 `DT_STRTAB` 的 `d_un` 改成 `stage - st_name(read)`，这样链接器拼出的名字就是 `"execve"`；
3. 触发 `read` 的 PLT 重定位（`read@plt` push 的下标为 1），解析器按名字在 libc 里找到 `execve` 并调用；
4. `pop3` gadget 已把参数布置为 `execve("/bin/sh", NULL, NULL)`。

关键地址（均由脚本从 ELF 自动解析，证据 2 已打印）：

| 内容 | 地址 |
| --- | --- |
| `stage` / `/bin/sh` | `0x403340` / `0x403350` |
| `gadget_pop3`（`pop rdi; pop rsi; pop rdx; ret`） | `0x401146` |
| `plt0` / `puts@plt` | `0x401020` / `0x401030` |
| `read` 的 `st_name` / 重定位下标 | `0x14` / `1` |
| `DT_STRTAB` 条目 `d_un` | `0x403178` |
| 溢出偏移 | `136` |

一次完整的输入是 1040 字节：`stage 0x200` + `&dst 8` + 新 `DT_STRTAB 8` + 溢出链 `0x200`。

### 3.3 验证结果

`python3 exp_dlresolve.py --selftest`：

```text
[*] stage           = 0x403340
[*] pop rdi/rsi/rdx = 0x401146
[*] plt0            = 0x401020
[*] read: st_name   = 0x14, reloc idx = 1
[*] DT_STRTAB.d_un  = 0x403178
SHELL_OK
uid=0(root) gid=0(root) groups=0(root)
[selftest] PASS
```

`SHELL_OK` 与 `uid=0` 说明链接器确实解析出了二进制从未导入的 `execve` 并执行，进程被替换成 `/bin/sh`，随后执行了我们追加在 payload 之后的命令。

## 四、调试记录（踩过的坑）

1. **`system()` 在 ROP 上下文里不稳**：解析到 `system` 后（gdb 里 `r11 = libc + 0x58750`，`rdi = "/bin/sh"`），它内部的 `posix_spawn`/fork 路径在"从 `_dl_runtime_resolve` 直接 `jmp` 进入、栈布局非标准"的情况下没有真正执行命令。改为解析 `execve` 后一次成功，因此定稿脚本采用 `execve`。
2. **`stage` 必须补齐到 `0x200`**：早期测试里 `stage` 只写了 24/496 字节就拼后面的字段，导致 4 次 `read` 的边界全部错位，表现是"程序正常退出、什么都没发生"。修正为 `ljust(0x200)` 后立刻成功——这是本题最容易忽视的细节。
3. **`l_scope` 的偏移要靠反汇编确认**：glibc 2.39 的 `l_info` 有 84 项（`+0x40..+0x2e0`），`l_scope` 在 `+0x3c8`；按旧资料猜 `+0x1c8` 会直接读飞。`DT_VERSYM` 的 `l_info` 下标也是 57（不是 17）。
4. **fake 结构必须全部落在 1024 字节的 `data` 内**：第一次伪造 link_map 时把 Rela 放到 `0x601000`（越界），解析器读未映射内存崩溃；把布局压回 `0x600bc0..0x600fc0` 后正常。
5. **写原语要求 16 字节对齐**：`movaps` 对未对齐地址直接 `SIGSEGV`，所以 `offset` 只能让 `dst` 落在 16 的倍数上；`.dynamic` 条目全部 `+8 (mod 16)`，天然写不进去。

## 五、防护与修复

- **靶场侧**：
  - 开启 Canary 可在改写返回地址前发现溢出；
  - PIE 会随机化 `stage`、PLT、GOT 地址，使固定地址链失效；
  - **Full RELRO**（`-Wl,-z,now,-z,relro`）会在启动时解析全部符号并只读化 `.dynamic`/`.got`，思路 2 直接失效；
  - 更彻底的是避免"任意写 + 溢出"这种组合原语，或对 `read` 的长度做严格检查。
- **blinkroot 侧**：漏洞是"用用户给的下标做任意写"；应校验 `offset` 落在允许范围、并在写前确认目标为合法对象；`-z now`（Full RELRO）会让 `GOT[1]` 不再可写，伪造 link_map 路线失效。
- 值得写进报告的一点：ret2dlresolve 并不依赖 libc 泄露，它利用的是"符号解析发生在运行期、且解析所需的结构可以被改"。所以对抗它的关键是**让这些结构在运行期不可写**（Full RELRO），而不是单纯藏 libc 地址。

## 六、证据与截图建议

| 截图 | 保留的输出 | 建议图注 |
| --- | --- | --- |
| 图 1 | `checksec blinkroot` + `main` 的 `movaps` 反汇编 | 16 字节对齐的任意写 + 写后唯一一次 `puts@plt` |
| 图 2 | GOT 布局与 `plt0`/`puts@plt` | 为什么只能改 `GOT[1]` |
| 图 3 | gdb 在 `0x400550` 断下 | 伪造 link_map 生效（`st_value` 被当作解析结果） |
| 图 4 | `checksec lab/dlresolve_lab` + 导入表 | 靶场无 system/execve、无 `/bin/sh` |
| 图 5 | `exp_dlresolve.py --selftest` 输出 | `SHELL_OK` + `uid=0(root)` |

## 七、参考

- 课件第 5 页：高级 ROP 题目要求。
- CTF-Wiki：<https://ctf-wiki.org/pwn/linux/user-mode/stackoverflow/x86/advanced-rop/ret2dlresolve/>（原理与思路 1/2/3、2015-XDCTF-pwn200 的 32 位分阶段讲解）。
- 本仓库基础案例：`docs/实验03-ret2syscall记录.md`、`docs/实验07-ret2csu记录.md`（寄存器控制与 GOT 写法的前序练习）。
