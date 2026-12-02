# An Analysis of BEDaisy.sys (Windows x64 CodeDefender)

`BEDaisy.sys` is a 40 MB (`40,039,424 B`) Windows x64 kernel driver protected with CodeDefender. Nearly all of that file (39.76 MB) sits in a single unnamed non-paged code section wrapped around 112 protected functions, while 174 native functions in `.text` remain untouched. Unlike bytecode protectors such as VMProtect, CodeDefender keeps execution on native x86-64 registers and expands basic blocks through outlined SSE2 and mixed-width arithmetic mutations. Once stripped and rebuilt into a standard PE32+ `.sys` image, the driver drops by 98.9% to 435 KB (`435,200 B`) and all 351 functions decompile in Hex-Rays.

## PE Layout

CodeDefender leaves the original six sections intact, repurposes the secondary `.text` and `INIT` sections for obfuscated micro-blocks, leaves the original `.reloc` table orphaned, and appends four new sections (three unnamed plus a replacement `.pdata`).

Original PE (`40,039,424 B`, `SizeOfImage = 0x02637000`):

| Idx | Name | RVA | Virtual Size | Raw Size | Flags | Entropy | Role |
|---:|---|---|---:|---:|---|---:|---|
| 0 | `.text` | `0x00001000` | `149,199` | `149,504` | `R-X` | `6.58` | 174 native funcs, 99 skeletons, `E9` stubs |
| 1 | `.rdata` | `0x00026000` | `15,068` | `15,360` | `R--` | `6.42` | Constants, 1-entry Import Dir, old IAT |
| 2 | `.data` | `0x0002a000` | `12,560` | `512` | `RW-` | `4.98` | Globals and dynamic API slot table |
| 3 | `.text` | `0x0002e000` | `3,348` | `3,584` | `R-X` | `6.10` | CodeDefender micro-blocks |
| 4 | `INIT` | `0x0002f000` | `468` | `512` | `R-X` | `5.87` | Dead obfuscation gadgets |
| 5 | `.reloc` | `0x00030000` | `160` | `512` | `R--` | `2.01` | Orphaned original relocs (`DD[5]` moved) |
| 6 | *(unnamed)* | `0x00031000` | `39,763,968` | `39,763,968` | `R-X` | `6.44` | 3,683 outlined x64/SSE2 RFs + entry sled |
| 7 | *(unnamed)* | `0x0261d000` | `4,096` | `4,096` | `RW-` | `0.00` | Zeroed scratch page for IAT bootstrapper |
| 8 | *(unnamed)* | `0x0261e000` | `49,152` | `49,152` | `R--` | `5.73` | 4,075 relocated `UNWIND_INFO`s + `BASERELOC` |
| 9 | `.pdata` | `0x0262a000` | `50,892` | `51,200` | `R--` | `6.26` | 4,241 `RUNTIME_FUNCTION` entries |

Almost all of section `[6]` (99.2%) belongs to active `RUNTIME_FUNCTION` ranges, with only 0.1% `INT3` padding and 1.9% zero bytes. About half of its 3,683 functions are small dispatch stubs of 64 bytes or less (median 47 bytes), while 24 grow past 256 KB, peaking at 1.84 MB for a single `RUNTIME_FUNCTION` (`0x1418cdcc8..0x141a8fd74`). The section header also sets `IMAGE_SCN_MEM_NOT_PAGED` (`0x68000020`), locking nearly 40 MB of non-paged kernel memory on load.

Stripping sections `[6..9]`, padding dead stubs out of `.text`/`INIT`, placing all 112 rebuilt functions into `.devirt`, and reconstructing `.pdata` and `.idata` cuts `SizeOfImage` from `0x2637000` down to `0x74000`.

Clean rebuilt PE (`435,200 B`, `SizeOfImage = 0x00074000`):

| Idx | Name | RVA | Virtual Size | Raw Size | Flags | Entropy | Role |
|---:|---|---|---:|---:|---|---:|---|
| 0 | `.text` | `0x00001000` | `149,199` | `149,504` | `R-X` | `3.20` | 174 preserved native funcs |
| 1 | `.rdata` | `0x00026000` | `15,068` | `15,360` | `R--` | `6.41` | Original constants and native `UNWIND_INFO`s |
| 2 | `.data` | `0x0002a000` | `12,560` | `512` | `RW-` | `5.00` | Globals + preserved fallback slot (`0x2a600`) |
| 3 | `.text` | `0x0002e000` | `3,348` | `3,584` | `R-X` | `0.42` | Wiped (dead micro-blocks removed) |
| 4 | `INIT` | `0x0002f000` | `468` | `512` | `R-X` | `4.95` | Wiped (dead gadgets removed) |
| 5 | `.reloc` | `0x00030000` | `160` | `512` | `R--` | `2.01` | Restored `DD[5]` `BASERELOC` (`0x30000`) |
| 6 | `.xdata` | `0x00031000` | `16` | `512` | `R--` | `0.15` | Relocated native `UNWIND_INFO`s + leaf unwind |
| 7 | `.devirt` | `0x00032000` | `252,414` | `252,416` | `R-X` | `6.20` | 112 rebuilt driver functions |
| 8 | `.drdata` | `0x00070000` | `2,340` | `2,560` | `R--` | `4.98` | Read-only data + rebuilt `UNWIND_INFO`s |
| 9 | `.pdata` | `0x00071000` | `3,456` | `3,584` | `R--` | `5.40` | 288 sorted `RUNTIME_FUNCTION` entries |
| 10 | `.idata` | `0x00072000` | `5,057` | `5,120` | `R--` | `4.47` | 131 reconstructed PE imports |

## Entry Sled and Import Resolution

`AddressOfEntryPoint` points to `0x25ccea8` near the end of section `[6]`. The first instruction jumps forward 327 KB to `0x14261cead`, which then steps backward through 65,538 consecutive 5-byte `jmp rel32` instructions before reaching CodeDefender's bootstrapper at `0x1400066bf`:

```asm
0x1425ccea8: jmp 0x14261cead   ; jump to top of 327 KB backward E9 chain
0x1425ccead: jmp 0x1400066bf   ; hop 65,538 -> IAT bootstrapper
0x1425cceb2: jmp 0x1425ccead   ; hop 65,537
0x1425cceb7: jmp 0x1425cceb2   ; hop 65,536
0x1425ccebc: jmp 0x1425cceb7   ; hop 65,535
```

From there, import resolution happens in two separate layers: one injected by CodeDefender, and one written into the driver itself.

CodeDefender strips the PE Import Directory (`0x28a60`) down to a single entry: `ntoskrnl.exe!RtlPcToFileHeader` at `0x140028820`. At load time, `0x1400066bf` calls `0x140014096`, which rotates that function pointer (`ror64(ptr, 2)`) into the unnamed 4 KB scratch page at `0x14261d000` and passes `RtlPcToFileHeader` to itself to recover the `ntoskrnl.exe` image base without walking `PsLoadedModuleList`. It caches the rotated kernel base at `0x14261d020` and hands CodeDefender's encoded import table (`0x1400289cc`) to an export walker at `0x140016b37`, which fills in the original 8 static IAT slots (`0x140026000..0x140026040`: `FltGetRoutineAddress`, `MmGetSystemRoutineAddress`, `__C_specific_handler`, `__chkstk`, `MmMapLockedPagesSpecifyCache`, `rand`, `toupper`, and `KeBugCheckEx`). When `0x140014096` returns zero, `0x1400066bf` transfers control to the real `GsDriverEntry` at `0x1400157c8`. In the clean binary (rebuilt at `0x140066610`), that entry reduces to normal MSVC `/GS` cookie initialization checking `__security_cookie` against `0x2b992ddfa232`.

The driver's own dynamic resolver lives at `0x140040767` (entered through the `.text` stub at `0x14000a964`) and is heavily mutated by CodeDefender. It runs 132 lookup blocks that build UTF-16LE `UNICODE_STRING` descriptors piecemeal on the stack using frame-aliased pointers (`rax` and `r12`), duplicated backup descriptors, and arithmetic immediate offsets such as `lea rcx, [rdx - 1FFECh]`, then calls `MmGetSystemRoutineAddress` or `FltGetRoutineAddress` and stores the result into `.data` slots starting at `0x14002a2b0`:

```asm
; representative resolver block (e.g. _wcsnicmp -> 0x14002a2b0)
lea     rax, [rsp + frame_off]
mov     ecx, 0x0010000e             ; Length = 14, MaximumLength = 16
mov     [rax - 0x3c0], rcx          ; primary UNICODE_STRING header
mov     [rax - 0x3b8], rax          ; primary Buffer -> stack UTF-16LE bytes
mov     [rax - 0x3b0], rcx          ; duplicated backup header
mov     [rax - 0x3a8], rax          ; duplicated backup Buffer
mov     [rax], rbx                  ; piecemeal UTF-16LE chunks
mov     rcx, 0x7400610063
mov     [rax + 8], rcx
mov     rcx, r12                    ; SystemRoutineName
call    cs:MmGetSystemRoutineAddress
mov     cs:qword_14002a2b8, rax
test    rax, rax
jz      fail_or_fallback
```

Some slots chain OS-version fallbacks, such as `0x14002a600`, which tries `ZwTraceControl` and falls back to `NtTraceControl` on null. In the rebuilt driver, all 129 single-API lookups are promoted back into standard PE `.idata` entries (122 `ntoskrnl.exe` and 9 `FLTMGR.SYS`, retargeting 899 dynamic and 15 static call/load sites) while keeping the `ZwTraceControl -> NtTraceControl` fallback slot live.

## Control-Flow Outlining and SEH Fragmentation

Of the 112 protected driver functions, 99 remain in `.text` as shattered skeletons and 13 large functions (including `0x1417c6675`, `0x140040767`, `0x1417c4d9c`, and `0x14006f217`) move into section `[6]` behind 5-byte `jmp rel32` stubs. Around them sit 8 dead dispatcher gadgets (such as `0x140002a28`), 161 unreferenced obfuscated `.text` RFs, 91 dead `E9` stubs, and 111 junk gaps between function boundaries.

Inside each skeleton, basic blocks become pairs of `call <sec6_block>` followed by an indirect register jump (`jmp rax`, `jmp rcx`, `jmp r10`) or conditional branch, padded with unreachable self-recursive decoy calls. Here is the original `GsDriverEntry` skeleton at `0x1400157c8`:

```asm
0x1400157c8: mov     qword ptr [rsp + 8], rbx
0x1400157cd: push    rdi
0x1400157ce: sub     rsp, 0x20
0x1400157d2: jmp     0x140015823
0x1400157d4: call    0x1400157c8       ; unreachable decoy self-call
0x1400157d9: jmp     r8
0x1400157dc: call    0x1400157c8
0x1400157e1: jmp     r11
0x1400157e4: call    0x14000a517       ; local dispatcher helper
0x1400157e9: jmp     rcx
...
0x1400157f2: call    0x1417c4ba1       ; outlined mutation block in sec6
0x1400157f7: jmp     rax               ; computed next block VA in rax
```

Every outlined block opens with a full GPR and XMM context save (`push rbx..r15; lea rsp, [rsp - frame]; movdqu [rsp+...], xmm0..xmmN`), runs kilobytes of mutated arithmetic to produce the block's side effects plus the next target address or flag state, restores context, and returns to the `jmp reg` site.

Because the driver uses kernel `__try/__except` handlers, CodeDefender duplicates and splits `.pdata` scope tables across those shattered blocks, creating 320 executable `C_SCOPE_TABLE` scopes across 70 handler-bearing RFs (through `__C_specific_handler` at `0x1400250a0`, `__GSHandlerCheck_SEH` at `0x1400250a8`, and `0x140025128`). Section `[6]` also contains 27 `ud2` instructions, including an inline `ud2` inside SEH scope `[0x1417c57eb..0x1417c57f2] -> 0x1417c5f84`.

Conditional paths are further bloated with cloned exit tails and canceling conditional arithmetic. Identical basic-block tails get duplicated behind 64-bit SplitMix/Murmur-style hash guards (`H1(x) ^ H2(x) == C`) and redundant equality tautologies (`(x == 0) && (H1(x) ^ H2(x) == C0)`). Branchless sequences also inject canceling sums across two or three independent conditions, such as `(-K*X) + q + (c1 ? K*X + Y : 0) + (c1 ? -Y : K*X)`, which always evaluates to `q`.

## Instruction-Level Obfuscation

CodeDefender's main mechanism is instruction-level expansion: ordinary 64-bit integer operations are stretched into large mixed-width GPR, SSE2, and MBA expression graphs. In section `[6]`, `movq` is the second most common mnemonic overall behind `mov`. Raw opcode counts across the 39.76 MB section show how heavily it leans on SSE2 lane instructions and dead architectural probes:

| Instruction | Raw Hits in `sec6` | Role |
|---|---:|---|
| `pshufhw` | `215,855` | Shuffle zeroed upper 64-bit XMM lane after `movq` |
| `pshuflw` | `87,890` | Word-lane permutation inside scalar MBA/hash blocks |
| `movmskpd` | `68,257` | Extract 64-bit lane sign bits back into GPR |
| `pmovmskb` | `61,055` | Extract 16 byte sign bits into bit/parity masks |
| `psubw` | `25,006` | Zero-borrow 16-bit lane subtraction |
| `psubb` | `23,799` | Bytewise subtraction and cancel gadgets |
| `pmaxub` | `15,941` | Unsigned byte clamping identities |
| `psadbw` | `15,219` | Sum-of-absolute-differences on zeroed/const XMMs |
| `paddb` | `12,696` | Bytewise addition and byte-disjoint ripple loops |
| `packsswb` | `10,972` | Signed saturation used for 16-bit sign-bit extraction |
| `smsw` | `2,128` | `CR0.PG=1` protected/paged-mode opaque predicate |
| `rdmsr` | `595` | Dead architectural noise |
| `cpuid` | `388` | Dead serialization noise |
| `rdtsc` | `387` | Dead timing noise |
| `ud2` | `27` | Trap / SEH-scoped transfer |

A 30-instruction slice from `0x1403b48a0` shows how CodeDefender chains SplitMix64 mixing, MBA XOR, and SSE2 scalar mangling in one pass:

```asm
; outlined block body at 0x1403b48a0
mov     r9, rdx
ror     r9, 0x18
mov     rbx, r9
shr     rbx, 0x20
xor     r9, rbx
movabs  rbx, 0x9dac983c88140597
imul    r9, rbx
mov     rbx, r9
ror     rbx, 0x20
imul    r9, rbx
movq    xmm0, r9                      ; move scalar GPR into XMM0 (hi64 = 0)
movabs  rbx, 0xcedb88922d664ad5
movq    r9, xmm0
or      r9, rbx
movq    rcx, xmm0
and     rcx, rbx
sub     r9, rcx                       ; MBA XOR: (r9 | K) - (r9 & K) == r9 ^ K
mov     rbx, r9
shr     rbx, 0x1f
xor     rbx, r9
movq    xmm1, r9                      ; hi64 of xmm1 is zero
pshufhw xmm0, xmm1, 0xfe              ; shuffle zeroed upper half
psubq   xmm0, xmm1                    ; (0 - r9) in lo64, 0 in hi64
pmovmskb r9d, xmm0                    ; pull byte MSBs back into scalar GPR
mov     edi, r9d
or      rdi, rbx
movabs  r9, 0x4824772d18bf344d
imul    rdi, r9
```

Across the 112 protected functions, the obfuscation falls into six recurring patterns.

First, SSE2 byte-lane mangling bounces 64-bit integers into XMM registers with `movq`, runs `pshufhw`, `psubw`, `paddb`, `pmaxub`, `psadbw`, or `packsswb`, and pulls masks or reassembled bytes back out through `pmovmskb`, `movmskpd`, or 128-bit broadcast-multiply sequences. Most of these rely on the zeroed upper 64 bits produced by `movq` to synthesize sign tests or identity roundtrips.

Second, multi-limb arithmetic splits ordinary 64-bit additions, subtractions, XORs, and constant multiplications across non-power-of-two bit boundaries: 2-limb splits at bits 38 and 39, 3-limb splits at bits 27, 29, and 30, `22+22+20`-bit and `24+24+16`-bit schoolbook constant multiplies, fused `19+13`-bit multiplies, 16-bit rotate-and-rebuild identities (`0x140048a5b`), and split 16-bit carry chains (`0x140042269`).

Third, simple integer and bit operations are wrapped in single-block loops and flag gadgets. Plain `a + b` and `a - b` appear as ripple-carry or ripple-borrow loops computing `S' = (S | C) - (S & C)` (or `(S & ~C) + (~S & C)`) and `C' = (S & C) << 1` until `C == 0`, alongside byte-disjoint `paddb` loops and dead shift-to-zero loops. Smaller gadgets include single-bit conditional XORs (`(x & 1) == 0 ? (x | 1) : ((x - 1) & x)`, equal to `x ^ 1` and often applied twice as a no-op), 65-bit carry no-ops (`shl r, 1; rcr r, 1`), unrolled 16-bit bit-scan ladders, and `lahf`/`btr ax, 8` partial-register checks paired with align-up parity tautologies (`((-X) & 255) + X` forcing `PF = 1`).

Fourth, stack-frame pointer obfuscation passes stack addresses through chained odd-multiplier modular inverses (`k1 * k2 * k3 == 1 mod 2^64`), 64 KB-split masked recombinations, aligned `and -16` roundtrips, and fake dynamic offset guards. This hides constant local stack-slot accesses behind nonlinear pointer arithmetic.

Fifth, mixed-width MBA expressions and invertible predicates interleave 8-, 16-, 32-, and 64-bit truncations and extensions with MBA arithmetic, rotates, and odd-multiplier comparisons (`(x ^ C1) * C2 == K`). Crossing operand widths breaks standard single-width MBA simplifiers, making this the stickiest arithmetic layer in the binary.

Sixth, CodeDefender sprinkles architectural opaque predicates through section `[6]`: 2,128 `smsw` instructions testing x64 paged protected mode (`CR0.PG = 1`), plus `rdmsr`, `cpuid`, `rdtsc`, and 17 `KUSER_SHARED_DATA` (`0xfffff78000000000`) references. None of these enforce real environment checks; they act as dead noise and always-true conditions.

## Clean Rebuild Results

After stripping the protector sections, resolving the 131 kernel imports, eliminating 111 single-jump `.text` thunks (retargeting 282 code references and 1 data pointer), and rebuilding all 112 protected functions into `.devirt`, the binary validates cleanly while leaving complex untouched native routines (such as the Toom-Cook squaring routine at `0x140022280` with its 46-way cleanup join) intact byte-for-byte:

| Metric | Original `BEDaisy.sys` | Clean `BEDaisy.clean.sys` |
|---|---|---|
| File Size | `40,039,424 B` (40.04 MB) | `435,200 B` (435 KB, -98.91%) |
| `SizeOfImage` | `0x02637000` | `0x00074000` |
| EntryPoint RVA | `0x025ccea8` (65,538 `E9` hops) | `0x00066610` (`GsDriverEntry`) |
| PE Sections | 10 (39.76 MB unnamed `sec6`) | 11 (`.devirt` = `252,414 B`) |
| `.pdata` `RUNTIME_FUNCTION`s | `4,241` (`3,683` in `sec6`) | `288` (`175` `.text` + `113` `.devirt`) |
| PE Static Imports (`.idata`) | `1` (`RtlPcToFileHeader`) | `131` (`122` `ntoskrnl` + `9` `FLTMGR`) |
| Protected Functions Rebuilt | `112` (`99` `.text` + `13` `sec6`) | `112` (`252 KB` in `.devirt`) |
| Native Functions Preserved | `174` | `174` (incl. `0x140022280`) |
| PE / Disassembly Audit | - | CLEAN (`65,858` insns, `0` errors) |
| IDA Pro 9.5 + Hex-Rays Audit | Unusable (40 MB bloat) | `351/351` OK (`0` fail, `0` `JUMPOUT`, `32.6s`) |

## How CodeDefender Compares to VMProtect

CodeDefender does get two details right: its mixed-width cast-interleaved MBAs resist single-width MBA simplifiers, and its odd-multiplier frame-pointer ciphers obscure local stack accesses. Outside of those two layers, it offers far weaker protection than VMProtect 3.x.

VMProtect compiles code into a randomized virtual ISA with encrypted rolling-key bytecode, virtual stack frames, mutated handlers, section packing, and runtime integrity/anti-debug checks. CodeDefender never leaves native x86-64 and ships the original PE unpacked and unencrypted on disk. All 174 native functions, `.rdata`, `.data`, `.reloc`, 99 `.text` skeleton entry points, and 4,241 valid `.pdata` entries remain directly visible with no tamper check guarding them. Meanwhile, the 65,538-hop `E9` sled, the single-import bootstrapper (which immediately writes 8 plaintext IAT pointers into `0x140026000..0x140026040`), and the thousands of `smsw`/`cpuid`/`rdtsc` hits act only as superficial speed bumps.

Every protector buys analysis time through obscurity, so the real measure is how much resistance you get per megabyte of overhead. VMProtect spends a few megabytes on stateful virtualization. CodeDefender locks nearly 40 MB of non-paged kernel RAM (`MEM_NOT_PAGED`) and spills XMM registers across megabyte-sized blocks of stateless local templates, wrecking instruction-cache locality while remaining much easier to strip and rebuild cleanly.

## Takeaway

People hype CodeDefender up like it's on par with a real VM and tell anyone asking about it to give up and stick to dynamic analysis instead. Once you look at a 40 MB sample, it's unpacked native x64 code bloated with SSE2 and MBA junk around 112 functions, and it cleans up to 435 KB with all 351 functions decompiling in Hex-Rays. Not worth the hype.
