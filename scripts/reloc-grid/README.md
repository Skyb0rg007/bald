# Relocation grid

An enumerated four-way differential test of bald's ELF relocation handling
on x86-64, aarch64, riscv64, i386, 32-bit ARM (ARM and Thumb), ppc64le
(and big-endian ELFv2 ppc64) and loongarch64, and (the third round, see
"Third round" below) s390x, sparc64, ppc32, m68k, sh4, riscv32 and the
big-endian aarch64_be and armeb. Every cell (relocation type or instruction
form × target kind × output kind × addend × placement) is assembled once
and linked by bald as `ld`, bald as `ld.lld` (the personality comes from
the argv[0] symlink name), GNU ld and LLD; each output is run (natively or
under qemu-user) and the outcomes are compared. Accepted links are also
compared by their *dynamic shape*. Mismatches are triaged against
`known-differences.toml` and clustered by signature.

## Run

    scripts/reloc-grid/run.sh                       # every architecture, ~70 min on 4 cores
    scripts/reloc-grid/run.sh --arch aarch64        # one architecture
    scripts/reloc-grid/run.sh --filter 'GOTPCREL'   # regex over cell ids; merges into earlier results
    python3 scripts/reloc-grid/grid.py report [-v]  # re-triage stored results (after editing rules)
    python3 scripts/reloc-grid/grid.py one x86_64-field-PC16-abs_sym-p0-text-static   # keep its work dir
    python3 scripts/reloc-grid/grid.py list --arch riscv64 --filter desc
    scripts/reloc-grid/run.sh --arch x86_64,aarch64 --options all   # the options axis (see below)
    python3 scripts/reloc-grid/grid.py warm --arch x86_64,aarch64 --jobs 4   # warm vs cold relinks (Warm mode)

`run` and `report` take `--fail-on-untriaged`: they exit non-zero when bald
panicked or a mismatch matches no rule. The `reloc-grid` job of the
`deep-validation` workflow runs the full grid this way.

`run` ends by printing the summary and writing `report.txt`. The first
lines per architecture give the run verdicts, the shape verdicts, the
mismatch count by class, and the number of open (untriaged + `bug`)
mismatches and signatures. Then come clusters, UNTRIAGED first, then the
confirmed bugs, then one section per rule. `report -v` lists every
signature, with example messages and shapes.

Requirements: `gcc` and `as` for x86-64, the `aarch64-linux-gnu-` and
`riscv64-linux-gnu-` cross gcc/binutils, `llvm-mc` (for relocations GNU as
cannot write), `qemu-aarch64-static`, `qemu-riscv64-static`, and the
sysroots `/usr/aarch64-linux-gnu` and `/usr/riscv64-linux-gnu`. Dynamic
cells run with `QEMU_LD_PREFIX` set to the sysroot.

The later architectures need: i386 — `gcc -m32`, the host's `as --32` and
32-bit glibc (`/usr/lib/i386-linux-gnu`; outputs run natively); arm,
ppc64le, ppc64, loongarch64 — `clang` (it compiles `start_<arch>.c` for any
target), the fetched 2.44 cross `as` unless the host has
`<triple>-as`, `qemu-arm-static`, `qemu-ppc64le-static` and
`qemu-ppc64-static` (`-cpu power10`, for the prefixed forms),
`qemu-loongarch64-static`, and a glibc sysroot: `/usr/<triple>` if
present, else the `libc6-<arch>-cross` (glibc 2.41) that
`fetch-binutils.sh` extracts to `$RELOC_GRID_WORK/sysroots`. These
architectures pass `-m <emulation>` to every link. An architecture with no
sysroot links its dynamic outputs against `libdef.so` alone and does not
run them (outcome `RUN:LINKED`, judged by link outcome and dynamic shape):
ppc64 (big-endian ELFv2) works this way, since the only big-endian glibc is
ELFv1.

### Configuration (environment)

| variable | default | meaning |
|---|---|---|
| `RELOC_GRID_WORK` | `${TMPDIR:-/tmp}/reloc-grid` | all outputs: `results/`, per-arch `common/` and `work/` |
| `BALD` | `<repo>/target/debug/bald` | binary under test; hard-linked into `$RELOC_GRID_WORK/bin.<pid>/` for the run, so a concurrent rebuild does not change it mid-run |
| `RELOC_GRID_BINUTILS` | `$RELOC_GRID_WORK/binutils-2.44` if present, else `system` | root of an extracted binutils (`usr/bin/<triple>-ld`); `system` uses the host's |
| `RELOC_GRID_GNU_LD_X86_64` (`_AARCH64`, `_RISCV64`) | — | one GNU ld binary, overriding the above |
| `RELOC_GRID_LLD` | the pinned toolchain's `rust-lld` (`rust-toolchain.toml`) | run as `-flavor gnu` |
| `RELOC_GRID_AS_<ARCH>` | host `as` / `<triple>-as` (2.42) | assembler |
| `RELOC_GRID_LLVM_MC` | `llvm-mc` | for cells naming relocations GNU as lacks |
| `RELOC_GRID_SYSROOT_AARCH64`, `_RISCV64`, `_ARM`, `_PPC64LE`, `_LOONGARCH64` | `/usr/<triple>`, else `$RELOC_GRID_WORK/sysroots/usr/<triple>` | loader prefix for qemu |
| `RELOC_GRID_LIBDIR_I386` | `/usr/lib/i386-linux-gnu` | i386 libc and loader |
| `RELOC_GRID_RULES` | `known-differences.toml` here | rules file |

`fetch-binutils.sh` downloads Debian trixie's binutils 2.44 `.deb`s
(`binutils-<triple>` for x86-64, aarch64, riscv64, i686, arm-linux-gnueabihf,
powerpc64le, powerpc64 and loongarch64, `libbinutils`, `libctf0`,
`libctf-nobfd0`, `libsframe1`, `libjansson4`) and extracts them with
`dpkg-deb -x` into `$RELOC_GRID_WORK/binutils-2.44` (76 MB), and the cross
glibc sysroots the host lacks into `$RELOC_GRID_WORK/sysroots` (16 MB). The
grid then uses that directory automatically, and runs its `ld` (and a
fetched `as`) with `LD_LIBRARY_PATH=<dir>/usr/lib/x86_64-linux-gnu`. The tools in use are
recorded in `results/<arch>.meta.json`.

Disk: a full run keeps about 16 MB (`results/<arch>.jsonl`,
`<arch>.meta.json`, `report.txt`). Each cell's work directory is deleted
after judging unless `--keep` is given; sources are deterministic, so
`grid.py one CELL_ID` rebuilds any cell.

## Cells

`cells_<arch>.py` enumerates the cells and writes one `t.s` per cell. On
the REL targets (i386, arm) the addend lives in the field, and GNU as
writes `.reloc` fields inconsistently (S + A against a symbol it defines);
`relfix.py` rewrites each labelled `.reloc` field after assembly. Its
`observe()` reads the relocated field or runs the relocated sequence and
returns a value that does not depend on layout. That value is the target's
magic word (data or TLS: loaded through the address; functions and IFUNCs:
called through it), 0x1234 for the absolute `abs_sym`, 0 for the undefined
weak `wu`, the addend for the site-relative target (`site`, the field's
own label), or `st_size` for SIZE. `start_<arch>.c` is a freestanding
`_start` that prints `V <hex>`. The copy used for `-static` outputs also
sets up static TLS and applies IRELATIVE records (and, on riscv64,
provides `__tls_get_addr`).

Targets: local, global, hidden and protected definitions in the same and
in another object; a shared library's data and function (default and
protected); IFUNCs (local, global, hidden, in another object, in a shared
library); `wu`, `abs_sym`, `site`; and TLS variables (local, global, other
object, hidden, shared library). Outputs: `-static`, `-no-pie`, `-pie`,
`-shared` (a PIE linked by GNU ld runs it), and `-r` (final-linked by GNU
ld `-no-pie`). Every non-`-r` link passes `-z notext`. Addends are 0 and
±8 everywhere. Field extremes and exact S+A / S+A−P boundaries are added
only where they do not depend on layout: absolute targets for absolute
fields, `site` for PC-relative fields, 64-bit fields, and SIZE.

- **x86-64** (`cells_x86_64.py`): every type bald-reloc-scan-x86-64
  classifies, as data words (64/32/32S/16/8, PC*, PLT32, SIZE*, GOT*,
  GOTPC*, GOTOFF64, PLTOFF64, TPOFF*, DTPOFF*, NONE) and instruction forms
  (calls, GOTPCRELX/REX_GOTPCRELX relaxations, IE/GD/LD/TLSDESC in their
  PLT, `-fno-plt` and large-model forms, APX CODE_4/5/6).
- **aarch64** (`cells_aarch64.py`): ABS64/32/16, PREL64/32/16, PLT32,
  GOTPCREL32, NONE; adrp/add/adr, literal ldr, LDST8–128 lo12, MOVW
  UABS/SABS/PREL groups (checked and `_NC`), GOT loads (`adrp`/`ldr`,
  literal, `GOTPAGE_LO15`, `GOTOFF_LO15`, MOVW `GOTOFF`), CALL26, JUMP26,
  CONDBR19 and TSTBR14; TLS LE (add, MOVW, LDST8/64/128), IE (adrp,
  literal, MOVW), GD (adrp, adr, MOVW), LD (adrp, adr, LDST64/128, MOVW
  DTPREL, MOVW G1) and TLSDESC (small, tiny, MOVW).
- **riscv64** (`cells_riscv64.py`): 64/32, 32_PCREL, PLT32, GOT32_PCREL,
  ADD/SUB 8–64, SET6/SUB6, SET8/16/32, SET/SUB_ULEB128, TLS_DTPREL32/64,
  NONE; HI20/LO12_I/LO12_S, PCREL_HI20/LO12_I/LO12_S, GOT_HI20, CALL_PLT,
  CALL, tail, JAL, BRANCH, RVC_BRANCH, RVC_JUMP, RVC_LUI; TLS LE
  (with TPREL_ADD and LO12_S), IE, GD and TLSDESC. The relaxable forms
  appear with relaxation (R_RISCV_RELAX, R_RISCV_ALIGN) and again under
  `.option norelax`. `_start` sets `gp`, so gp-relative relaxation is
  live.

- **i386** (`cells_i386.py`): 32, PC32, 16, 8, PC16, PC8, PLT32, GOTOFF,
  GOT32, GOTPC, SIZE32, TLS_LE, TLS_LE_32, TLS_LDO_32, NONE as data words;
  calls (`@PLT`, plain PC32, `*@GOT(%ebx)`, jmp), GOT32X loads (mov, add,
  without a base register) and plain GOT32, `@GOTOFF` lea, absolute mov;
  TLS LE (`@ntpoff` lea and `%gs:` load, `@tpoff`), IE (`@indntpoff` add and
  mov, `@gotntpoff` add and mov, `@gottpoff`), GD and LD (PLT and `-fno-plt`
  calls) and TLS descriptors. observe() sets %ebx to the GOT first.
- **arm** (`cells_arm.py`): ABS32, TARGET1, REL32, PREL31, ABS16, ABS8,
  GOT_PREL, TARGET2, GOT_BREL, GOTOFF32, BASE_PREL, TLS_LE32, TLS_LDO32,
  NONE; ARM-state CALL, JUMP24 (also conditional), MOVW/MOVT ABS and PREL,
  the ALU_PC_G0_NC/G1_NC/G2 and LDR/LDRS_PC_G1 groups, GOT_PREL and GOT_BREL
  loads, TLS LE, IE, GD, LD and descriptors; Thumb-state THM_CALL,
  THM_JUMP24, THM_JUMP19, THM_MOVW/MOVT ABS and PREL, GOT_PREL, IE, GD,
  descriptors (THM_TLS_CALL), THM_ALU_PREL_11_0 and THM_PC12 (llvm-mc).
  Targets add Thumb functions (`tf_l`, `tf_s`, `tf_o`, `dso_tf`), so calls
  and branches cross states (BLX conversion, interworking veneers).
- **ppc64le** (`cells_ppc64le.py`; **ppc64**, `cells_ppc64.py`, the same
  cells big-endian): ADDR64, ADDR32, ADDR16, REL64, REL32, REL16, TOC,
  TPREL64, DTPREL64, NONE; ADDR16 HIGHEST/HIGHER/HI/LO and the `A` forms,
  HA/LO, HIGH, HIGHA and LO_DS; TOC16 HA/LO, LO_DS and TOC16; GOT16 HA/LO_DS
  and DS; PCREL34 and GOT_PCREL34; REL24 calls (through local entries and
  r2-saving stubs), REL24_NOTOC, REL14; the inline-PLT sequences
  (PLT16 + PLTSEQ/PLTCALL, PLT_PCREL34 + the `_NOTOC` markers); TLS LE
  (TPREL16 HA/LO, TPREL16, DS, HIGHEST..LO, HIGHA, TPREL34), IE (TOC, DS and
  PC-relative, with the R_PPC64_TLS marker), GD (with and without markers,
  PC-relative), LD (DTPREL16 HA/LO, DTPREL34, GOT_DTPREL16).
- **loongarch64** (`cells_loongarch64.py`): 64, 32, 64_PCREL, 32_PCREL,
  ADD/SUB 8–64, ADD6/SUB6, ADD/SUB_ULEB128, TLS_DTPREL32/64, NONE;
  PCALA (and the 64-bit large form), GOT_PC (and large), ABS, absolute GOT,
  PCREL20_S2, CALL36, B26 (bl and tail b), B21, B16, R_LARCH_ALIGN; TLS LE
  (`_R` forms and plain, LE64), IE (PC-relative, large, absolute), GD, LD
  and descriptors in the PC-relative, large and `pcaddi` (`*_PCREL20_S2`)
  forms. Every relaxable form repeats as `<form>_norelax` under
  `.option norelax` (GNU as 2.44 relaxes by default).

## Options axis

`--options` (on `run`, `report` and `list`) adds link-option *profiles*
on x86-64 and aarch64 (`options.py`). It takes `none` (the default: the
plain grid, unchanged), `all`, or a comma list of profiles:

    scripts/reloc-grid/run.sh --arch x86_64,aarch64 --options all     # ~14 + ~17 min on 4 jobs
    scripts/reloc-grid/run.sh --arch aarch64 --options Bsymbolic,interpose
    python3 scripts/reloc-grid/grid.py report --options all [-v]
    python3 scripts/reloc-grid/grid.py one x86_64-field-64-gs_d-p0-text-shared+Bsymbolic+ipos

Option cells are stored apart from the plain ones
(`results/<arch>.opt.jsonl`, `<arch>.opt.meta.json`, `report-opt.txt`, about
12 MB per architecture), so a plain run or report never sees them. An option
cell is a plain cell (addend 0 or +8 only) plus `opt` (the profile) and
`ipos`; its id is the plain id plus `+<profile>` and, for the interposition
variant, `+ipos`. All four linkers get the profile's options on the cell's
link; GNU ld's second step (the PIE that loads a `-shared` output, the
`-r` final link) does not.

| profile | options | outputs | targets |
|---|---|---|---|
| `interpose` | none (`+ipos` only: the baseline) | shared | global, protected |
| `Bsymbolic` | `-Bsymbolic` | shared (+ipos) | global, protected, `hs_d`, `if_h` |
| `Bsymbolic-functions` | `-Bsymbolic-functions` | shared (+ipos) | same |
| `dynlist` | `--dynamic-list` naming `gs_d gs_f if_s tg_s ps_d ps_f` | shared (+ipos), pie | same and `dso_*` |
| `vscript` | `--version-script` `{ global: observe; <the same>; local: *; }` | shared (+ipos), pie | same |
| `vscript-ver` | the same script as node `V1` (exports become `@@V1`) | shared (+ipos), pie | same |
| `znow` | `-z now` | pie, shared | functions, IFUNCs, `dso_f/pf/if`, `wu` |
| `nocopyreloc` | `-z nocopyreloc` | nopie, pie | `dso_*`, `wu` |
| `norelax` | `--no-relax` | nopie, pie, shared | GOT and TLS instruction forms only |
| `export-dynamic` | `--export-dynamic` | pie | global, protected, `hs_d` |
| `ztext` | `-z text` instead of `-z notext` | nopie, pie, shared | text fields and instruction forms |
| `zdefault` | neither: each personality's default (GNU notext, LLD text) | pie, shared | same |
| `relr` | `-z pack-relative-relocs` | pie, shared | targets with RELATIVE records |
| `pack-dyn-relr` | `--pack-dyn-relocs=relr` (LLD only) | shared | same |
| `hash-gnu`, `hash-sysv` | `--hash-style=...` (shape only) | pie, shared | a few word/call/GOT forms |
| `nodynuw`, `dynuw` | `-z [no]dynamic-undefined-weak` | nopie, pie, shared | `wu` |

The plain grid already passes `-z notext` explicitly; `ztext` and `zdefault` are its counterparts. "global" is
`gs_* go_* if_s if_o tg_s tg_o`, "protected" `ps_* po_*`.

**Interposition** (`+ipos`). For a `-shared` cell whose target the library
defines globally, the loading PIE also links `ipos_<sym>.o`, which defines
the same name (data, function or TLS; an IFUNC is interposed by a plain
function, since glibc refuses an executable IFUNC a library's relocation
names) with a different magic word, and exports it (`--export-dynamic`). The
expected value is the executable's word when the profile leaves the
library's definition interposable (`options.preemptible`: not under
`-Bsymbolic`, not for an unlisted name under `--dynamic-list` or the version
scripts, not for a function under `-Bsymbolic-functions`, where an IFUNC and
data stay interposable as in LLD), else the library's own. Local-dynamic TLS
forms keep the library's value; a DSO's local-exec access has none.

**Oracle.** A profile one reference lacks narrows the cell's oracle through
the `GNU_ONLY`/`LLD_ONLY` mechanism (`options.combine`): GNU ld 2.44 rejects
`--pack-dyn-relocs` and ignores `-z [no]dynamic-undefined-weak` on aarch64,
so those are judged against LLD (GNU mode included); a GNU-only form under
an LLD-only profile has no oracle.

**Shape.** Option cells add tokens to the dynamic shape (`elfshape.py`
extras): `FLAG:SYMBOLIC`, `FLAG:BIND_NOW`, `FLAG:STATIC_TLS`, `FLAG1:NOW`
(DF_TEXTREL is left out: LLD sets it for every `-z notext` link), `RELR`,
`EXPORT:S[@@V]` (the target defined in `.dynsym`, with its version);
`HASH:gnu|sysv` for the hash profiles and `UNDEF:S` for the undefined-weak
ones. Plain cells keep their shapes.

**Triage.** Signatures carry the profile (`...|<type>|<profile>[+ipos]|...`)
and the report adds a line per profile. Rules can match `opt`, `ipos` and
`bound` (`local` when the profile binds a library's global target locally),
so a plain rule can be kept off cells where a profile changes its premise;
an options report lists only option rules as stale, a plain report only
plain ones. The options section of `known-differences.toml` comes first.

## Oracle

Each link has an outcome: REFUSE, FINAL_REFUSE (the second step of `-r`
or `-shared` failed), PANIC (always a hit), or RUN:<value | SIGn | EXITn>.
When GNU ld and LLD agree, both bald personalities must match them. When
they disagree, bald-as-ld must match GNU ld and bald-as-ld.lld must match
LLD. Each cell module can narrow this:

- `GNU_ONLY` lists forms LLD lacks. Both personalities are judged against
  GNU ld, and ld.lld mode may also refuse as LLD does.
- `LLD_ONLY` lists forms GNU ld lacks ("unrecognized relocation type"),
  for example aarch64 PLT32 and GOTPCREL32. It mirrors `GNU_ONLY`.
- The later architectures' modules list, with the reason, the forms LLD 23
  does not know (i386 SIZE32 and TLS_IE_32; ARM TLS descriptors and
  ABS16/ABS8 addends; ppc64 REL16, TPREL64, ADDR16_HIGHA, TPREL16_HIGHA and
  the inline-PLT markers; loongarch IE64/DESC64 PC halves) and the forms
  GNU ld 2.44 fails on (loongarch `*_PCREL20_S2` TLS).
- `NO_ORACLE` lists forms neither reference links: the APX CODE_5 forms
  and CODE_6 GOTPCRELX/GOTPC32_TLSDESC (GNU 2.44 still reports them
  unsupported, LLD 23 lacks them), aarch64's checked TLSLE LDST128 and
  TLSLD LDST128, and riscv's RVC_LUI. These are judged only by the
  expected value (`cand_selfcheck`). GNU as 2.42 numbers CODE_5_GOTTPOFF
  and CODE_5_GOTPC32_TLSDESC the other way round from the psABI, so
  `cells_x86_64.post_assemble` swaps them.

**Dynamic shape** (`elfshape.py`). When all four links run, each output's
dynamic records are reduced to a set of `KIND[:SYM]@WHERE` tokens. KIND is
RELATIVE, IRELATIVE, COPY, GLOB_DAT, JUMP_SLOT, TPOFF, DTPMOD, DTPOFF,
TLSDESC, SIZE or SYM (any other symbolic type). SYM is `S` for the
cell's target. WHERE is `got`, `text` (a text relocation) or `data`. One
more token, `CANON_PLT:S`, marks a canonical PLT entry. Records against
`__tls_get_addr` are ignored. The shapes are compared under the same
agree/disagree rule. A difference is its own verdict class
(`shape_cand`), and its mismatches are of kind `shape`, so they never mix
with run-result candidates. A shape mismatch shows as `+extra -missing`
tokens.

## Triage

A *mismatch* is one bald personality disagreeing with its reference in one
cell. Its kind is `run`, `shape`, `selfcheck` or `panic`. Every mismatch
gets a *signature*: arch, kind, type or form, personality, the outcome pair
`ref->bald` (`ok` means the expected value, `val` another value, `ref`
refused, `fref` the second step refused), and the normalized first error
line (paths, names and numbers removed) or the shape diff. The report
clusters by signature and lists the target, output, placement and addend
values each cluster spans.

### Adding a known difference

Append a `[[rule]]` to `known-differences.toml`. A rule needs `id`,
`class`, `reason` and `ref`, plus match keys. The header of that file
documents every key: arch, kind, type (rtype or form), sym, out, place,
fam, personality, addend (`zero|small|extreme` or a number), the
gnu/lld/ref_sig/bald_sig outcome signatures, the
gnu_msg/lld_msg/bald_msg/ref_msg regexes, shape_diff, and expected.
Lists match any element, globs are fnmatch-style, and a leading `!`
negates. The first rule that matches wins, so narrow rules go first.

Classes:

- `bug`: a confirmed bald bug that is not yet in the backlog. Give the
  repro and file:line.
- `backlog`: a ff79dcc5d:CORRECTNESS-BACKLOG.md id.
- `documented`: a docs/compatibility.md choice.
- `reference-bug`: GNU ld or LLD is wrong.
- `version`: a reference version difference.
- `equivalent`: a shape difference with the same run-time meaning.
- `harness`: the cell cannot judge this.

Then run `grid.py report`; no new link is needed. The report also lists
the rules that matched nothing. Such a rule usually means the item was
fixed: Y28-1…5 match nothing on bald built after 14:03 on 2026-10-22.

## Repros

`repros/` holds one script per confirmed bug: `RG*` for findings of this
grid, `WARM-<n>-*` for the warm mode (none so far), `Y28-*` for the prototype's backlog items, and `<ARCH>-<n>-*` (I386,
ARM, PPC64, LA) for the findings on the later architectures, `Z2-<arch>-<n>-*`
for the third round's (s390x, sparc64, ppc32, m68k, sh4), and `OPT-<n>-*`
for the options axis (`ARCH=aarch64` selects the aarch64 form where the
script has one). Each script sources
`repros/common.sh`, which finds the same four linkers as the grid
(`ARCH=` picks the target) and prints each linker's outcome; most also
run the outputs.

A repro is deleted once its bug is fixed: the regression test that keeps it
fixed lives in `crates/bald/tests` (`elf_relocation_edge_fields.rs` and
`elf_relocation_i386_arm_fields.rs` hold the grid's). The findings below
still name the repros as they stood in each round.

## Results (2026-10-22, debug bald built 14:03, GNU ld 2.44, LLD 23.1.1)

| arch | cells | links | runtime (4 jobs) | mismatches | signatures | open signatures after rules |
|---|---|---|---|---|---|---|
| x86_64 | 15,414 | 61,656 | 560 s | 4,059 (3,568 cells) | 147 | 4 (RG-1, RG-2) |
| aarch64 | 7,861 | 31,444 | 507 s | 1,346 (1,192 cells) | 184 | 36 (RG-3, RG-4) |
| riscv64 | 6,623 | 26,492 | 356 s | 2,330 (2,071 cells) | 166 | 59 (RG-1, RG-3…RG-8) |

No bald panics. Every remaining mismatch matches a rule. The open
signatures are all confirmed bugs, each with a repro in `repros/`. Y28-1…5
no longer reproduce.

Against the prototype, on x86-64 only:

- Before: 2,650 candidate cells were reported one per cell, and 131 of
  them (5 %) were bald bugs.
- After: 3,568 cells mismatch. 1,400 of them are new IFUNC cells; without
  IFUNC targets the count is 2,168, and it fell mainly because of the
  restricted boundaries, the DTPOFF and SIZE32 observation fixes, and the
  Y28 fixes. These cells form 147 signatures. The rules triage them into
  30 groups, and what stays open is 4 signatures, all real bugs.
- When this run's results first met the prototype's rules (ported to
  TOML), 37 signatures stayed untriaged and 4 of them were bugs. The other
  33 were mostly GNU ld's IFUNC limitations, which one rule covers.
- agree_unexpected (the harness's own self-check) fell from 126 to 62
  cells.

## Results on the later architectures (2026-10-22, debug bald built 17:09, GNU ld 2.44, LLD 23.1.1)

| arch | cells | links | runtime (4 jobs) | mismatches | signatures | open signatures after rules |
|---|---|---|---|---|---|---|
| i386 | 6,430 | 25,720 | 244 s (native) | 1,882 (1,286 cells) | 178 | 44 (I386-1…7) |
| arm | 7,861 | 31,444 | 484 s | 1,597 (1,084 cells) | 167 | 32 (ARM-1…4) |
| ppc64le | 7,052 | 28,208 | 578 s | 2,942 (2,225 cells) | 229 | 18 (PPC64-1…4) |
| ppc64 (BE ELFv2) | 7,052 | 28,208 | 274 s | 2,550 (2,119 cells) | 183 | 15 (PPC64-1…4) |
| loongarch64 | 6,570 | 26,280 | 326 s | 2,190 (1,431 cells) | 196 | 43 (LA-1…6) |

No bald panics. Every remaining mismatch matches a rule, and every open
signature is a confirmed bug with a repro in `repros/`: I386-1…7, ARM-1…4,
PPC64-1…4 and LA-1…6 (see the rules in `known-differences.toml` for the
summaries). Many are siblings of bugs fixed on x86-64, aarch64 or riscv64
(Y4-1/Y28-3, Y28-1, Y29-1, Y28-5/Y29-4, Y29-3, Y29-7, Y29-8). The ppc64
big-endian dynamic outputs are only linked, so its mismatches take the
triage of their ppc64le twin cells (`triage.TWIN`); it shows no
big-endian-only finding. Re-running x86-64 and aarch64 subsets with the
extended harness gives the same verdicts and shapes as before, and the
three original architectures' stored results triage identically.

After the Y30 fixes (Y30-1 to Y30-21), a fresh run leaves ppc64le, ppc64
and loongarch64 with no open signatures. i386 and arm keep three bug rules
whose remaining cells are reference-linker limitations or one GNU-mode
case: I386-2 (GNU refuses PC16 to a library variable that bald copies),
I386-3 (GNU ld 2.44's own IFUNC-word output is wrong) and ARM-1 (a GNU-mode
position-dependent text word naming a library's protected symbol).

## Results of the options axis (2026-10-22, debug bald built 20:58, GNU ld 2.44, LLD 23.1.1)

| arch | option cells (+ipos) | links | runtime (4 jobs) | mismatches | open signatures after rules |
|---|---|---|---|---|---|
| x86_64 | 21,288 (3,696) | 85,152 | 810 s | 6,387 (5,561 cells) | 11 (OPT-1, OPT-2, OPT-3) |
| aarch64 | 17,181 (2,712) | 68,724 | 1,026 s | 3,246 (2,820 cells) | 19 (OPT-1, OPT-2a; RG-4 again) |

Links count the four links under test; `-shared` cells add GNU ld's loading
PIE. No bald panics, nothing untriaged. New bugs, with repros:

- **OPT-1** GNU mode, `-z nocopyreloc -z notext`: a read-only word naming a
  library object still asks for a COPY and the link fails (x86-64 PIE and
  non-PIE, aarch64 non-PIE); GNU ld and LLD write a text relocation.
- **OPT-2** `-z text` (ld.lld mode's default too): a PIE's read-only word
  naming a loader-bound undefined weak symbol is silently 0; LLD (and on
  aarch64 GNU ld) refuse. ld.lld mode on x86-64 (64, SIZE32, SIZE64), both
  personalities on aarch64 (OPT-2a).
- **OPT-3** (low) ld.lld mode, `-z text`: an executable's read-only SIZE of
  a library object is refused; LLD copies the object and writes its size.

The rest are documented choices (`-Bsymbolic-functions` leaves IFUNCs
interposable, DF_STATIC_TLS, aarch64 GOT relaxation, `-z
dynamic-undefined-weak` as the default), equivalent shapes (GNU's symbolic
IFUNC/TLS records under `-Bsymbolic`, RELR variants of the plain
equivalences), reference bugs (GNU's `--dynamic-list` leaves IFUNCs and TLS
interposable; GNU's aarch64 local-dynamic module slot names the variable, so
an interposer changes it; GNU's `-z text` SIZE of a local; LLD crashes) and
harness limits (load-base values of PC-relative fields to a weak symbol
settled to 0). The aarch64 `RG-4` cells are the plain grid's (GNU-mode PIE
text words naming imports) repeated under other profiles. Harness-class
mismatches are 3.3 % (x86-64) and 3.0 % (aarch64) of the total.

A plain run with the extended harness gives the same verdicts and shapes as
before: 7,346 x86-64 and aarch64 cells re-run with both harnesses differ
only in ASLR-dependent raw values, and every architecture's stored results
triage to an identical report.

## Warm mode

    python3 scripts/reloc-grid/grid.py warm --arch x86_64 --jobs 4                # ~15 min per arch (--budget 900)
    python3 scripts/reloc-grid/grid.py warm --arch aarch64 --budget 0 --sample 50  # 50 cells, no time cap
    python3 scripts/reloc-grid/grid.py warm --arch riscv64 --edits bytes,rename --modes incr
    python3 scripts/reloc-grid/grid.py warm-report [--arch A,B] [-v]              # re-triage stored results
    python3 scripts/reloc-grid/grid.py warm-one x86_64-field-PC32-go_d-p8-text-pie --edits bytes   # keeps its dirs

Checks bald's incremental relinking against itself: a warm relink through
the cache must produce what a cold link (`BALD_CACHE=0`) of the same
inputs produces. Only the two bald personalities link (GNU ld still builds
`libdef.so` and the `-shared`/`-r` second steps, as in the plain grid).
`warm.py` holds the driver and the edits; `warmcore.py` the sampling, the
fast-path parsing, the judging, the rules and the report, shared with the
PE/COFF grid. The cells, sources, assembly and link command lines are the
plain grid's (`Ctx.link_cmd`, `Ctx.finish`).

For a cell, every (edit, mode, personality) gets its own directory with
private copies of `t.o`, `other.o`, `libdef.so` and the start objects:

1. **seed**: the cell's link, cache enabled (`<out>.bald-cache*` beside the
   output);
2. **edit**: the changed inputs are rewritten in place (same inode, as an
   assembler writes), or the command line changes;
3. **warm**: the same link again;
4. **cold**: the same command with `BALD_CACHE=0`, run in `cold/` so the
   output keeps its own name.

Every link passes `--no-fork` (the cache is on disk when the process exits)
and `--stats` (the warm link's path: `null`, `patch` or `full`, and the
reason a fast path was declined); neither is part of the command identity
(`relink_ignored_args` in bald-args). The warm and cold outputs must be
**byte-identical**, the contract of `scripts/fuzz-incremental.py` and of
docs/compatibility.md ("Fast paths are taken only when the result is
byte-identical to a full relink"; `--incremental` output "stays
byte-identical to a scratch incremental link"); ELF documents no exception.
Then the warm output goes through the grid's run step (for `-shared`, GNU
ld's loading PIE; for `-r`, its final link) and the cold one too when the
bytes differ.

Edits (`--edits`, default all; one not applicable to a cell is counted in
the report's "not applicable" line):

| edit | change |
|---|---|
| `null` | none (the null link) |
| `bytes` | the target's magic word (data or the function's constant), same size, in whichever input defines it (`gs_d` when the target has no definition): the patch path |
| `addend` | the relocation's addend (8, 0, −8 or 16 instead), `t.s` regenerated (the reconstruction follows the addend) |
| `vis` | local → global, default → hidden (protected in `libdef.so`), hidden/protected → default |
| `weak` | the target's definition becomes weak |
| `undefweak` | the definition is removed and `t.s` declares the target `.weak`; for `wu`, `other.o` defines it |
| `move_obj` | the definition moves between `t.o` and `other.o` (out of `libdef.so` into `other.o`) |
| `move_dso` | the definition moves into `libdef.so` (rebuilt; out of it into `t.o`) |
| `grow` | a new 16-byte function `pad_fn` appended to `t.o`'s `.text` |
| `pad` | 16 unlabelled bytes appended to `t.o`'s `.text` (the section grows, no symbol changes) |
| `opt` | `-z now` added, or `--no-relax` for GOT/TLS instruction forms |
| `rename` | `other.o` renamed to `otheR.o` (the same length, so the rename proof may apply) |

A library-only edit does not apply to `-static` and `-r` cells (the library
is not an input there). Modes (`--modes`): `plain` and `incr`
(`--incremental`); personalities (`--personalities`): `bald_ld`,
`bald_lld`.

**Sampling.** A full grid × 12 edits × 2 modes × 2 personalities is far too
many relinks, so cells are taken in a greedy maximum-coverage order (seeded
by `--seed`) over the relocation type or form, the target class (kind,
object, binding/visibility: `data-same-hidden`, `dso-func`, ...), the
output, their pairs, the target, the placement and the addend class, until
`--budget` seconds (default 900) or `--sample` cells. The meta file and the
report give the coverage per axis (type, target class, output,
type × output) against the arch's whole grid.

**Divergences** (one per relink): `panic` (the seed, warm or cold link
panicked or timed out), `warm_refuses` / `warm_accepts` (one of the warm and
cold links failed), `bytes` (both linked, outputs differ: the report names
the differing parts, `ehdr`, `phdr` or section names), `run` (the run
results differ), or `bytes+run`. Signatures are arch, kind, edit, mode,
personality, warm path and the diff (or the normalised error line);
`warm-known-differences.toml` classifies them (`bug`, `backlog`,
`documented`, `harness`; its header lists the keys). Results go to
`results/<arch>.warm.jsonl` and `.warm.meta.json`, the report to
`results/report-warm.txt`, which also tallies the decline reasons of
full warm links. `RELOC_GRID_WARM_SELFTEST=1` makes the cold link read the
unedited `t.o` and `other.o`: every edit that reaches the output must then
diverge (a harness check; use another `RELOC_GRID_WORK`).

### Warm results (2026-10-23, debug bald built 07:57, 4 jobs)

| arch | cells sampled (of grid) | relinks | runtime | warm null / patch / full | divergences |
|---|---|---|---|---|---|
| x86_64 | 389 (15,414) | 17,308 | 912 s | 1,367 / 1,736 / 14,205 | 0 |
| aarch64 | 300 (7,861) | 13,808 | 910 s | 998 / 1,131 / 11,679 | 0 |
| riscv64 | 264 (6,623) | 11,684 | 611 s | 852 / 1,052 / 9,780 | 0 |
| i386 | 244 (6,430) | 11,196 | 609 s | 876 / 1,078 / 9,242 | 0 |
| arm | 222 (7,861) | 9,996 | 605 s | 792 / 0 / 9,204 | 0 |
| ppc64le | 211 (7,052) | 9,648 | 1,028 s | 698 / 797 / 8,153 | 0 |
| ppc64 | 338 (7,052) | 15,444 | 800 s | 1,065 / 1,172 / 13,207 | 0 |
| loongarch64 | 245 (6,570) | 11,252 | 608 s | 856 / 0 / 10,396 | 0 |

(`--budget 900` on x86_64 and aarch64, 600 on the others; a cell already
running finishes, so ppc64le's cell whose program hangs on every run, 24
× 20 s, overran.) Every sample covers every relocation type or form,
target class and output, and 86–97 % of the type × output pairs. A relink
is one seed/warm/cold triple; 48 per cell less the edits that do not apply.

No divergence: every warm output is byte-identical to its cold link and
runs the same, no warm link fails or succeeds alone, no panic. The patch
path is reached by `bytes` (same-size data and code edits), `rename` under
`--incremental` and, on x86-64, `pad` under `--incremental`; arm and
loongarch64 never patch (shape-preserving patches are documented for
x86-64, AArch64 and riscv64; i386 and ppc64 patch too). Null edits that
link in full are those whose seed was refused (no cache), except one
x86-64 PIE (`x86_64-insn-jmp_gotpcrelx-if_h-p0-text-pie`, ld.lld, plain)
whose seed left no usable cache once and null-linked in six reruns. With
`RELOC_GRID_WARM_SELFTEST=1` (x86_64, 21 cells, 940 relinks) 684 relinks
diverge, every edit kind that changes `t.o` or `other.o`: the comparison
and the run step catch a wrong output.

## Third round (2026-10-23, debug bald built 16:57, GNU ld 2.44, LLD 23.1.1)

Eight more ELF targets, from the crates `bald-reloc-scan-*` and
`bald-output-apply-*` the earlier grid did not reach:

    RELOC_GRID_TRIPLES="s390x-linux-gnu sparc64-linux-gnu powerpc-linux-gnu m68k-linux-gnu sh4-linux-gnu" \
        scripts/reloc-grid/fetch-binutils.sh     # 37 MB binutils + 34 MB glibc (libc6-<arch>-cross)
    scripts/reloc-grid/run.sh --arch s390x,sparc64,ppc32,m68k,sh4,riscv32,aarch64_be,armeb

(riscv32, aarch64_be and armeb use the riscv64, aarch64 and arm binutils of
the first rounds; `fetch-binutils.sh` without `RELOC_GRID_TRIPLES` fetches
all thirteen.) The new cell modules share `cellkit.py` (target catalogue,
magic words, addends, enumeration, definitions):

- **s390x** (`cells_s390x.py`; qemu-s390x, glibc 2.41): words 64/32/16/8,
  PC64/32/16, GOTOFF64/32, GOTPC, GOT64/32/16, GOTPLT64, PLT64/32,
  PLTOFF64/32/16, TLS_LE64, LDO64, IE64, GOTIE64, NONE; `larl` (PC32DBL and
  @PLT), `brasl`/`jg`/`bras`/`j` calls, `lgrl`, GOTENT, GOTPLTENT, GOT12/20,
  GOTPLT20, the 12- and 20-bit displacements (`la`, `lay`), TLS LE, IE
  (IEENT, GOTIE with the TLS_LOAD marker, GOTIE20, absolute IE64), GD and LD
  with their call markers. LLD is the second reference.
- **sparc64** (`cells_sparc64.py`; qemu-sparc64): words 64/32/16/8,
  UA64/32/16, DISP64..8, PLT64/32, PCPLT32, SIZE64/32, TLS_DTPOFF64/32,
  NONE; HI22/LO10, H44/M44/L44, HH22/HM10/LM22, PC22/PC10 and the 64-bit
  PC forms, PCPLT22/10, HIPLT22/LOPLT10, the 13/22-bit immediates, GOT22/10
  and GOT13 (`-K PIC`), GOTDATA_OP, WDISP30/WPLT30/WDISP22/19/16 and every
  TLS model. GNU as 2.44 cannot install the PCPLT/HIPLT/LOPLT `.reloc`s:
  the cell writes a placeholder at a label `rt<n>_<NAME>` and
  `cellkit.retype` rewrites it. LLD 23 links nothing dynamic here, so every
  form is `GNU_ONLY`.
- **ppc32** (`cells_ppc32.py`, secure PLT; qemu-ppc): words ADDR32/UADDR32,
  ADDR16/UADDR16, REL32, PLTREL32, TPREL32, DTPREL32, NONE; ADDR16 HA/HI/LO
  and plain, REL16 HA/LO, GOT16 (plain and HA/LO), REL24/PLTREL24 calls,
  REL14, inline PLT, TLS LE, IE (with the marker), GD/LD (with and without
  markers). r30 holds the GOT, as GNU's PIC PLT stubs need. The forms LLD
  lacks are `GNU_ONLY`, PLTREL32 (both refuse) `NO_ORACLE`.
- **m68k** (`cells_m68k.py`; qemu-m68k) and **sh4** (`cells_sh4.py`;
  qemu-sh4): GNU ld is the only reference. m68k: 32/16/8, PC32/16/8, GOT32,
  GOT32O, PLT32, PLT32O, TLS words; absolute and PC-relative addresses,
  `bsr`/`jsr`, GOT8O/16O/32O loads and every TLS model in 16- and 32-bit
  offsets (narrow forms as raw words with a `.reloc`). sh4 relocations are
  all words with their addend in place, written with GNU as's operators
  (`.reloc` would put the addend in r_addend): DIR32, REL32, PLT32, GOT32,
  GOTOFF, GOTPC, TLS words, and GCC's TLS sequences, which GNU ld relaxes by
  pattern. Neither target has IFUNC, so those targets are left out.
- **riscv32** (`cells_riscv32.py`): `cells_riscv64.py` rewritten at 32 bits
  (no glibc: static outputs run under qemu-riscv32, the rest only link).
- **aarch64_be** and **armeb** (`cells_aarch64_be.py`, `cells_armeb.py`):
  the little-endian cells assembled big-endian (`-EB`; armeb links `--be8`,
  the `link_extra` of `config.Arch`), static outputs run under qemu.

Harness additions: `ccgas.py` builds the start objects that need GNU as
(sparc64: clang's assembly plus `.register %g7, __thread_self`, as crt1.o
names it, assembled `-K PIC`; m68k and sh4: `start_<arch>.c` is assembly
run through cpp); a cell module's `assembler()` may return extra GNU as
options; `SHAPE_WITHOUT_LLD` (sparc64, m68k, sh4) compares dynamic shapes
against GNU's alone; `triage.TWIN_RULES` lets riscv32, aarch64_be and armeb
take their twin's rules where no twin cell answers. The first eight
architectures' cells, links and stored results triage exactly as before.

| arch | cells | open signatures after rules | findings |
|---|---|---|---|
| s390x | 7,851 | 42 | Z2-s390x-1…5 |
| sparc64 | 8,385 | 87 | Z2-sparc64-1…7 (1, 2 outside the grid) |
| ppc32 | 4,531 | 19 | Z2-ppc32-1…5 |
| m68k | 4,119 | 16 | Z2-m68k-1…4 |
| sh4 | 2,444 | 3 | Z2-sh4-1, 2 |
| riscv32 | 6,167 | 1 | (riscv64's RG-5 again) |
| aarch64_be | 7,861 | 1 | (aarch64's RG-4 again) |
| armeb | 7,861 | 0 | — |

No bald panics. Every open signature is a confirmed bug with a repro in
`repros/` (`Z2-<arch>-<n>-*.sh`; their rules in `known-differences.toml`
give the summary and the source line). Most are siblings of bugs fixed on
the first targets: narrow absolute fields against loader-bound symbols
(Y29-3: s390x-1, sparc64-6, ppc32-5, m68k-1), GNU's bitfield range (Y28-4:
s390x-2, sparc64-4, m68k-2), `-z notext` words naming imports (Y29-4:
s390x-3, ppc32-1, sparc64-7), PC-relative words to undefined weak symbols in
a PIE (I386-4: ppc32-2, m68k-3, sh4-1), LDO32 naming another module's
thread-local (ARM-2: m68k-4, sh4-2), IFUNC words with addends (Y30-3:
sparc64-3), DTP/TP words needing loader records (PPC64-1/3: ppc32-3/4,
sparc64-5). New: s390x-4 (a non-PIE PC64 word naming an import is written
as 0), s390x-5 (`larl f@PLT` to a protected function refused), sparc64-1
(the libraries' undefined STT_REGISTER `__thread_self` is reported as an
undefined reference) and sparc64-2 (bald writes .dynsym register symbols
with value 0, so GNU ld refuses to link against bald's libraries).

Limitations of this round: LLD is a reference only on s390x, ppc32 and
riscv32 (and the twins); sparc64, m68k and sh4 shapes compare against GNU
ld's, which adds records of its own (the `EQ-*-gnu-extra-records` rules).
riscv32, aarch64_be and armeb have no glibc, so their dynamic outputs only
link. ppc32's R_PPC_PLT32 (an inline-PLT slot address, r30-relative in PIC
output) has no cells.

## Limitations

- The shape compares kinds of records, not their number or addends. A GOT
  slot in a static non-PIE output has no dynamic record, so it does not
  show.
- riscv64's sysroot glibc (2.39) has no R_RISCV_TLSDESC. GNU ld 2.44 keeps
  TLS descriptors in executables, so its TLSDESC outputs, and every
  linker's `-shared` TLSDESC outputs, cannot run (`EXIT127`, classified
  `version`).
- A branch to an undefined weak symbol, an instruction-form PLT reference
  to `wu` or `abs_sym`, and SET of an address have no layout-independent
  value. They are harness rules or have no expected value.
- The options axis (x86-64 and aarch64 only) crosses each profile with a
  subset of targets and outputs and with addends 0 and +8; an interposing
  library (rather than the executable) and LD_PRELOAD are not modelled.
  `-Bsymbolic-non-weak`, `--dynamic-list-data` and `-z nodefaultlib` are
  not profiles.
- REL targets (i386, arm) cannot carry an addend wider than the field, so
  their narrow fields have no out-of-field addend cells.
- LLD's i386 outputs often fail to load (`EXIT127`): it emits dynamic
  R_386_16/8/PC16/GOTOFF records glibc rejects. GNU ld's ppc64 outputs fail
  the same way for ADDR32/ADDR16 text relocations. These are
  `REF-*-output-broken`.
- ppc64 big-endian runs only its static outputs (no ELFv2 big-endian
  glibc); ELFv1 (function descriptors) is not covered.
- The loongarch64 images of GNU ld and bald sit above 4 GiB, LLD's lower, so
  32-bit absolute and PC-relative reach to address 0 is layout-dependent
  (`H-loongarch-high-image-base`).
