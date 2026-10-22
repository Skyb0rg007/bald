# Relocation grid

An enumerated four-way differential test of bald's ELF relocation handling
on x86-64, aarch64 and riscv64. Every cell (relocation type or instruction
form × target kind × output kind × addend × placement) is assembled once
and linked by bald as `ld`, bald as `ld.lld` (the personality comes from
the argv[0] symlink name), GNU ld and LLD; each output is run (natively or
under qemu-user) and the outcomes are compared. Accepted links are also
compared by their *dynamic shape*. Mismatches are triaged against
`known-differences.toml` and clustered by signature.

## Run

    scripts/reloc-grid/run.sh                       # all three architectures, ~25 min on 4 cores
    scripts/reloc-grid/run.sh --arch aarch64        # one architecture
    scripts/reloc-grid/run.sh --filter 'GOTPCREL'   # regex over cell ids; merges into earlier results
    python3 scripts/reloc-grid/grid.py report [-v]  # re-triage stored results (after editing rules)
    python3 scripts/reloc-grid/grid.py one x86_64-field-PC16-abs_sym-p0-text-static   # keep its work dir
    python3 scripts/reloc-grid/grid.py list --arch riscv64 --filter desc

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

### Configuration (environment)

| variable | default | meaning |
|---|---|---|
| `RELOC_GRID_WORK` | `${TMPDIR:-/tmp}/reloc-grid` | all outputs: `results/`, per-arch `common/` and `work/` |
| `BALD` | `<repo>/target/debug/bald` | binary under test; hard-linked into `$RELOC_GRID_WORK/bin.<pid>/` for the run, so a concurrent rebuild does not change it mid-run |
| `RELOC_GRID_BINUTILS` | `$RELOC_GRID_WORK/binutils-2.44` if present, else `system` | root of an extracted binutils (`usr/bin/<triple>-ld`); `system` uses the host's |
| `RELOC_GRID_GNU_LD_X86_64` (`_AARCH64`, `_RISCV64`) | — | one GNU ld binary, overriding the above |
| `RELOC_GRID_LLD` | rust 1.99.0's `rust-lld` (LLD 23.1.1) | run as `-flavor gnu` |
| `RELOC_GRID_AS_<ARCH>` | host `as` / `<triple>-as` (2.42) | assembler |
| `RELOC_GRID_LLVM_MC` | `llvm-mc` | for cells naming relocations GNU as lacks |
| `RELOC_GRID_SYSROOT_AARCH64`, `_RISCV64` | `/usr/<triple>` | loader prefix for qemu |
| `RELOC_GRID_RULES` | `known-differences.toml` here | rules file |

`fetch-binutils.sh` downloads Debian trixie's binutils 2.44 `.deb`s
(`binutils-{x86-64,aarch64,riscv64}-linux-gnu`, `libbinutils`, `libctf0`,
`libctf-nobfd0`, `libsframe1`, `libjansson4`) and extracts them with
`dpkg-deb -x` into `$RELOC_GRID_WORK/binutils-2.44` (35 MB). The grid then
uses that directory automatically, and runs its `ld` with
`LD_LIBRARY_PATH=<dir>/usr/lib/x86_64-linux-gnu`. The tools in use are
recorded in `results/<arch>.meta.json`.

Disk: a full run keeps about 16 MB (`results/<arch>.jsonl`,
`<arch>.meta.json`, `report.txt`). Each cell's work directory is deleted
after judging unless `--keep` is given; sources are deterministic, so
`grid.py one CELL_ID` rebuilds any cell.

## Cells

`cells_<arch>.py` enumerates the cells and writes one `t.s` per cell. Its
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
- `backlog`: a CORRECTNESS-BACKLOG.md id.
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
grid and `Y28-*` for the prototype's backlog items. Each script sources
`repros/common.sh`, which finds the same four linkers as the grid
(`ARCH=` picks the target) and prints each linker's outcome; most also
run the outputs.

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
- No `-z text`, version script, `--no-relax` or `-Bsymbolic` axes.
