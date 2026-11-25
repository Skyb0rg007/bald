# PE/COFF relocation grid

The PE/COFF counterpart of `scripts/reloc-grid` (the ELF grid). Every cell
(relocation type or instruction form × target × output × addend ×
placement) is assembled once and linked by six linkers in two driver
families:

| family | references | bald personality (argv[0]) |
|---|---|---|
| `link` | LLD 23.1.5 `rust-lld -flavor link` | `lld-link` (personality `link`) |
| `mingw` | GNU ld (`x86_64-w64-mingw32-ld` / `i686-w64-mingw32-ld`, Ubuntu's 2.41.90 = 2.42 snapshot), LLD 23.1.5 `rust-lld -flavor gnu -m i386pep` (MinGW driver) | `ld -m i386pep\|i386pe` (personality `ld`), `ld.lld -m ...` (personality `lld`) |

bald picks the PE personality from `-m i386pep`/`i386pe`/`arm64pe`
(`bald-args-pe-gnu::emulation`) and GNU-style versus LLD-style from the
program name (`ld` versus `ld.lld`). Each linked EXE runs under Wine 9 (a
DLL output is loaded by a small EXE that LLD links once); outputs are also
compared by their structural *shape*. Mismatches are triaged against
`known-differences.toml` and clustered by signature.

## Run

    scripts/coff-grid/run.sh                          # AMD64 and i386, ~42 min on 4 cores
    scripts/coff-grid/run.sh --arch arm64             # structural ARM64 cells, ~75 s
    scripts/coff-grid/run.sh --filter 'SECREL'        # regex over cell ids; merges into earlier results
    python3 scripts/coff-grid/grid.py report [-v]     # re-triage stored results (after editing rules)
    python3 scripts/coff-grid/grid.py one amd64-field-REL32_4-data-abs_sym-p0-text-exe   # keep its work dir
    python3 scripts/coff-grid/grid.py list --arch i386 --filter DIR32NB
    python3 scripts/coff-grid/grid.py warm --arch amd64 --jobs 4        # warm vs cold relinks, ~15 min (Warm mode)

`run` and `report` take `--fail-on-untriaged`: they exit non-zero when bald
panicked or a mismatch matches no rule. `run` writes `results/report.txt`,
laid out as the ELF grid's report.

Requirements: `llvm-mc`, `llvm-dlltool` and `clang` (LLVM 18 here) for the
MSVC triples, the MinGW binutils (`x86_64-w64-mingw32-ld`,
`i686-w64-mingw32-ld`), rust 1.100.0's `rust-lld`, and `wine` with both the
64- and 32-bit loaders (`wine64`, `wine32:i386`) and an initialized prefix.
The grid starts a persistent `wineserver -p` and boots the prefix once
before the first run, so runs do not race on prefix start-up (and Wine's
services never hold the harness's pipes); output is read from a file, not
a pipe.

### Configuration (environment)

| variable | default | meaning |
|---|---|---|
| `COFF_GRID_WORK` | `$TMPDIR/coff-grid` (`/tmp/coff-grid`) | all outputs: `results/`, per-machine `common/` and `work/` |
| `BALD` | `<repo>/target/debug/bald` | binary under test; hard-linked into `$COFF_GRID_WORK/bin.<pid>/` (symlinks `lld-link`, `ld`, `ld.lld`) for the run |
| `COFF_GRID_LLD` | the pinned toolchain's `rust-lld` (`rust-toolchain.toml`) | as `-flavor link` and `-flavor gnu -m ...` |
| `COFF_GRID_GNU_LD_AMD64`, `_I386` | `x86_64-w64-mingw32-ld`, `i686-w64-mingw32-ld` | GNU ld |
| `COFF_GRID_LLVM_MC`, `_DLLTOOL`, `_CLANG`, `_WINE` | from `PATH` | tools |
| `COFF_GRID_RULES` | `known-differences.toml` here | rules file |

Each cell's work directory is deleted after judging unless `--keep`;
sources are deterministic, so `grid.py one ID` rebuilds any cell.

## Code layout and what is shared with the ELF grid

The cell model, link commands, runner and shape reader are PE-specific; the
judging and triage machinery is `reloc-grid`'s, loaded by path
(`coff_triage.py` loads `scripts/reloc-grid/triage.py` as `rg_triage`,
`grid.py` loads `scripts/reloc-grid/grid.py` as `rg_grid`). The module
names here avoid `reloc-grid`'s `config`/`triage`/`warm`, since both
directories are imported by path.

- `grid.py`: driver (`run`, `report`, `one`, `list`), link commands, Wine
  runner, oracle (`judge`, `judge_shape`), bald snapshot.
- `coff_cells.py`: the cells and their `t.s`; `coffpatch.py`: post-assembly
  relocation edits; `start.c`: the freestanding entry points and the
  helpers cells call; `peshape.py`: the shape; `arm64eval.py`: the static
  ARM64 evaluator; `coff_triage.py`: mismatches, rules, report.

## Cells

Each `t.s` (llvm-mc, MSVC triple) defines `observe()`, which reads the
relocated field (or runs the relocated instruction) and computes a value
that does not depend on layout, and `cell_expected()`, the value a correct
link gives. `start.c` (clang, `-ffreestanding`, no CRT) is the EXE entry:
it calls both, prints `V <hex>` with `WriteFile` and exits 0 when they
agree, else 1; an unhandled exception prints `V CRASH` (exit 3), so a
crash never reaches Wine's debugger. Its helpers find the module's own
section table through `__ImageBase`: `cg_secbase` (start of the section
holding an address, for SECREL), `cg_secidx` (its 1-based index, for
SECTION) and `cg_base`; `tlssup` (linked only for TLS targets) provides
`_tls_used`, `_tls_index`, the `.tls`/`.tls$ZZZ` bounds and `cg_tlsblock`
(the thread's TLS block from the TEB).

observe()'s value is the target's magic word (data: loaded through the
address; functions: called through it; `__imp_` data: loaded through the
IAT slot and then the address; `__imp_` functions: called through the
slot), 0x1234 for `abs_sym`, 0 for the undefined weak `wu`, 0 for the
field's own label `site`, or the addend for IMAGE_REL_*_ABSOLUTE.
Reconstruction per field: ADDR64/ADDR32/DIR32 `field − A`; ADDR32NB/DIR32NB
`field − A + ImageBase`; REL32_k `field + P + 4 + k − A`; SECREL
`field − A + cg_secbase(&S)` (TLS: `+ cg_tlsblock()`); SECTION
`field == cg_secidx(&S)`.

Neither llvm-mc nor GNU as writes IMAGE_REL_AMD64_REL32_1..5, the ABSOLUTE
type or the unsupported types, and llvm-mc names local labels rather than
section symbols. A cell marks its field with a static label `__fix0`, and
`coffpatch.py` sets the relocation type (REL32_k: the field is assembled as
`.long S+A` behind the opcode bytes of a rip-relative instruction with a
k-byte immediate) or points the relocation at the section symbol, adding
the symbol's offset to the implicit addend (`sec_d`).

Targets: `loc_d`/`loc_f` (static labels), `gs_d`/`gs_f` (globals in t.o),
`go_d`/`go_f` (globals in another object), `wd` (weak external whose
default t.o defines), `wo` (weak in t.o, strong in the other object),
`wu` (undefined weak, absolute-0 default), `abs_sym` (global absolute
0x1234 in the other object), `sec_d` (section symbol + offset), `cd_d`/`cd_f`
(COMDAT `discard` members defined in both objects), `imp_d`/`imp_f`
(`__imp_dso_d`, `__imp_dso_f` from an llvm-dlltool import library of
`libdef.dll`), `dso_f` (the bare import: its jump thunk), `tl_loc`/`tl_o`
(variables in `.tls$B`), and `site`.

Outputs: `exe` (each driver's defaults: base 0x140000000 on AMD64,
0x400000 on i386, dynamic base), `exe_fixed` (`/fixed`; GNU
`--disable-dynamicbase --disable-reloc-section`), `exe_low` (AMD64:
`/base:0x400000 /largeaddressaware:no`, MinGW `--image-base=0x400000`),
`exe_reloc` (base 0x7ffe0000, KUSER_SHARED_DATA, so the loader must apply
`.reloc`), `dll` (loaded by the LLD-linked `loader.exe`), `dll_reloc` (the
DLL prefers the loader's base, so it is moved). Addends 0 and ±8; for
`abs_sym` and `site` also the field extremes (ADDR64 ±2^63, 32-bit fields
0x7fffffff, −0x80000000, 0xffffffff−0x1234, −0x2000). Placement: `.text`,
`.data`, `.rdata`.

- **AMD64**: ADDR64, ADDR32, ADDR32NB, REL32, REL32_1..5, SECREL, SECTION,
  ABSOLUTE and the unsupported SECREL7, SREL32, TOKEN as data words; and
  executed instruction forms: `lea S+A(%rip)`, `call`, `jmp` (tail call),
  rip-relative `mov` loads (including `mov __imp_x(%rip)` and
  `call *__imp_f(%rip)`), `movabs $S+A` (ADDR64) and `movl $S+A`
  (ADDR32). REL32_1..5 use `.text`/`.data` and the exe, exe_low, exe_reloc
  and dll outputs.
- **i386**: DIR32, DIR32NB, REL32, SECREL, SECTION, ABSOLUTE and the
  unsupported SECREL7, TOKEN; forms `movl $S+A`, `call`, `jmp`, absolute
  `mov` loads. lld-link links pass `/safeseh:no` (llvm-mc objects have no
  `@feat.00`).
- **ARM64** (structural; no runner): ADDR64, ADDR32, ADDR32NB, REL32,
  SECREL, SECTION, ABSOLUTE, TOKEN words and `adrp`, `adr`, `add :lo12:`,
  `ldr :lo12:`, `bl`, `b`, `b.eq`, `cbz`, `tbz`, `add/ldr :secrel_lo12:`,
  `add :secrel_hi12:`. A cell writes a signature, an ADDR64 word naming
  the target and the field; `arm64eval.py` finds them in the linked image
  and decodes the field against that word (0 when right). No GNU ld
  targets ARM64 here, so both MinGW personalities follow LLD's MinGW
  driver.

PC- and image-relative fields naming `wu` or `abs_sym` (outside the image)
are left out of the moved outputs (`dll`, `dll_reloc`, `exe_reloc`): once
the loader moves an image, no linker's value there is layout-independent.
On AMD64 they have no expected value except in `exe_low` (a 2 GiB reach
from a low image holds them).

## Oracle

Each link has an outcome: REFUSE, PANIC (always a hit), or
RUN:<value | CRASH | EXITn | TIMEOUT>. In the `link` family bald as
lld-link must match LLD's lld-link. In the `mingw` family the ELF grid's
rule applies: when GNU ld and LLD's MinGW driver agree, both bald
personalities must match them; when they disagree, bald as `ld` follows
GNU ld and bald as `ld.lld` follows LLD. The verdicts per family are the
ELF grid's (`agree_run`, `agree_unexpected` — the references agree on a
value other than the expected one, the harness's self-check —,
`all_refuse`, `agree_mixed`, `cand_runtime`, `cand_bald_refuses`,
`cand_bald_accepts`, `panic`).

**Shape** (`peshape.py`). When all of a family's links ran, each image is
reduced to a set of tokens: `BASE:<KIND>@<text|rdata|data>` per kind of
base relocation and the kind of section of its site,
`IMP:<dll>!<name>` per import (kernel32's left out), `EXP:<name>` per
export (the harness's `observe`/`cell_expected` left out), `TLS` (a TLS
directory), `RELSTRIP` and `DYNBASE`. Shapes are judged by the same rule;
a difference is a `shape` mismatch shown as `+extra -missing` tokens.

## Triage

As in the ELF grid: a *mismatch* is one bald personality disagreeing with
its reference in one cell (kind `run`, `shape`, `panic`, or `harness` for a
cell that did not assemble); its *signature* is machine, kind, type/form,
personality, `ref->bald` outcome signatures, and the normalized first error
line or the shape diff. Rules in `known-differences.toml` (its header lists
the keys: the ELF grid's plus `driver`, `link`/`link_msg` for the lld-link
reference) assign a class: `bug`, `backlog`, `documented`,
`reference-bug`, `version`, `equivalent`, `harness`. `grid.py report`
re-applies them without linking and lists rules that matched nothing.

## Regression tests

A confirmed bug gets a test with its fix (for example
`crates/bald/tests/pe/mingw_gnu.rs` and `crates/bald-pe-gnu-reach`). LLD's
silent REL32 truncation is classed as an LLD bug (`REF-LLD-rel32-wrapped`);
bald refuses it in every personality.

## Warm mode

    python3 scripts/coff-grid/grid.py warm --arch amd64 --jobs 4              # --budget 900 (s) by default
    python3 scripts/coff-grid/grid.py warm --personalities all --modes incr,plain --budget 300
    python3 scripts/coff-grid/grid.py warm-report [-v]
    python3 scripts/coff-grid/grid.py warm-one amd64-field-REL32-data-go_d-p8-text-exe --edits grow

`coff_warm.py` is the PE counterpart of the ELF grid's warm mode
(`scripts/reloc-grid/README.md`, Warm mode), and shares its
`warmcore.py` (loaded by path): seed link with the cache, edit, warm
relink, cold link (`BALD_CACHE=0`) into `cold/`, compare, then run the
warm image under Wine (and the cold one when the bytes differ). The cells,
`t.s`, `coffpatch` edits and link command lines are the plain grid's
(`Ctx.link_cmd`, `Ctx.run_product`); `t.o` and `other.o` are private
copies per relink, the rest stays in `common/`.

- Modes: `incr` (lld-link `/incremental`, MinGW `--incremental`; the
  default) and `plain`. PE keeps no cache without `/incremental` (a named
  `BALD_CACHE` does not enable one either), so `plain` only checks that
  nothing is reused.
- Personalities: `bald_link` and `bald_ld` by default, `bald_lld` with
  `--personalities all`.
- Edits: the ELF set without `move_dso` (`libdef.dll` and its import
  library stay fixed). COFF has no visibility, so `vis` makes an external
  definition static (or a static one external); `weak` toggles `.globl` and
  `.weak`; `bytes` flips bit 16 of the target's magic word (same size); `opt`
  adds `/nxcompat:no` (`--disable-nxcompat`).
- Equal means byte-identical, except for a **re-placing patch** (warm path
  `replace`, the `pe-replace` phase), whose "output matches a full link in
  behaviour, not bytes" (docs/compatibility.md, Incremental relinking): its
  byte differences are classified `documented` (`DOC-pe-replace` in
  `warm-known-differences.toml`); its run result must still match.

`plain` links are always full (no cache); `rename` and `opt` always link
in full.

## Limitations

- The shape compares kinds of base relocations, not their number; imports
  and exports by name.
- Targets outside the image (`wu`, `abs_sym`) have no layout-independent
  value for PC- or image-relative fields at a high base or in a moved
  image; those cells are judged by link outcome and agreement only.
- ARM64 is static: `arm64eval.py` decodes each field against an ADDR64
  word naming the same target, so ADDR64 itself is checked only by
  agreement; no GNU ld for ARM64 PE here.
- No auto-import (MinGW pseudo-relocations need the CRT's runtime
  relocator), delay-load, `/GUARD`, `/OPT:REF`/ICF, LTO or COFF archive
  axes; no ARM64EC.
- GNU ld 2.42's `pep` emulation has no `--disable-large-address-aware`
  and LLD's MinGW driver none at all, so `exe_low` differs only in base for
  the MinGW drivers.
