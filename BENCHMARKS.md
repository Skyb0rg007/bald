# Benchmarks

Run `scripts/bench-scorecard.py`. It has no workload, linker, run-count, or
thread-count options: a score is comparable only when the complete matrix ran.
`scripts/bench-vs-all.sh` is a compatibility alias for the same command.

The scorecard rebuilds Bald from the measured source tree with its committed
shipping PGO profile and trains Wild on the common full-link subset, then
prints both commits, complete source-tree, binary and PGO profile hashes,
Wild's source/corpus training key, toolchain/host identity, exact CPU affinity,
host/cgroup controls (including ancestor limits) and start/end load. An untimed
`strace` provenance link records and content-addresses every regular file each
linker actually opens, including `-L`/`-l` results, linker scripts, plugins and
thin-archive members. Inputs are rehashed after the timed suite, and publication
fails if any changed. The direct-argv-only fingerprint is retained separately
for compatibility. The edited-relink row separately records both phase argv,
its regenerated-state recipe and every immutable source object.
Every linker is invoked directly with a fresh output, Bald's full-link cache is
disabled, and wall, completion and CPU start at the same pre-exec release
boundary. Caller wall stops at linker-parent exit; completion and cgroup CPU
continue until all descendants drain. Memory resets cgroup `memory.peak` while
the launcher is blocked at that same ready/go boundary and records the starting
`memory.current`, so early linker allocations cannot be erased or launcher
residue hidden. When that controller is unavailable, the report labels its
fallback as sampled aggregate RSS, which double-counts shared pages.
Every output is executed (or loaded and called for the shared-library row).
Results report `exp(median(log(Wild/Bald)))` over adjacent order-balanced pairs
with a paired bootstrap 95% interval, total CPU, memory, completion latency and
output size. The JSON retains every raw sample and states that aggregate
intervals quantify run noise conditional on the fixed workload set.
Each cell's seeded AB/BA schedule is balanced to within one pair and stored in
the report, avoiding deterministic two-sample aliasing without losing balance.

The fixed matrix separates the six PGO-trained workloads from held-out C++
release/function-section, Rust release, shared-library, and 1/25/100-percent
archive-extraction cases. It also includes matched 1/4/all-CPU Bald/Wild
scaling and a one-object edited relink. Inputs are warm in the kernel page
cache; “fresh” means a new output and no Bald incremental-cache reuse. Ambient linker, Rayon, loader, and allocator
tuning variables are removed from both linkers' and verification environments; ambient compiler overrides are also
removed while constructing the measured artifacts.

Captured-application reports keep non-LTO, ThinLTO, full-LTO and unrecognized
LTO-policy links in separate populations. There is no latency aggregate across
those strata. LTO rows measure the complete direct-linker interval, including
plugin/backend work that the linker orchestrates before its parent exits; no
estimate of “unavoidable compiler work” is subtracted.

Historical updates before round 290 often use “X% faster” for `1 - Bald/Wild`.
That quantity is precisely **X% lower latency**; multiplicative speedup is
`Wild/Bald` and has a different percentage. Raw ratios in those updates remain
unambiguous. New results use “lower latency” or an explicit `Wild/Bald` factor.

## Update - 2026-08-18 (round 336): debug info that pointed at nothing

Four rounds of partial-link fidelity fixes made it worth asking whether the
seam was exhausted. A sweep comparing *every* structural property of a staged
object against GNU ld's — section types, flags, entsizes, alignments,
per-section relocation histograms, COMDAT group counts, symbols — across mixed
C/C++, IFUNC, STL, constructor priorities and clang-produced inputs found two
things left.

The small one: relocation sections belonging to a COMDAT group did not carry
`SHF_GROUP`. Bald listed them as group members, which is what a consumer acts
on, and left the flag ELF requires off. GNU ld sets it; Bald does now.

The real one came from folding that sweep into `fuzz-relocatable.py`, which
found it on the first case. In `.rela.debug_addr` and `.rela.debug_line`, Bald
emitted five `R_X86_64_NONE` where GNU ld emitted real relocations. Each
pointed into a COMDAT copy that had lost its election — an inline function
whose twin survived elsewhere. Neutralizing such a reference is a *final*
link's rule; in a partial the debug info holding it is still in the output and
still needs a target, and the winning copy is right there. The cost was
concrete: `.debug_addr` in the final executable came out with five zero entries
where inline functions' addresses belonged, so a debugger reading them got
address 0. Bald now points them at the copy that won.

The first attempt at that fix broke every C++ link. `.eh_frame` is the opposite
case: the surviving copy carries its own FDE, so redirecting produced two FDEs
for one function and GNU ld refused the image outright — "`.eh_frame_hdr`
refers to overlapping FDEs". The rule is not "redirect" but "redirect from a
section that is not allocated": debug tables follow the winner, `.eh_frame`
stays neutralized. Both halves are now asserted by one test, and Bald's partial
carries exactly the relocations GNU ld's does — the same single neutralized
`.eh_frame` entry, and no zero addresses.

The fuzzer now compares how the two partials *describe* themselves — section
shape and per-table relocation histograms — alongside the symbol and
`--gc-sections` oracles from the last two rounds. Sizes are deliberately not
compared: two linkers may pad or order content differently and still preserve
everything the next link needs. Four seeds run clean, 408 cases.

One difference is exempted rather than fixed: GNU ld copies a clang input's
`.llvm_addrsig` section forward while Bald consumes it. Every table this host's
clang produces is empty — with `-faddrsig` too — so neither behaviour carries
information the next link could act on.

The full gate is green with 214 integration tests, the AArch64/RISC-V
differential sweeps, all 38 PE cases under Wine, all twenty-two subprocess
fuzzers, the 595-cycle incremental soak, byte-identical self-host and the
executable corpus; 77 macOS/SDK/lipo omissions remain loud skips.

The perf gate passed with six rows inside +0.05% and w6null at +1.24%, and the
first version of this entry blamed that row on the survivor map allocated by
the fix above. That was wrong, and worth recording as wrong: w6null is a
*cached relink* of mold, the survivor map lives in the relocatable writer, and
the only shipped-code change this round is in that writer — the code cannot
execute on that load at all. Re-running reproduced the row (+1.39%), so it was
not noise either.

What it was is the case round 320 documented: adding a dependency to a crate
invalidates part of the profile, and the smallest load in the matrix resolves
that at 1.7M instructions where the larger ones cannot. Re-selection settled
it — the incumbent scored 1.45% worst-row against 0% for a fresh draw, and the
adopted profile makes *every* row faster than the control, from -0.32% on w10
to -1.46% on w1. A row that no code path can explain is a profile question, not
a code question, and checking which one it is costs a single re-selection.

The control is round 335's shipping binary
`20b62f6715bf0d2f6e1f6d966f56ad40e8567df3daf7967c5f3e110736e7d443`, rebuilt
and hash-verified; this round ships
`d186875e6605cebfeb019610d4f9d81749e8c9383378d4386b4efc607ff05555`
against profile
`861980acedc05a95312f40c27b201176feee9bc81f93b5c0d893a2c7bdff4555`.
The deterministic gate is `/tmp/bald-comdatdebug-round336-perf-gate.txt` and
the full-test log `/tmp/bald-comdatdebug-round336-full-test.txt`.

## Update - 2026-08-18 (round 335): file symbols, and an ABI the output never claimed

Round 334 added an oracle for what a partial link preserves in its *sections*.
The symbol table was still unchecked, and a hand comparison against GNU ld
found the gap immediately: Bald's `-r` output dropped every `STT_FILE` symbol.
That symbol names the source each following local came from, so a staged build
lost the file association for every static it contained — `rich.cc` was in the
final symbol table of a direct build and absent from a staged one, permanently.
It is preserved now; its `st_shndx` is already `SHN_ABS`, so nothing else had
to change.

The fuzzer gained the matching oracle: whatever named symbols GNU ld's partial
carries, Bald's must carry, with the same type, binding and visibility. Against
round 333's binary it fires on the first case with fourteen missing `STT_FILE`
symbols. Against the current one it found something else.

`shared_data` — a C++17 inline variable, which GCC emits as `STB_GNU_UNIQUE` —
read back as `<OS specific>: 10` from Bald's output where GNU ld's said
`UNIQUE`. The binding value was identical; what differed was that Bald never
set `EI_OSABI`. `STB_GNU_UNIQUE` and `STT_GNU_IFUNC` live in the OS-specific
ranges, and a reader decodes them only for an object that claims the GNU ABI.
An IFUNC executable from Bald reported *no* IFUNC symbols to `readelf` at all.
Both programs ran correctly — glibc resolves IRELATIVE regardless — so this was
never going to show up in a runtime oracle.

The rule is bfd's: the claim travels from the inputs. The assembler stamps any
object that uses a GNU extension, so one stamped input stamps the output, which
costs one byte read per file. A program using neither extension stays SYSV, and
a regression test asserts that too — over-claiming would be its own divergence.

The first version of the oracle reported this as a *dropped* symbol, which it
was not: `<OS specific>: 10` occupies three columns where `UNIQUE` occupies
one, and a left-anchored parse of `readelf -sW` silently read the wrong fields.
It anchors from the right now. A check that misnames what it found is worth
less than the bug it caught.

The full gate is green with 213 integration tests, the AArch64/RISC-V
differential sweeps, all 38 PE cases under Wine, all twenty-two subprocess
fuzzers, the 595-cycle incremental soak, byte-identical self-host and the
executable corpus; 77 macOS/SDK/lipo omissions remain loud skips. The perf gate
passes with five of seven rows moving less than 0.005%.

One measured difference is left unchased: GNU ld emits a `FILE` symbol named
`Scrt1.o` for an input that contains no `STT_FILE` symbol of its own, and does
*not* do the same for a hand-assembled object in the same link. Bald emits
neither. Whatever rule produces that has not been identified, and guessing at
it would be worse than recording it.

The control is round 334's shipping binary
`72bffff3d09257197b048d194867ad9a9b84b607a7dcaa7404f79a3271bce068`, rebuilt
and hash-verified; this round ships
`20b62f6715bf0d2f6e1f6d966f56ad40e8567df3daf7967c5f3e110736e7d443`.
The deterministic gate is `/tmp/bald-osabi-round335-perf-gate.txt` and the
full-test log `/tmp/bald-osabi-round335-full-test.txt`.

## Update - 2026-08-18 (round 334): an oracle for what a partial link preserves

Round 333's defect had a property no test could see: every program still
printed the right answer, and the binary was simply larger than it should have
been. `fuzz-relocatable.py` had been cross-linking four executables per case
and checking all of them against a runtime oracle, which is exactly why it
missed it.

It now checks what the partial *preserved*. Every generated unit gains two
never-referenced functions, and each producer's `-r` object is final-linked by
the same consumer with `--gc-sections`. The set of dead functions that survive
must be identical through both partials — one consumer, two producers, so any
difference is a difference in what the partial kept. Pointed at round 332's
shipping binary the check fires on the first case (ten dead functions
uncollectable through Bald's partial, none through GNU ld's); against the
current binary it is clean.

Probing the neighbouring properties by hand then found another instance of the
same class. Bald's partial dropped `SHF_MERGE|SHF_STRINGS` and the entsize:
`.rodata.str1.8` came out flagged as plain data, so nothing downstream could
merge the strings a staged bundle had duplicated. Two objects sharing one
literal produced 90 bytes of `.rodata` through Bald's partial against 53
through GNU ld's, and no later link could recover it. A relocatable output
section now takes the union of its contributors' flags and their entsize —
they all share a name, which is the whole reason they merged — and the same
case yields 58 bytes. A direct link of the same objects is 50 under both
linkers, so staging still costs a few bytes on either side; Bald's residue is
five bytes larger than GNU's, which is a size question rather than a
correctness one.

With that, a staged object's section table matches GNU ld's exactly on all 27
shared sections: same types, same flags, same entsizes, with neither linker
emitting a section the other omits.

The full gate is green with 212 integration tests, the AArch64/RISC-V
differential sweeps, all 38 PE cases under Wine, all twenty-two subprocess
fuzzers, the 595-cycle incremental soak, byte-identical self-host and the
executable corpus; 77 macOS/SDK/lipo omissions remain loud skips. The perf gate
passes with six of seven rows inside +0.14%.

The control is round 333's shipping binary
`ea4854a552683691f975c81b53c01137e6afb6671b84b380fde43894b1c68b80`, rebuilt
and hash-verified; this round ships
`72bffff3d09257197b048d194867ad9a9b84b607a7dcaa7404f79a3271bce068`.
The deterministic gate is `/tmp/bald-relflags-round334-perf-gate.txt` and the
full-test log `/tmp/bald-relflags-round334-full-test.txt`.

## Update - 2026-08-18 (round 333): what a -r stage was spending, and a 16-bit field

Round 332 fixed the priority names a relocatable link was collapsing. The same
collapse applied to every other name, and it cost more than ordering.

Bald's `-r` output merged `.text.dead_alpha` into `.text`. GNU ld merges only
exactly-equal names, because a relocatable output is an input to a later link
and each input section is that link's smallest collectable unit. Fusing them
made the unit the whole blob: after a Bald `-r` stage, `--gc-sections` in the
final link collected *nothing*. Three dead functions that GNU dropped were
still in the binary, and the two-stage build that most C projects reach for —
bundle a subsystem with `ld -r`, then link it — silently paid for every dead
function it thought it was dropping. Input names are preserved now; the staged
object carries the same five `.text.*` sections GNU produces, the final link
collects all three dead functions, and a large staged link is 5x faster than
GNU ld's at identical section counts.

That fix immediately hit a wall that had been there all along. `e_shnum` and
`st_shndx` are 16-bit fields, and Bald's writer cast to them. One section per
function passes 65535 on a large translation unit, so a 70,013-section output
came back as 4,477: garbage section names, no symbols, an object `readelf`
could not parse. ELF's answer is to move the count into section header 0 and
each oversized symbol index into a parallel `.symtab_shndx` table — an encoding
Bald's *reader* has always understood. The writer emits it now, and section
indices are `u32` internally, with reserved values (`SHN_ABS`, `SHN_COMMON`)
kept distinct from real indices rather than sharing a number line with them,
which is the part of this encoding that invites silent breakage.

One more defect fell out of testing that. `SHT_SYMTAB_SHNDX` was not in the
list of structurally-consumed section types, so an input object carrying one
had it copied forward as ordinary content — leaving a stale extended table in
front of the regenerated one, which Bald's own reader then picked and rejected
("shorter than the symbol table"). It joins `SHT_SYMTAB`/`SHT_STRTAB`/
`SHT_RELA`/`SHT_GROUP` on that list.

A 66,000-section object now stages, double-stages and links into a running
program, with `readelf` reporting the escaped forms (`0 (66009)` for the count,
`65535 (66007)` for the string-table index) that a truncating writer cannot
produce. Two regression tests cover the granularity and the encoding; the
66k-section input is assembled in half a second, so the scale case is cheap
enough to keep in the suite.

The full gate is green with 211 integration tests, the AArch64/RISC-V
differential sweeps, all 38 PE cases under Wine, all twenty-two subprocess
fuzzers, the 595-cycle incremental soak, byte-identical self-host and the
executable corpus; 77 macOS/SDK/lipo omissions remain loud skips. The perf gate
passes with every row inside +0.33% — the cost of one more arm in the
section-type match that classification runs per input section.

The control is round 332's shipping binary
`7b0156dcb4642ffa7e0f247ebaa3bd0832f9a2795c35d15b0a62d07ffd9a42ab`, rebuilt
and hash-verified; this round ships
`ea4854a552683691f975c81b53c01137e6afb6671b84b380fde43894b1c68b80`.
The deterministic gate is `/tmp/bald-relnames-round333-perf-gate.txt` and the
full-test log `/tmp/bald-relnames-round333-full-test.txt`.

## Update - 2026-08-18 (round 332): two-stage builds initialized in the wrong order

A new fuzzer, `scripts/fuzz-init-order.py`, and two real defects behind it.

Static initialization order is checkable only against a model. The linker sorts
`.init_array.00101` ahead of `.init_array.00500` ahead of the plain
`.init_array`, keeps input order inside each priority, builds `.fini_array` the
same way for the runtime to walk backwards, and has to do all of it through
archive extraction, partial links and `--gc-sections`. Every way of getting it
wrong still links and still runs. The fuzzer generates units whose constructors
and destructors announce themselves, links them in a shuffled order through a
random combination of those paths, and compares the program's output against a
model of the exact expected sequence. GNU ld validates the model first.

It found a defect on the second case. Bald's relocatable output collapsed
`.init_array.00101`, `.init_array.00150` and `.init_array.00500` into a single
`.init_array` — the final-link rule, applied one stage too early. The number in
the section name *is* the next link's sort key, so a `-r` stage spent it: the
entries kept their order among themselves and lost it against every other
object. A two-stage build ran a `constructor(500)` before an unprioritized one
from another unit, linked cleanly, and exited 0. GNU ld keeps each priority
section distinct in `-r` output for exactly this reason.

Keeping the names uncovered a second defect underneath. The priority-sorting
pass ends by *assigning* each array section's size from the contributions it
recorded, and with the names preserved it now recorded none — so it zeroed a
`.init_array` whose relocations were still being emitted. The observable was
worse than the first bug: the program called a constructor at exit, where a
destructor belonged. The pass is now skipped in relocatable links rather than
run with nothing to do.

The model needed one correction of its own, which GNU caught rather than Bald:
`constructor(65535)` compiles to the plain `.init_array`, because 65535 is
GCC's `DEFAULT_INIT_PRIORITY`. That spelling stays in the generated sources —
it is now a coverage dimension asserting the linker agrees — and the model
treats it as unprioritized.

About 3,000 cases across four seeds are clean after the fixes, covering
archives, unreferenced archive members, `--whole-archive`, partial links and
section GC. The fuzzer joins the gate as the twenty-second.

The full gate is green with 209 integration tests, the AArch64/RISC-V
differential sweeps, all 38 PE cases under Wine, all twenty-two subprocess
fuzzers, the 595-cycle incremental soak, byte-identical self-host and the
executable corpus; 77 macOS/SDK/lipo omissions remain loud skips. The perf gate
is flat — five of seven rows move by less than 0.005% — because the change
touches only the serial walk a relocatable link takes.

The control is round 331's shipping binary
`d935fcb88db7b0cf16788d6c200fa1a1a105fd24c4646d837d31e2ce5562e05e`, rebuilt
and hash-verified; this round ships
`7b0156dcb4642ffa7e0f247ebaa3bd0832f9a2795c35d15b0a62d07ffd9a42ab`.
The deterministic gate is `/tmp/bald-initorder-round332-perf-gate.txt` and the
full-test log `/tmp/bald-initorder-round332-full-test.txt`.

## Update - 2026-08-18 (round 331): --no-eh-frame-hdr, and the write that ate the ELF magic

The second flag round 329 put down. `--no-eh-frame-hdr` had produced a file
that was not an ELF file at all, and the reason turned out to be worth more
than the flag. `write_eh_frame` guards on `.eh_frame` existing and then
unconditionally `unwrap()`s the *header* section index, writing twelve bytes
plus the FDE table at `hdr.offset`. A section that was never placed reports
offset 0, so those bytes went over `e_ident` and the output stopped being ELF.
The state "`.eh_frame` without its index" was unrepresentable, and the code
expressed that with an unwrap that could not fire — the write ran first.

The header block is now conditional on the same Option the phdr count already
keys on, so suppressing the index suppresses the write too. With that, the flag
is three lines: no section, no `PT_GNU_EH_FRAME`, `.eh_frame` untouched.

Bald and GNU ld now agree on the whole observable shape. Both drop the section
and exactly one program header (13 to 12 for GNU, 12 to 11 for Bald, which
emits one fewer to begin with), both keep `.eh_frame`, and both produce a
C++ binary whose throw is no longer caught — `terminate called after throwing
an instance of 'Boom'` under either linker, because glibc's unwinder finds
frames through `PT_GNU_EH_FRAME` and there is none. That the flag breaks
unwinding is the flag working; freestanding images that carry their own
unwinder are what it is for.

The three other `_sec.unwrap()` sites in the output writers were checked and
are guarded by construction — a PLT address is only asked for when there is a
PLT, the `.igot` unwrap sits inside a loop over resolvers that is empty
without one. The `.eh_frame_hdr` pair was the only one a command-line flag
could pull apart.

The full gate is green with 208 integration tests, the AArch64/RISC-V
differential sweeps, all 38 PE cases under Wine, all twenty-one subprocess
fuzzers, the 595-cycle incremental soak, byte-identical self-host and the
executable corpus; 77 macOS/SDK/lipo omissions remain loud skips. The perf
gate passes on the profile adopted last round with every row inside +0.62%,
so no retraining was needed.

The control is round 330's shipping binary
`28bbed1bfcc7a02585411e703ee89aaed2ddbd68d540d2ba47f87a20b39f09a3`, rebuilt
and hash-verified; this round ships
`d935fcb88db7b0cf16788d6c200fa1a1a105fd24c4646d837d31e2ce5562e05e`.
The deterministic gate is `/tmp/bald-ehhdr-round331-perf-gate.txt` and the
full-test log `/tmp/bald-ehhdr-round331-full-test.txt`.

## Update - 2026-08-18 (round 330): --section-start, the flag round 329 put down

Round 329 measured this one and refused it: `--section-start=NAME=ADDR` and
`-Ttext`/`-Tdata`/`-Tbss` are one feature — an explicit address for an output
section — and Bald's single cursor per segment would have padded the file
across the gap, turning `-Ttext=0x500000` into more than a megabyte of zeros.
The measurement was the useful part, because it named the shape of the fix.

GNU ld does not pad. It gives the placed section a LOAD segment of its own, so
the address jumps while the file offset only advances to the next page and then
to the same page offset the address has — the congruence the loader requires.
Bald does that now, in two places: a section named on the command line starts
its own segment even when the permissions would let it share the previous one,
and that segment's cursor is moved to the requested address rather than padded
up to it. `-Ttext=0x500000` produces a 23 KB image whose LOAD segments match
GNU ld's address for address (`0x500000`, `0x501000`, `0x502000`), with `.data`
landing at the identical `0x503000`.

An address behind what the layout has already assigned is refused with a
message naming the section and both addresses. GNU ld refuses the same input,
so this is agreement rather than a limitation: `-Ttext=0x1000` fails under both
linkers. The regression test asserts the placement, that the file did not grow
past a megabyte, that the program runs, and that the backwards address is
rejected.

The full gate is green with 207 integration tests, the AArch64/RISC-V
differential sweeps, the 262k-global scale corpus, all 38 PE cases under Wine,
all twenty-one subprocess fuzzers, the 595-cycle incremental soak,
byte-identical self-host and the executable corpus. The 77 macOS/SDK/lipo
omissions and the SQLite corpus omissions remain loud skips.

The first perf gate failed at +1.81% on w6 and +1.51% on w8 — far more than an
`any()` over a normally-empty slice can cost, which is the signal round 320
established for a profile that no longer describes the source. Re-selection
settled it: three fresh draws scored 0.55%, 0.53% and 0.69% against the
incumbent's 1.8%, so the incumbent was the stale one, not the change. The
adopted profile gates clean with every row inside ±0.53%.

The control is round 329's shipping binary
`b8d6a71769e470972d3952bcec2d402c82c5197c4d520493f76179f8bf279f07`, rebuilt
here and hash-verified against that round's record; this round ships
`28bbed1bfcc7a02585411e703ee89aaed2ddbd68d540d2ba47f87a20b39f09a3`
against profile
`6f312a63074794614fc44f79072f03a9c6631f29ae96cf7be242b6c76d2960b2`.
The deterministic gate is `/tmp/bald-sectionstart-round330-perf-gate.txt`, the
selection log `/tmp/bald-sectionstart-round330-select.txt` and the full-test
log `/tmp/bald-sectionstart-round330-full-test.txt`.

## Update - 2026-08-18 (round 329): a sweep, one flag shipped, two measured and put down

Another pass over options never compared against GNU ld. `--push-state` and
`--pop-state`, `-z separate-code`, `--compress-debug-sections=zlib`,
`--print-map` and `--sort-section=name` all agree. Seven more are rejected as
unknown flags, which is a loud gap rather than a wrong answer:
`--section-start`, `-Ttext`, `--retain-symbols-file`, `--cref`, `-y`,
`--no-eh-frame-hdr` and `--spare-dynamic-tags`. `--image-base` is refused by
GNU ld too on ELF, so refusing it is correct.

`--spare-dynamic-tags=N` is implemented. GNU ld reserves five DT_NULL slots
past the terminator by default so a post-link tool can add tags without moving
`.dynamic`, and Bald reserved none. Sizing the section for the slots without
writing them made *every* link fail an internal size check — the default is
five, so the first build after the change could not link anything — which the
probe caught at once because it compared against a link that had worked a
moment earlier. The padding is written now, the section grows by exactly
sixteen bytes per slot, and a fixed regression asserts that and that the image
still loads.

Two others were attempted and put back, and what they cost is worth recording
so the next attempt starts from measurement.

`--section-start=NAME=ADDR` and `-Ttext=ADDR` are one feature: an explicit
address for an output section. The parsing was easy and the layout is not.
GNU ld does not pad to the requested address — it starts a **new LOAD
segment**, so the file offset stays compact while the virtual address jumps,
and `-Ttext=0x500000` yields a 19 KB image. Bald assigns addresses with a
single cursor per segment, so the naive implementation would have padded the
file to more than a megabyte. That is segment restructuring, not an argument,
and shipping a flag that accepts the input and produces a bloated image would
be worse than refusing it.

`--no-eh-frame-hdr` looked like two lines: skip building the section, skip the
segment derived from it. The result was not an ELF file at all — something
downstream depends on that section existing whenever `.eh_frame` does. Finding
and fixing every such assumption is its own piece of work, so the change came
out rather than ship a flag that silently corrupts output.

The full gate is green with 206 integration tests, 22 aarch64 and 12 RISC-V
checks, every native/cross/scale ELF check, all 38 PE comparisons and Wine
executions, all twenty-one subprocess fuzzers, the 595-cycle incremental soak,
byte-identical self-host and executable corpus. The 77 macOS/SDK/lipo
omissions and SQLite corpus omissions remain loud skips.

Every load moved inside ±0.05%, so the profile stands. The control is commit
`9942153`'s shipping binary
`66d83a1834e9690b752e5b0a7bfb4b410bbdaf96a716ee0c5f7258c6739adf25`;
this round ships
`b8d6a71769e470972d3952bcec2d402c82c5197c4d520493f76179f8bf279f07`
against profile
`3df63beb8cc12d24a3e5f9f43bb7d90276a4c5193b974de93defd1947d21c1ee`.
The deterministic gate is `/tmp/bald-sparetags-round329-perf-gate.txt` and the
full-test log is `/tmp/bald-sparetags-round329-full-test.txt`.

## Update - 2026-08-18 (round 328): --unresolved-symbols, and a crate edge that cost 7%

A sweep over option combinations that had never been compared against GNU ld —
`--wrap` with a weak undefined symbol, `--as-needed`, `-z now`, versioned
symbol binding, `--defsym` arithmetic, and debug line mapping through
`--gc-sections` and `--icf=all` — found Bald matching GNU on all of them.
`addr2line` agrees function for function on collected and folded images, which
is worth recording as checked rather than assumed.

One option was not implemented at all: `--unresolved-symbols=<mode>` was an
unknown flag, so a link using it failed outright. Real builds use it, kernel
modules and plugin links especially. It is implemented now, and two of its
four modes are not what their names suggest — both measured rather than read.
`report-all` overrides the allowance a shared library normally has for
undefined symbols, so a `-shared` link that would otherwise succeed fails.
And `ignore-in-shared-libs`, which sounds permissive, does the same: it
ignores references *from* shared libraries, so an object file's undefined
reference is still an error, in an executable and in a library alike. A first
implementation treated that mode as a no-op and diverged from GNU ld on
exactly that case. All eight combinations — four modes, executable and shared
— now agree, and a fixed regression asserts every one of them.

The perf gate then failed at W6 +7.32%, W8 +6.42% and W10 +7.17%, which one
enum check cannot cost. What the change also did was add a crate edge:
`bald-resolve` had no dependency on `bald-args` and now needs its policy type.
That reshapes the crate graph the profile was trained against, and the gate
measured the consequence. `pgo-select.sh` settled it: incumbent 7.32%,
candidates at 0.82%, 1.75% and 0.56%, best adopted, and the round now measures
W6 +0.04%, W8 -0.66%, W10 -0.25%, with the worst row W1 +0.57%.

That is the third profile replacement in six rounds, and it sharpens what
round 325 concluded. Staleness is not about age — this profile was three
rounds old and had been neutral twice — nor only about code layout drifting.
A structural change to how the crates depend on each other invalidates a
profile immediately and comprehensively. The rule that keeps holding is the
procedural one: when the gate fails by more than the change can account for,
re-select rather than reason about it.

The full gate is green with 205 integration tests, 22 aarch64 and 12 RISC-V
checks, every native/cross/scale ELF check, all 38 PE comparisons and Wine
executions, all twenty-one subprocess fuzzers, the 595-cycle incremental soak,
byte-identical self-host and executable corpus. The 77 macOS/SDK/lipo
omissions and SQLite corpus omissions remain loud skips. The unwind fuzzer
covered a further 1,133 cases and 7,931 images against the adopted binary
with no finding.

The control is commit `96b0d17`'s shipping binary
`c200f3a78d48207c78eea2e8408a35af2d94a3bc70d80297a201c288cdfb2bd6`;
this round ships
`66d83a1834e9690b752e5b0a7bfb4b410bbdaf96a716ee0c5f7258c6739adf25`
against the newly adopted profile
`3df63beb8cc12d24a3e5f9f43bb7d90276a4c5193b974de93defd1947d21c1ee`.
The deterministic gate is `/tmp/bald-unresolved-round328-perf-gate.txt` and
the full-test log is `/tmp/bald-unresolved-round328-full-test.txt`.

## Update - 2026-08-18 (round 327): --gc-sections was breaking C++ exceptions

`fuzz-unwind-semantic.py` is the twenty-first subprocess fuzzer. Each case
builds a call chain across translation units where a leaf throws and every
frame either catches the thrown type, catches a different one, or has no
handler; the program reports which frame caught, and an independent model of
the chain predicts that exactly. Every case is then linked seven ways — plain,
`--gc-sections` and through a relocatable partial link under both GNU ld and
Bald, plus `--icf=all`, which is Bald's alone because GNU ld has no
identical-code folding. Folding, collecting and merging must not change which
handler runs.

The first case found a crash, and it is the plainest defect this branch has
had. A personality routine is reached through a `DW.ref.*` pointer that sits
in a section of its own, named by nothing except a CIE. Bald's collector
walked `.eh_frame` records and handled only FDEs — a CIE, which is the record
with a zero CIE pointer, produced no edges at all — so that section was
collected while the CIE pointing at it survived. The first `throw` then walked
into a dead address: the crash lands inside `_Unwind_RaiseException` jumping
to `0x00010102464c457f`, which is the ELF magic read as an address. Four lines
of ordinary C++ compiled with `-ffunction-sections -fdata-sections` and linked
with `--gc-sections` reproduce it, and GNU ld links the same inputs fine.

The fix took two attempts, and the first is worth recording. Pinning the CIE's
relocation target only when the symbol is local left the crash in place,
because `DW.ref.__gxx_personality_v0` is a weak global: marking a symbol
referenced records a *use*, not a *root*, and the section was still collected.
The edge now pins the section holding the target whatever the symbol's
binding.

Three campaigns and the full gate covered 2,526 cases and 17,682 images, with
1,476 handlers found mid-chain, 442 at the top of the chain, 608 exceptions
escaping to `main` and 1,285 chains four frames or deeper. No further Bald
finding occurred. A fixed regression links four lines of C++ with
`--gc-sections` and checks both that the personality reference survives and
that the throw finds its handler; it fails on the previous binary.

Two model defects surfaced first, both caught by GNU ld disagreeing with the
prediction rather than by inspection. The model had the outermost matching
frame winning instead of the innermost, and it excluded the throwing frame
from catching its own throw, which `try { throw E{}; } catch (const E &)`
plainly does.

The full gate is green with 204 integration tests, 22 aarch64 and 12 RISC-V
checks, every native/cross/scale ELF check, all 38 PE comparisons and Wine
executions, all twenty-one subprocess fuzzers, the 595-cycle incremental soak,
byte-identical self-host and executable corpus. The 77 macOS/SDK/lipo
omissions and SQLite corpus omissions remain loud skips.

W8 +0.93% and W10 +0.34%, every other row inside ±0.02%. Unlike rounds 323 and
325, this one the source explains: keeping the personality reference alive
leaves more sections live in a C++ link, which is what correctness requires
and what GNU ld's own collected output contains. The profile is therefore not
re-selected — a regression a change can account for is a cost, not a signal
about the profile. The control is commit `690ac74`'s shipping binary
`87a56d60a47ab0953020336eff2aa70f8d014e337bff4809a7da052c50a5de65`;
this round ships
`c200f3a78d48207c78eea2e8408a35af2d94a3bc70d80297a201c288cdfb2bd6`
against profile
`62aac7bad9263f0827a95f24b9a97a9b91098915731272717d60f962eb3c6e4c`.
The deterministic gate is `/tmp/bald-unwind-round327-perf-gate.txt` and the
full-test log is `/tmp/bald-unwind-round327-full-test.txt`.

## Update - 2026-08-18 (round 326): dynamic-symbol semantics on the other two architectures

Rounds 313 through 318 built the dynamic-symbol fuzzer and it only ever linked
x86-64. Round 321 then found four defects on aarch64 and RISC-V — canonical
PLTs published for call-only imports, address-taken imports with no PLT entry,
imported data with no copy relocation — by probing those paths **by hand**, and
left two regressions guarding them. This round puts the fuzzer itself on all
three targets so those rules are checked continuously rather than at the two
points a person happened to look.

Cross cases use the C generators, since the assembly ones are x86-64, link
through the target's own driver and reference `ld`, and run under qemu. They
stay non-PIE and skip address-taking, whose instruction form is the compiler's
choice rather than the generator's; IR cases stay native, because the plugin is
the host compiler's.

The model gained one measured rule. GCC addresses extern data directly under
`-fpie` on x86-64, so a PIE there still takes a copy relocation, while aarch64
and RISC-V reach it through the GOT and take none. Canonical PLTs follow the
per-architecture rule round 321 established: address-taken only on x86-64 and
aarch64, any non-weak reference on RISC-V.

Three campaigns and the full gate covered 5,320 cases — 1,824 aarch64, 1,762
RISC-V, 1,734 x86-64 — with 1,842 copy relocations, 2,546 performed
interpositions and 3,385 given a dynamic list. No Bald finding occurred. That
is the intended result: the arch-specific behaviour round 321 fixed now holds
across the whole option space rather than at two hand-picked points.

Four harness defects had to be fixed first, and each would have made the run
meaningless. The C exit sequence was an x86-64 `syscall`. Cross executables
were stamped with the host's dynamic linker and could not start. A
freestanding link gets no interpreter from the driver and `ld`'s built-in
default exists in no sysroot here, so each target's loader is named
explicitly. And the copy-relocation parser matched `R_X86_64_COPY` alone, so
it reported "no copy relocations" for every aarch64 and RISC-V case — a silent
false negative over two thirds of the run, hiding precisely the class of defect
round 321 found. It now matches any `_COPY`.

The full gate is green with 203 integration tests, 22 aarch64 and 12 RISC-V
checks, every native/cross/scale ELF check, all 38 PE comparisons and Wine
executions, all twenty subprocess fuzzers, the 595-cycle incremental soak,
byte-identical self-host and executable corpus. The 77 macOS/SDK/lipo
omissions and SQLite corpus omissions remain loud skips.

This round changes only a test script: no production Rust and no PGO profile
changed. The shipping binary is unchanged at
`87a56d60a47ab0953020336eff2aa70f8d014e337bff4809a7da052c50a5de65`
against profile
`62aac7bad9263f0827a95f24b9a97a9b91098915731272717d60f962eb3c6e4c`,
so there is no shipping-code performance change to benchmark. The full-test log
is `/tmp/bald-crossdyn-round326-full-test.txt`.

## Update - 2026-08-17 (round 325): the aarch64 relocation that was costing a fifth of a fuzzer

Round 324 recorded `R_AARCH64_LD64_GOTPAGE_LO15` as a declared gap: GCC emits
it for ordinary GOT access, it has nothing to do with TLS, and Bald refused it
as "not yet supported". About a fifth of the TLS fuzzer's aarch64 cases — 743
across that round's campaigns — were being skipped because of it. It is three
small pieces of work, so this round did them.

The relocation is the second half of an `adrp`/`ldr` pair that addresses the
GOT off its own page rather than the symbol's, so the field is the slot's
distance from `Page(GOT)`: fifteen bits, eight-byte aligned, carried in the
same twelve-bit immediate the other LDST forms use. It needed the constant,
the same GOT demand its siblings already make during the scan, and an encode
with a range check.

The effect on coverage is the point. The TLS fuzzer now skips nothing, and
aarch64 went from 731 cases across three campaigns to 1,483 — from the least
covered architecture to the most. Three campaigns and the full gate covered
4,241 cases with no skips and no finding.

Writing the regression exposed two ways the test could have been worthless.
Asserting that the output contained a materialized `ldr` failed, because Bald
relaxed the case's TLS access to local-exec and no load remained — the
assertion was checking something the input never promised. And clang emits
TLSDESC for that source rather than this relocation at all, so a test built
the way the rest of the aarch64 suite builds would have exercised nothing. The
test now compiles with the cross GCC and asserts the relocation is present in
the object before it asserts the link, skipping loudly when a compiler does
not produce one. It fails on the previous binary.

The full gate is green with 203 integration tests, 22 aarch64 and 12 RISC-V
checks, every native/cross/scale ELF check, all 38 PE comparisons and Wine
executions, all twenty subprocess fuzzers, the 595-cycle incremental soak,
byte-identical self-host and executable corpus. The 77 macOS/SDK/lipo
omissions and SQLite corpus omissions remain loud skips.

The gate then failed at W10 +3.60% and W6 +1.74% against a change that runs
only when an aarch64 object is being linked — nothing on those workloads
executes it. `pgo-select.sh` settled it again: incumbent 3.60%, candidates at
0.23%, 0.78% and 0.40%, best adopted, and the round now measures W1 -0.54%,
W6 +0.00%, W8 -0.02%, W10 +0.23%.

That is the second profile replacement in three rounds, and it corrects what
round 323 concluded. That round blamed eight rounds of accumulated drift; this
profile was two rounds old and had been neutral in round 324. Staleness is not
a function of age. A source change that perturbs code layout can invalidate a
profile's placement decisions immediately, and the symptom is a multi-percent
regression on the largest workloads that no part of the change can explain.
"The profile is only N rounds old" is not evidence that it is still good —
the gate failing in a way the source cannot account for is the signal, and
re-selecting is the answer whenever it appears.

The control is commit `e61c78c`'s shipping binary
`6aabc68d9449bb4817ee9071b052ab672c91468b01052e6b307c4faf4198abf5`;
this round ships
`87a56d60a47ab0953020336eff2aa70f8d014e337bff4809a7da052c50a5de65`
against the newly adopted profile
`62aac7bad9263f0827a95f24b9a97a9b91098915731272717d60f962eb3c6e4c`.
The deterministic gate is `/tmp/bald-gotpage-round325-perf-gate.txt` and the
full-test log is `/tmp/bald-gotpage-round325-full-test.txt`.

## Update - 2026-08-17 (round 324): TLS across the other two architectures

Round 323's TLS fuzzer only ever built x86-64. It now draws an architecture
per case from x86-64, aarch64 and RISC-V, links the reference arm with that
target's own GNU `ld`, and runs the result under qemu. The first fifteen cases
found a crash.

RISC-V stores an in-block TLS offset biased by 0x800 — the psABI's
TLS_DTV_OFFSET, which `__tls_get_addr` adds back when it resolves an address.
Bald keeps the general-dynamic sequence rather than relaxing it, which is
legal, but it wrote the `tls_index` offset half unbiased. GNU ld writes
`-0x800` for a variable at the start of the block; Bald wrote 0, so every
general-dynamic and local-dynamic access landed 2 KiB past its variable. A
four-line program is enough: with `initial-exec` or `local-exec` it runs, with
`global-dynamic` or `local-dynamic` it segfaults. That is the default model
for a thread-local a RISC-V executable defines, so the reach is every such
program. The bias is now a property of the architecture rather than an
assumption baked into one writer.

The same run turned up a gap rather than a defect. GCC's ordinary aarch64 GOT
addressing sometimes emits `R_AARCH64_LD64_GOTPAGE_LO15`, which Bald refuses
with "not yet supported"; it has nothing to do with TLS and simply lands in
the way. The fuzzer counts those cases, skips them, and prints a loud
`skipping:` line, which the gate's census now carries — about a fifth of
aarch64 cases are behind it, and implementing that one relocation would
unblock them.

Three campaigns against the shipping binary covered 3,656 cases — 1,484
x86-64, 1,441 RISC-V and 731 aarch64, with 756 built from TLS descriptors,
2,289 exercising local-dynamic and 2,354 initial-exec — and a further 743 were
skipped for the relocation above. No further Bald finding occurred. A fixed
regression builds a dynamic RISC-V executable through the cross driver with
Bald as its `ld` and checks the bias in the `tls_index` pair; it fails on the
previous binary.

The full gate is green with 203 integration tests, 21 aarch64 and 12 RISC-V
checks, every native/cross/scale ELF check, all 38 PE comparisons and Wine
executions, all twenty subprocess fuzzers, the 595-cycle incremental soak,
byte-identical self-host and executable corpus. The 77 macOS/SDK/lipo
omissions and SQLite corpus omissions remain loud skips.

The gate agrees the change costs nothing: W1 +0.01% and every other load
+0.00%, with musl +0.05% and W6 incremental-null +0.15%. The profile adopted
last round is unchanged. The control is commit `3c6fa97`'s shipping binary
`2e5efd9832312ceb57082af0ba0463ea9928baae13420eac3873783ed0a8c96f`;
this round ships
`6aabc68d9449bb4817ee9071b052ab672c91468b01052e6b307c4faf4198abf5`
against profile
`31d8e2cd077baaba37eee1826712d77fa8f3c2f9636ff76c830d1b7f65c212e9`.
The deterministic gate is `/tmp/bald-crosstls-round324-perf-gate.txt` and the
full-test log is `/tmp/bald-crosstls-round324-full-test.txt`.

## Update - 2026-08-17 (round 323): semantic TLS fuzzing, and a profile that had gone stale

`fuzz-tls-semantic.py` is the twentieth subprocess fuzzer in the full gate and
the first to test thread-local storage as behaviour rather than encoding. Each
case builds a shared library and an executable that both define thread-locals
under an explicitly requested model, starts two to four threads, and has every
thread write a value derived from its own index into each variable it can
reach and read them all back. The checksum pins three things at once: every
access reached the variable it named, each thread saw its own copy and no
other's, and the initial image was what the definition asked for. Cases vary
PIE, the TLS dialect, which side owns each variable, alignment and thread
count. GNU ld must reproduce the model before Bald is judged against it.

Two defects, both hard link failures on GCC's own output, and both the same
shape: Bald was right about the canonical form and rejected the valid
variations a real compiler emits.

The TLSDESC call convention does require the descriptor to reach `%rax`, and
the paired relocation does sit on `call *(%rax)`. But the `lea` that loads it
may target any register, with a `mov` to `%rax` after it, which GCC emits
under register pressure — and Bald refused the sequence outright rather than
relaxing it. GNU ld relaxes it into whichever register it finds; its output
for one such case is `mov $0xfffffffffffffff8,%r12`. Bald now does the same:
the initial-exec rewrite changes only the opcode, so the register survives
untouched, and the local-exec rewrite rebuilds the prefix because the
destination moves from ModRM.reg to ModRM.rm. The bytes it produces match GNU
ld's exactly.

The second was simpler and total: a local-dynamic sequence names
`_TLS_MODULE_BASE_` rather than a variable, reaching each variable by a DTPOFF
addend from it, and nothing defined that symbol. Every `-mtls-dialect=gnu2`
local-dynamic link failed on an undefined symbol. It is now linker-defined at
offset 0 of the module's TLS block.

Three campaigns against the shipping binary and the full gate covered 8,082
cases: 5,289 with an initial-exec variable, 5,147 local-dynamic, 3,347
local-exec, 2,803 built with TLS descriptors and 4,130 as PIE. No further Bald
finding occurred. A fixed regression covers both defects and fails on the
previous binary.

The full gate is green with 203 integration tests, 21 aarch64 and 11 RISC-V
checks, every native/cross/scale ELF check, all 38 PE comparisons and Wine
executions, all twenty subprocess fuzzers, the 595-cycle incremental soak,
byte-identical self-host and executable corpus. The 77 macOS/SDK/lipo
omissions and SQLite corpus omissions remain loud skips.

The gate then failed at W10 +2.82% and W6 +1.75%, which no part of this change
could explain: the TLSDESC rewrites run only on TLSDESC relocations, and the
new linker-defined name is one more arm in a match. Bisecting put roughly a
percentage point on each half, which is the signature of neither half. The
profile was the answer. It was trained at round 315 and had absorbed eight
rounds of source drift since, and `pgo-select.sh` settled it on evidence:
incumbent 2.82%, three fresh candidates at 0.45%, 0.32% and 0.22%. The best
was adopted — the first profile change in nine rounds — and against round
322's shipping binary this round now measures W6 -0.92%, W8 -0.87%, W10
-0.70%, with the worst row musl +0.26%.

That reframes what earlier rounds recorded. Rounds 318 and 321 attributed
their rows to code layout after retraining failed to recover them, which was
true of the draws taken then; what those measurements were also carrying was
an accumulating mismatch between the profile and the source, and it crossed a
threshold here. A retrain that does not help is evidence about that draw, not
proof the profile is current.

Using the selector on a real decision corrected it a second time. It had
applied its anti-churn margin between candidates as well as against the
incumbent, which kept a 0.65% draw over a 0.47% one. Candidates are equally
fresh, so the best now wins outright and the margin guards only the decision
to displace the incumbent.

The control is commit `7901bc3`'s shipping binary
`4a885a6015e0927700c6f6cb478e59b2310dfe004efe63e039701da4c209d14f`;
this round ships
`2e5efd9832312ceb57082af0ba0463ea9928baae13420eac3873783ed0a8c96f`
against the newly adopted profile
`31d8e2cd077baaba37eee1826712d77fa8f3c2f9636ff76c830d1b7f65c212e9`.
The deterministic gate is `/tmp/bald-tls-round323-perf-gate.txt` and the
full-test log is `/tmp/bald-tls-round323-full-test.txt`.

## Update - 2026-08-17 (round 322): relocatable LTO through the compiler driver

Two LTO inputs to the root claim were still untested: a relocatable link over
IR, and `--whole-archive` over an archive of IR members. The second agrees
with GNU ld — an unreferenced member is kept and the program runs. The first
did not work at all through a compiler driver.

`bald -r a.o b.o` over IR objects succeeds when invoked directly. GCC's
`-flto -r` line does not: it carries `-plugin-opt=-pass-through=-lgcc`,
`-lgcc_s` and `-lc`, which exist so the plugin's libraries reach a *final*
link. Materializing them in a relocatable link resolves `-lgcc_s` to a shared
object, which `-r` rejects — correctly, as GNU ld rejects an explicit `.so`
there too — so every driver-run relocatable LTO link failed on a line GNU
accepts. Pass-through libraries are now skipped under `-r`, where their
archives would not be extracted anyway.

`fuzz-lto-resolution.py` folds the IR objects into one relocatable object
first in about a third of its cases, so the final link consumes a partial the
plugin produced. The first version of that staging passed `-nostdlib` and the
pre-fix binary sailed through 66 cases: `-nostdlib` suppresses the very
pass-through options the relocatable path has to survive. Without it the same
binary fails on the second case. A harness that sanitizes the command line out
of the thing under test proves nothing, and this one nearly shipped that way.

Three campaigns against the shipping binary and the full gate covered 7,015
cases, 2,086 of which staged a relocatable link first. No further Bald finding
occurred. A fixed regression links two IR objects into a partial through the
driver and then into a program, and fails on the previous binary.

The full gate is green with 202 integration tests, 21 aarch64 and 11 RISC-V
checks, every native/cross/scale ELF check, all 38 PE comparisons and Wine
executions, all nineteen subprocess fuzzers, the 595-cycle incremental soak,
byte-identical self-host and executable corpus. The 77 macOS/SDK/lipo
omissions and SQLite corpus omissions remain loud skips.

The change is one condition on a path only LTO reaches, and the gate agrees:
every load moved +0.00%, with musl +0.05% and W6 incremental-null +0.19%. The
profile is unchanged. The control is commit `989f636`'s shipping binary
`e401e4db41b880d4e935dc233c7bd41a6640f24677c50dd65ce078ec7b43252b`;
this round ships
`4a885a6015e0927700c6f6cb478e59b2310dfe004efe63e039701da4c209d14f`
against profile
`23db1e6b850b6025e74de1d1086195f2e088aa6f34622212888d00e13762cc9c`.
The deterministic gate is
`/tmp/bald-relocatable-lto-round322-perf-gate.txt` and the full-test log is
`/tmp/bald-relocatable-lto-round322-full-test.txt`.

## Update - 2026-08-17 (round 321): the aarch64 and RISC-V assumption, measured

Round 313 narrowed canonical-PLT publication to address-taken imports on
x86-64 and left the other two architectures alone, on the stated grounds that
"the aarch64 and RISC-V backends publish the stub for any non-weak reference."
That sentence was written from recollection, not measurement, and it is half
wrong. GNU ld's aarch64 backend behaves exactly like x86-64 — a call-only
import carries `st_value` 0 — while only RISC-V publishes the stub for any
reference. Bald was therefore publishing canonical addresses for every
call-only import on aarch64, `__libc_start_main` and `abort` among them.

Measuring that turned up something worse. Non-PIC code forms a symbol's
address with adrp/add on aarch64 and lui/addi on RISC-V, and both scanners
classified those relocations as producing no import at all. An imported symbol
reached that way got no PLT entry, no copy relocation and no dynamic symbol:

  * an address-taken function resolved to the executable's own stub while the
    library kept its definition, so `&f` disagreed across the boundary — the
    same failure round 313 fixed on x86-64, still live on both other
    architectures; and
  * imported data in a non-PIE executable got no copy relocation, and writing
    through it **faulted**. GNU ld emits the copy and the program runs.

Both were confirmed against real cross links and executed under qemu: GNU ld
returns 0 from a pointer-identity check and from a write-then-read through
imported data, Bald returned 1 and SIGSEGV respectively, on both
architectures. Absolute and address-forming references to imports now record
Direct and AbsRef together — Direct creates the copy or the PLT entry, AbsRef
publishes the stub — and canonical publication is gated on address-taking for
x86-64 and aarch64, with RISC-V publishing for any reference. Every one of
those rules is now a measurement against the reference linker rather than a
recollection. Fixed regressions in the aarch64 and RISC-V suites cover the
copy relocation and the canonical entry; the RISC-V one fails on the previous
binary.

The full gate is green with 201 integration tests, 21 aarch64 and 11 RISC-V
checks, the native/cross/scale differential sweeps, all 38 PE comparisons and
Wine executions, all nineteen subprocess fuzzers, the 595-cycle incremental
soak, byte-identical self-host and executable corpus. The 77 macOS/SDK/lipo
omissions and SQLite corpus omissions remain loud skips.

W6 +1.30% and W8 +1.11%, the largest this session and inside the +1.50%
ceiling, with every other row under +0.55%. The cost is not profile
staleness: `pgo-select.sh` trained two fresh candidates and neither recovered
the rows (1.29% and 1.75% against the incumbent's 1.30%), so the incumbent
profile stays. Nor is it a semantic change on x86-64, where an absolute
reference already recorded both Direct and AbsRef and the widened condition
cannot fire differently; what is left is code layout, which PGO does not fully
control and a retrain does not steer. The fix removes a segfault on two
architectures, so it ships at that price with the price recorded.

Using the selector for the first time on a real decision also corrected it: it
adopted a candidate that was better by a hundredth of a point, which is churn
dressed as a decision and far inside the spread between two draws. It now
requires a 0.25-point margin before replacing the incumbent.

The control is commit `ff75950`'s shipping binary
`f5005fd5e3c68f8adcb3472ddafaee944d2fe8a68ffc87ad71774a399f1e2adf`;
this round ships
`e401e4db41b880d4e935dc233c7bd41a6640f24677c50dd65ce078ec7b43252b`
against the unchanged profile
`23db1e6b850b6025e74de1d1086195f2e088aa6f34622212888d00e13762cc9c`.
The deterministic gate is
`/tmp/bald-crossarch-round321-perf-gate.txt` and the full-test log is
`/tmp/bald-crossarch-round321-full-test.txt`.

## Update - 2026-08-17 (round 320): why retraining the PGO profile kept losing

Rounds 316 through 318 each retrained the profile from exact source and each
retrain came out slower than the committed one — W10 +2.03% once, then +0.74%,
then +0.73%. Three rounds shipped the committed profile instead and said so.
This round measured the cause rather than working around it again.

Training is not reproducible. The instrumented binary counts every instruction
a rayon worker retires, and an idle worker spinning while it waits for work
retires a great many that are scheduling artifact rather than work. Two runs
of the training corpus over one workload disagree by 1.53% in total counted
events at the default worker count, 6.21% pinned to eight workers and 17.75%
pinned to four — the fewer the workers relative to cores, the longer the
spinning and the wilder the count. At one worker they disagree by 0.011%.
`perf-gate.sh` already pins its measurement to one worker for exactly this
reason; the training beside it never did.

Small counter differences are not small in effect, because LLVM turns them
into different inlining and block-layout decisions. That is the whole story of
the last three rounds: each was comparing one unlabelled sample from a
distribution against another, and reading the difference as though the source
had caused it.

Two ways to remove the noise were tried and both failed. Pinning training to a
single worker makes the profile reproducible to 0.0015% and the binary worse —
W10 +1.50%, at the gate's ceiling — because the spinning goes but so does the
parallel execution the profile is meant to describe. Merging three training
passes, the standard remedy for a noisy profile, barely moved it: W10 +0.65%
against +0.73% for a single pass, so this is not noise that averages out.

Seven independent draws have now been measured against the committed profile —
three single-pass retrains, one three-pass merge, one single-worker retrain and
two more from the selector below — and every one was worse. The corpus is not
degraded: all its workloads run, including the conditional musl section, and
the block counts confirm the profile covers the same functions. Whether the
committed profile is a good tail of a wide distribution or better for a reason
not yet found, a single retrain is not evidence either way.

`scripts/pgo-select.sh` makes retraining a measured choice. It trains N
candidates, builds and gates each against a control, and keeps whichever wins
with the incumbent in the running, scoring on the worst row because the gate's
ceiling is a per-row rule. Run with two candidates it reported incumbent 0%,
candidates +0.91% and +0.96%, and kept the incumbent — reproducing the
shipping binary exactly. That is the same decision the last three rounds made
by hand, now made on stated evidence and repeatable by anyone.

This round changes only scripts: no production Rust and no PGO profile
changed. The shipping binary is unchanged at
`f5005fd5e3c68f8adcb3472ddafaee944d2fe8a68ffc87ad71774a399f1e2adf`
against profile
`23db1e6b850b6025e74de1d1086195f2e088aa6f34622212888d00e13762cc9c`,
which is the binary round 319's full gate ran against, so there is no
shipping-code change to benchmark. The selector's own gate output is
`/tmp/pgo-pinned-gate.txt` (single-worker training) and
`/tmp/pgo-merged3-gate.txt` (three-pass merge).

## Update - 2026-08-17 (round 319): fuzz the incremental patcher

`fuzz-incremental.py` is the nineteenth subprocess fuzzer in the full gate,
and the first to test the patcher against anything but a fixed script.
`soak-incremental.py` drives six hand-written target shapes through one kind
of edit — a function body grows or shrinks. That is the ladder the patch paths
were built on, and it is 595 cycles of real coverage, but almost every other
edit a rebuild makes falls outside it.

Each case builds a random program — two to four units, random functions, data
objects and call graph, `--gc-sections` and `-z now` varying per case — links
it through the cache, then applies random edits one at a time. Twelve edit
kinds: body drift, changed constants, data values, data sizes, alignment,
binding and visibility flips, calls added and dropped, and whole functions
appearing and disappearing. A third of cycles edit two units before relinking,
where each drifted file has to pass its own shape check and the combined plan
still has to land byte-identical.

The oracle is the patcher's entire contract and needs no reference linker:
after every edit the same inputs are linked from scratch with the cache
disabled, and the two outputs must be identical byte for byte. Whatever the
patcher did in place, a full link would have produced. Each output is executed
as well, so a patch that lands identically but leaves a broken program is
still caught.

Two things had to be tuned before the fuzzer was worth running. Choosing edits
uniformly put two thirds of relinks on the full-link path, which tests
everything except the patcher; weighting the distribution toward edits that
stay in the patch regime raised patch density from about 30% to 55%. And a
body edit now drifts by a single op rather than being rewritten wholesale,
because a large rewrite leaves the patch regime immediately — the same reason
the soak drifts rather than regenerates.

Three campaigns against the shipping binary and the full gate covered 1,908
programs and 11,028 relinks, 4,821 of which the patcher handled in place and
410 of which needed no link at all. Every one was byte-identical to a full
link of the same inputs. The edits behind them were 2,881 body drifts, 3,046
changed constants, 1,659 data values, 789 data sizes, 1,121 added functions,
99 removed ones, 1,570 binding flips, 1,186 visibility flips, 527 alignment
changes, and 527 calls added or dropped.

No Bald finding occurred. The one failure the fuzzer reported was its own: an
early `add_call` could make two functions call each other, and the program
recursed until the stack gave out. The patched and scratch binaries were
byte-identical, which is exactly how a generator bug reads next to a linker
bug — the patch was right, the program was not. Calls now only run one way
through a unit.

The full gate is green with 201 integration tests, every native/cross/scale ELF
check, all 38 PE comparisons and Wine executions, all nineteen subprocess
fuzzers, the 595-cycle incremental soak, byte-identical self-host and executable
corpus. The 77 macOS/SDK/lipo omissions and SQLite corpus omissions remain loud
skips.

This round changes only test scripts: no production Rust and no PGO profile
changed. Rebuilding from the committed profile reproduced the exact shipping
binary
`f5005fd5e3c68f8adcb3472ddafaee944d2fe8a68ffc87ad71774a399f1e2adf`
and profile
`23db1e6b850b6025e74de1d1086195f2e088aa6f34622212888d00e13762cc9c`,
so there is no shipping-code performance change to benchmark. The full-test log
is `/tmp/bald-incremental-fuzz-round319-full-test.txt`.

## Update - 2026-08-17 (round 318): the rest of the root claim

Rounds 315 through 317 each found the linker's pre-plugin root claim missing
an input. This round worked the remaining ones deliberately — `--defsym`,
`--exclude-libs`, IFUNC and version scripts on executables — and two more
were missing. IFUNC and executable version scripts agree with GNU ld already.

`--defsym alias=target` names a definition nothing else references, and the
alias is built long after the plugin has been told how every symbol resolves.
An IR target left IR-only is deleted before the alias can be made, and the
link fails with `target symbol is undefined or cyclic` — a definition the
linker was told to alias, gone because the linker never said it wanted it.
Targets are roots now.

`--exclude-libs` failed differently, and silently. The exclusion is decided
from the defining file's `archive.a(member.o)` name, but the plugin replaces
those members with its own objects in /tmp, so by export time nothing connects
a symbol to the archive it came from and the test quietly stops matching:
Bald exported an excluded archive's symbols where GNU ld did not. The names an
excluded archive contributes are now recorded at claim time, while the members
are still identifiable, and carried across the plugin.

`fuzz-lto-resolution.py` gained both dimensions and a real export oracle. That
required building the export cases as PIE: these are freestanding links with
no libc and no interpreter, so a static one has no dynamic symbol table for
`--export-dynamic` to fill, and the check would have compared two empty sets
forever. Against the previous binary the fuzzer reproduces the exclusion
defect within a handful of cases.

Three campaigns against the shipping binary and the full gate covered 7,546
cases. 5,446 placed a definition in an IR archive member, 4,244 sent a
reference from an ordinary object into IR, 3,111 aliased a definition with
`--defsym`, and 1,327 excluded an archive while exporting everything else. No
further Bald finding occurred.

The full gate is green with 201 integration tests, every native/cross/scale ELF
check, all 38 PE comparisons and Wine executions, all eighteen subprocess
fuzzers, the 595-cycle incremental soak, byte-identical self-host and executable
corpus. The 77 macOS/SDK/lipo omissions and SQLite corpus omissions remain loud
skips. One fixed regression covers both defects and fails on the previous
binary.

This round's rows moved where the last two did not: W6 +0.25% and W8 +0.23%,
with every other row inside ±0.05%. The export classification runs per global,
so the added test was the obvious suspect and it is not the cause — hoisting
it out of the closure, which is the version that ships, left both rows
unchanged. Retraining was the other hypothesis and is not supported either: an
exact-source retrain on an idle host moved *every* row up instead (W1 +0.65%,
W6 +0.63%, W8 +0.83%, W10 +0.73%), which is the third retrain this session to
land uniformly worse than the committed profile. The profile is therefore
unchanged again, the two rows are accepted at a sixth of the ceiling, and what
they cost is recorded rather than explained away. The control is commit
`c481db8`'s shipping binary
`45616821f43e0c5a158d63025e4addaa64557ec1086f68da3472d375355c3580`;
this round ships
`f5005fd5e3c68f8adcb3472ddafaee944d2fe8a68ffc87ad71774a399f1e2adf`
against the unchanged profile
`23db1e6b850b6025e74de1d1086195f2e088aa6f34622212888d00e13762cc9c`.
The deterministic gate is
`/tmp/bald-root-claim-round318-perf-gate.txt`, the retrained comparison is
`/tmp/r318-retrained-gate.txt`, and the full-test log is
`/tmp/bald-root-claim-round318-full-test.txt`.

## Update - 2026-08-17 (round 317): fuzz LTO resolution across the IR boundary

`fuzz-lto-resolution.py` is the eighteenth subprocess fuzzer in the full gate.
Round 316 put LTO links inside the dynamic-symbol fuzzer, but only in that
fuzzer's shape: one library, one executable, no archives and no renaming. This
one mixes IR objects, ordinary objects and an archive of IR members, and asks
the question the last three defects have hidden behind — does the linker's
root claim match the set of symbols the link actually needs?

The interesting references are the ones that do not look like references when
the plugin asks. An ordinary object's call reaches an IR definition across the
boundary. `--wrap` renames a reference after resolutions are reported, so the
wrapper and the `__real_` original are needed under names nothing mentions.
`-u` names a root no object references. An archive member is pulled in only if
something still needs it once IR is in play. The model computes extraction,
the winning definition for every symbol and each wrap's effect, so it knows the
program's exact exit status; GNU ld must reproduce it before Bald is judged
against it.

Two defects, both `--wrap` against IR, and both hard link failures rather than
silent wrong answers. An ordinary object's reference to a wrapped symbol
reaches `__wrap_target`, and the wrapper reaches the original through
`__real_target`, but the claim was built from the names as written: neither
`__wrap_target` nor the original was claimed, the plugin deleted whichever of
them was IR, and the link failed on a symbol that no longer existed. All three
names are roots now.

The second was the same rename missing one level down, in archive extraction.
An eager IR object's `__real_X` reference was probed under its own name, so
the member defining `X` was never extracted — `selected 0/1 lazy IR members` —
and the link failed on a symbol the plugin's own output still referenced. The
object path applied the rename; the summary path beside it, which is how an
IR object's symbols arrive, did not.

The fuzzer corrected its own model twice on the way, and neither rule is
documented anywhere. `--wrap` renames undefined references and nothing else,
so a call inside the unit that defines its target is never wrapped — and
neither is a call from IR to IR, because the plugin merges those units and
settles it before wrapping can apply. Both were measured across the four
caller/target combinations, where GNU ld and Bald already agreed.

Three campaigns against the shipping binary and the full gate covered 7,642
cases. 5,555 placed a definition in an IR archive member that had to be
extracted before it could be kept, 4,314 sent a reference across the boundary
from an ordinary object into IR, 4,358 wrapped a call and 3,777 had a wrap
suppressed because the reference never became undefined. No further Bald
finding occurred.

The full gate is green with 200 integration tests, every native/cross/scale ELF
check, all 38 PE comparisons and Wine executions, all eighteen subprocess
fuzzers, the 595-cycle incremental soak, byte-identical self-host and executable
corpus. The 77 macOS/SDK/lipo omissions and SQLite corpus omissions remain loud
skips. One fixed regression covers both defects — an IR wrapper, an IR original
in an archive, an ordinary reference — and fails on the previous binary.

The PGO profile is again unchanged, on the same evidence as round 316.
Rebuilding this round's source against the committed profile moved every row
by +0.00% except W6 incremental-null +0.43% — a row that moved +0.47% last
round on a change that altered nothing — and the retraining step's own drift
is about a percentage point. The control is commit `e79c35a`'s shipping binary
`05c54449235d7f16cf78df1d4f0244474524fdd09582c35175df5a024d07ac81`;
this round ships
`45616821f43e0c5a158d63025e4addaa64557ec1086f68da3472d375355c3580`
against the unchanged profile
`23db1e6b850b6025e74de1d1086195f2e088aa6f34622212888d00e13762cc9c`.
The deterministic gate is
`/tmp/bald-lto-resolution-round317-perf-gate.txt`, and the full-test log
is `/tmp/bald-lto-resolution-round317-full-test.txt`.


## Update - 2026-08-17 (round 316): fuzz the LTO plugin's resolution path

Round 315 was found by an application rather than by a fuzzer, and the reason
was structural: `fuzz-dynamic-semantic.py` built every input from assembly, so
no case it could generate was ever an LTO link and the plugin's resolution
path was unreachable. Roughly a third of its cases are now LTO links. Their
sources are C compiled to slim IR — `.text` empty, `.gnu.lto_*` present — and
the link runs through the compiler driver, because the GCC plugin needs the
lto-wrapper argv only a driver supplies and asserts without it. Each linker
under test is reached through a `-B` directory whose `ld` is that linker.

The new cases reach a decision no assembled case can: whether the linker
claims a definition as a root, and therefore whether the plugin keeps it at
all. Nearly every LTO case puts a definition in exactly the state both LTO
defects hid in — exported by the executable, referenced by nothing in the
link.

The second case of the first run was a finding, and the same shape as round
315 one level up. An executable definition that shadows a symbol a linked
library exports is dynamic on its own, so the library's references reach the
executable's copy. To the plugin that same definition is an unreferenced
function, and Bald's claim covered `-shared`, `--export-dynamic`, `-r` and the
dynamic list but not the shadowing rule, so the plugin deleted it and the
export went with it. Names a linked shared object defines are now roots.

The round also corrected round 315's own judgement. That round made
`--dynamic-list-data` claim every prevailing definition, reasoning that
over-preserving could only inhibit dead-stripping. GNU ld does not do that,
and measuring both settled it: under LTO a named list survives, while the type
rule reaches nothing, because a plugin symbol carries no ELF type. Bald claims
named patterns only now, and agrees with GNU in both modes.

One further difference belongs to the generator rather than to a linker. Under
`-fpie` a compiler addresses extern data directly, because the definition may
turn out to be the executable's own, so C cases produce copy relocations in
PIE links that the assembly generator never made. The model derives copy
relocations from the reference form instead of from PIE.

Three campaigns against the shipping binary and the full gate covered 8,313
cases against the final design (4,165 PIE, 4,148 non-PIE), representing 33,252
executed final programs. 2,932 were LTO links, and 2,783 of those put a
definition in the unreferenced-but-exported state where both LTO defects hid.
No further Bald finding occurred.

The full gate is green with 199 integration tests, every native/cross/scale ELF
check, all 38 PE comparisons and Wine executions, all seventeen subprocess
fuzzers, the 595-cycle incremental soak, byte-identical self-host and executable
corpus. The 77 macOS/SDK/lipo omissions and SQLite corpus omissions remain loud
skips. A fixed regression covers the shadowing rule under LTO and fails on the
previous binary.

The PGO profile is deliberately unchanged, and the gate below is what settled
that. Rebuilding this round's source against the committed profile moved every
row by +0.00% except musl +0.07% and W6 incremental-null +0.47%: the change
touches only the plugin's resolution path, which the training corpus does not
exercise. Retraining was measured twice on the same source and disagreed with
itself by more than the change is worth — W10 came out +2.03% once and +0.74%
the second time, the first while fuzz campaigns were loading the host — so the
retraining step carries about a percentage point of drift in either direction.
Shipping a retrained profile would have meant a uniformly worse binary and a
noisier record for no source-attributable reason. The control is commit
`a43bf7a`'s shipping binary
`f43520c69d3b44215429baa8f0b298fac9f35bd73baae9b650061150b8538cfe`;
this round ships
`05c54449235d7f16cf78df1d4f0244474524fdd09582c35175df5a024d07ac81`
against the unchanged profile
`23db1e6b850b6025e74de1d1086195f2e088aa6f34622212888d00e13762cc9c`.
The deterministic gate is
`/tmp/bald-lto-fuzz-round316-perf-gate.txt`, and the full-test log
is `/tmp/bald-lto-fuzz-round316-full-test.txt`.

## Update - 2026-08-17 (round 315): GDB relinked, and what that found

Round 294 demoted GDB to a scheduler diagnostic because Bald could not link
it; round 314 implemented the options it needs. Putting the real application
back through the harness immediately found what the option matrix and the
fuzzer could not.

Bald linked GDB, and the binary ran and reported its version — while exporting
none of the nine `ps_*` libthread_db entry points that GNU ld exports. A
dynamic list names symbols nothing in the link references, which is the whole
reason GDB uses one: no debugger code calls them, `libthread_db` looks them up
at runtime. Under LTO the plugin internalizes any prevailing definition the
linker does not claim as a root, and Bald's claim covered `-shared`,
`--export-dynamic` and `-r` but not a dynamic list, so the plugin saw nine
unused functions and removed them. The listed symbols now count as roots.
Over-preserving is the safe direction here — it only inhibits dead-stripping,
while the export set is decided later where each symbol's type is known — so
`--dynamic-list-data` keeps every prevailing definition visible rather than
guessing from a plugin symbol that carries no ELF type.

The defect was invisible to every check that preceded it. `fuzz-dynamic-semantic.py`
builds its objects from assembly, so no case it can generate is an LTO link;
the 32-combination option matrix compares ordinary links; and the program runs
correctly, since nothing it does itself depends on those exports. It took
relinking the application that motivated the option in the first place. A
fixed regression covers it and fails on the previous binary.

Wild has the same defect. Its ordinary dynamic-list handling agrees with Bald
and GNU ld exactly, but its LTO links export none of the listed symbols, so
GDB linked by Wild publishes no libthread_db interface at all. A Bald/Wild
comparison on GDB would therefore time a linker doing strictly less work, and
`bench-captured-apps.py` now excludes that pairing with its reason recorded,
narrowly: only Wild, only with a dynamic-list option, and only outside the
non-LTO stratum. GDB is the second workload after Redis excluded from
Bald/Wild standings for a semantic difference rather than a measurement one.

GDB is therefore a measured captured-application row again, but against GNU
ld, where both linkers produce the same exports. Nine paired rounds over the
complete direct-linker interval — including the plugin and LTRANS work the
linker orchestrates, with no estimate of unavoidable compiler work subtracted
— put Bald at `Bald/GNU = 0.886`, 95% CI [0.882, 0.901], in the full-LTO
stratum: 11.4% lower latency, a `GNU/Bald` factor of 1.13. The report is
`/tmp/r315-gdb-vs-gnu.json`. The original goal of this round was to restore
GDB to the Bald/Wild scorecard; that is no longer blocked by anything in Bald,
but it cannot be done on the merits while Wild's own output differs.

After exact-source PGO retraining, the same-run single-thread Callgrind gate
against commit `b77e541` changed by W1 -0.37%, W5 +0.19%, W6 -0.70%, W8
-0.48%, W10 -0.55%, musl +0.38%, and W6 incremental-null +0.14%. Every row is
inside the +1.50% ceiling. The final PGO profile is
`23db1e6b850b6025e74de1d1086195f2e088aa6f34622212888d00e13762cc9c`;
the shipping Bald binary is
`f43520c69d3b44215429baa8f0b298fac9f35bd73baae9b650061150b8538cfe`.
The deterministic gate is
`/tmp/bald-gdb-restore-round315-perf-gate.txt`, and the full-test log
is `/tmp/bald-gdb-restore-round315-full-test.txt`.

## Update - 2026-08-17 (round 314): implement the dynamic-list options

Bald now implements `--dynamic-list`, `--dynamic-list-data`,
`--dynamic-list-cpp-new`, `--dynamic-list-cpp-typeinfo`,
`--export-dynamic-symbol` and `--export-dynamic-symbol-list`, in both their
`=value` and separate-argument spellings. Round 294 recorded the gap when GDB
could not be linked; the flag was stripped from both linkers and GDB became a
scheduler diagnostic instead of a scorecard row. A dynamic-list file is a
version script without version nodes, so the existing grammar reads one as it
stands; list contents are folded into the aux hash like a version script's, so
editing a list re-links.

The semantics were measured against GNU ld before any of them were written
down, and three of the rules are not what the documentation suggests.

First, the two families differ in exactly one respect. Both name symbols that
must stay interposable, but only `--dynamic-list*` also binds every *unlisted*
export directly — symbolic binding carrying an exception list.
`--export-dynamic-symbol[-list]` names exceptions without requesting that
binding, so a library given only those keeps ordinary interposable exports.

Second, `-Bsymbolic-functions` is not a separate mode at all: it is symbolic
binding whose exception is data. An explicit list *replaces* that implicit
rule rather than adding to it, so `-Bsymbolic-functions` together with any
list option — including one that matches nothing — binds data locally too.
`--dynamic-list-data` is the same rule spelled explicitly, and stays in force
alongside named lists. Bald's binding predicate now says this once: every form
is one rule with a different exception set, and the old function-versus-data
special case is gone.

Third, a library carrying exceptions must not advertise `DF_SYMBOLIC`. The
loader flag is all-or-nothing, so publishing it would make the loader bind the
exceptions locally as well — the one thing the list asks not to happen. GNU ld
drops the flag whenever a list exists, and so does Bald now. A first
implementation kept the flag and was caught by the option matrix.

The two C++ options are fixed families: `--dynamic-list-cpp-new` covers the
operator new/delete symbols including their sized and `nothrow_t` spellings,
and `--dynamic-list-cpp-typeinfo` covers `typeinfo for` and `typeinfo name
for`. Vtables are deliberately not included, matching GNU. On an executable
every option in both families is a selective `--export-dynamic`: exactly the
named symbols join `.dynsym`, and `--dynamic-list-data` names the data ones.

`fuzz-dynamic-semantic.py` gained a list dimension on both links — the library
side, where a list decides binding, and the program side, where it decides
exports — spanning all six options. The fuzzer earned its place immediately:
its first model encoded the plausible reading of `-Bsymbolic-functions` and
GNU disagreed on the eighth case, which is how the replacement rule above was
found rather than shipped.

Three campaigns against the shipping PGO binary and the full gate covered
21,317 cases against the final design (10,668 PIE, 10,649 non-PIE),
representing 85,268 executed final programs. 13,453 of them gave the library a
list and 9,742 gave one to the executable; in 7,771 a symbol stayed
interposable only because the list named it, which is the state the whole
option exists for. Every option in both families also passed a fixed
32-combination comparison against GNU ld — twelve function-binding, twelve
data-binding and eight executable-export cases. No Bald finding occurred after
the `DF_SYMBOLIC` fix.

The full gate is green with 197 integration tests, every native/cross/scale ELF
check, all 38 PE comparisons and Wine executions, all seventeen subprocess
fuzzers, the 595-cycle incremental soak, byte-identical self-host and executable
corpus. The 77 macOS/SDK/lipo omissions and SQLite corpus omissions remain loud
skips. Two fixed regressions pin the family distinction, the replaced data
rule, the dropped `DF_SYMBOLIC` and the executable's selective export.

After exact-source PGO retraining, the same-run single-thread Callgrind gate
against commit `af41dd1` changed by W1 +0.28%, W5 +0.09%, W6 +0.40%, W8
+0.36%, W10 -0.83%, musl -0.25%, and W6 incremental-null +0.22%. Every row is
inside the +1.50% ceiling. The final PGO profile is
`402cb39214bd2101298f8fcc1bbd86c7875637785d32b8a722d0144a330ae892`;
the shipping Bald binary is
`90b4a29189d0049e81d1a04e0e15ffe2ae2871cf32d2b51ae01e7904cbcba515`.
The deterministic gate is
`/tmp/bald-dynamic-list-round314-perf-gate.txt`, and the full-test log
is `/tmp/bald-dynamic-list-round314-full-test.txt`.

Restoring GDB from diagnostic to scorecard row is now unblocked, but a score
is comparable only when the complete matrix ran, so that re-run is its own
round and has not been done here.

## Update - 2026-08-17 (round 313): model-based dynamic-symbol fuzzing

`fuzz-dynamic-semantic.py` is the seventeenth subprocess fuzzer in the full
gate, and the first to link a shared library and an executable against each
other and run the result under the real dynamic loader. Each case generates
four to nine symbols split between functions and data, each with default,
protected or hidden visibility, and each either defined by the executable,
referenced by it, or left to the library alone. The library defines every
symbol and also reads it back through its own PLT/GOT reference, so what a
probe returns identifies the definition that reference bound to. Links vary
`-Bsymbolic`, `-Bsymbolic-functions`, `--export-dynamic` and PIE.

An independent model predicts every observable: the library's export set
(default and protected are exported, hidden is not), whether each of the
library's own references is interposable, whether the executable's competing
definition is dynamic, which non-PIE data references become copy relocations,
which address-taken functions need a canonical PLT, and therefore the exact
value behind every reference and the program's exact exit status. GNU ld must
reproduce that model before its result is accepted as a reference; Bald must
then match it as the library producer, as the executable producer, and as
both. `readelf` must expose exactly the modeled dynamic exports, `R_X86_64_COPY`
set and canonical-PLT set. Each case reports which interesting states it
reached — interposition performed and blocked, copy relocation created and
observed by the library, canonical PLT, split pointer identity — because a
clean run over cases that reached none of them proves nothing.

`--dynamic-list` is out of scope: Bald does not implement it. Export
comparisons cover generated names only, so linker-provided symbols such as
`__bss_start` are not compared here.

The fuzzer found two defects behind one field. An undefined symbol carrying a
non-zero `st_value` is a definition to the loader — the canonical-PLT protocol
that keeps `&func` comparing equal across an executable/library boundary.
Bald published its PLT stub there for *every* undefined dynamic function in an
executable, including symbols nobody takes the address of, which offers this
executable's stub as the process-wide address of every imported function.
Publication is now limited to imports whose address is actually taken. That
distinction did not exist in the relocation classifier — a call and an
absolute reference were both `Direct` — so an `RK_ABSDIRECT` class now
separates them. The narrowing is x86-64 only, matching GNU ld: its aarch64 and
RISC-V backends publish the stub for any non-weak reference, which the RISC-V
dynamic-link test pins.

The second defect was the mirror image. Even where the canonical address was
correct, Bald emitted those symbols in the undefined prefix of `.dynsym`,
outside the region `.gnu.hash` covers, so the loader could never look the
address up: the library kept its own definition and pointer equality broke
silently, with nothing in the output to show for it. Canonical-PLT entries now
sit in the hashed tail and are counted in the symbol offset and export count.
A fixed regression test covers both halves — a called-only import must carry
zero, an address-taken import must carry a stub the library actually resolves
to — and fails on the previous binary.

Four final campaigns against the shipping PGO binary and the full gate covered
29,565 cases against the final design (14,719 PIE, 14,846 non-PIE),
representing 118,260 executed final programs. Those cases reached 3,245
canonical PLTs, 1,939 deliberately split pointer identities, 5,871 copy
relocations (4,112 of them observed by the library through its own reference)
and 13,086 performed interpositions against 22,894 blocked ones. No further
Bald finding occurred.

The full gate is green with 195 integration tests, every native/cross/scale ELF
check, all 38 PE comparisons and Wine executions, all seventeen subprocess
fuzzers, the 595-cycle incremental soak, byte-identical self-host and executable
corpus. The 77 macOS/SDK/lipo omissions and SQLite corpus omissions remain loud
skips.

After exact-source PGO retraining, the same-run single-thread Callgrind gate
against commit `47bd984` changed by W1 -0.75%, W5 -0.35%, W6 -0.27%, W8
-0.39%, W10 +0.76%, musl -0.15%, and W6 incremental-null +0.02%. Every row is
inside the +1.50% ceiling. The final PGO profile is
`b8f52df4978478536943f1754bd90a8ee7652a32e0a193bec635ad3f6df1e104`;
the shipping Bald binary is
`1890ef0bebbca68e601990173c32ce2991be1f2b43c250dce15ceafa3a61f0ea`.
The deterministic gate is
`/tmp/bald-dynamic-semantic-round313-perf-gate.txt`, and the full-test log
is `/tmp/bald-dynamic-semantic-round313-full-test.txt`.

## Update - 2026-08-16 (round 312): model-based ELF resolution fuzzing

`fuzz-resolution-semantic.py` is the sixteenth subprocess fuzzer in the full
gate. It generates six to eleven archive members, two to three eager objects,
three to seven multiply defined functions and three to seven multiply defined
data symbols. Definitions vary among weak, common and strong; archive members
carry cyclic strong-reference graphs, while isolated poison members are named
only by weak undefined references and must remain lazy.

An independent four-rank model computes the archive-extraction fixed point,
the exact live-member set, every winning definition, merged common size and
alignment, binding, and a 64-bit runtime checksum. Each case checks GNU and
Bald direct links, GNU and Bald `-r` outputs, and every GNU/Bald partial-object
producer/consumer combination. `readelf` must expose exactly the modeled
member markers and symbol metadata, and all six final executables must write
the exact modeled checksum. Half the cases use `--gc-sections`; failures retain
all sources, objects, outputs and a seeded JSON manifest.

The generator deliberately stays inside the semantic intersection used for
the GNU reference check. Bald's documented mold-style global fixpoint can
extract a strong member for a common introduced by a later archive member,
where GNU's positional policy does not. Eager-common upgrades remain covered,
including the weak-member ordering that found the product defect.

The fuzzer found that extraction represented definitions with only
NO/COMMON/REAL states. A weak definition extracted for another symbol raised
the state to REAL before a queued common-upgrade request was drained. Although
weak loses to common during final resolution, that collapsed state suppressed
the later strong archive member, producing the wrong runtime value. Extraction
now uses the monotone order NO < WEAK < COMMON < REAL. Weak still satisfies an
ordinary undefined reference, but it cannot erase a live common's request for
a strong replacement. A fixed differential regression reproduces the exact
common/weak/strong archive ordering.

Focused campaigns, the full gate and a final campaign against the shipping PGO
binary covered 1,552 cases (782 `--gc-sections`, 770 ordinary), representing
9,312 executed final programs. No further Bald finding occurred.

The full gate is green with 194 integration tests, every native/cross/scale ELF
check, all 38 PE comparisons and Wine executions, all sixteen subprocess
fuzzers, the 595-cycle incremental soak, byte-identical self-host and executable
corpus. The 77 macOS/SDK/lipo omissions and SQLite corpus omissions remain loud
skips.

After exact-source PGO retraining, the same-run single-thread Callgrind gate
against commit `a375ec8` changed by W1 -0.75%, W5 +0.00%, W6 -0.17%, W8
-0.04%, W10 +0.80%, musl -0.07%, and W6 incremental-null -0.49%. Every row is
inside the +1.50% ceiling. The final PGO profile is
`295671acd35e1feff8c17f99167015af93bbcd11b4915dabc4f7d4a8fbc1c55b`;
the shipping Bald binary is
`2d3fb30c396e2f01aa9aa5d0ba0e0054ad93138c9960c408325312e6c25a45e5`.
The deterministic gate is
`/tmp/bald-resolution-semantic-round312-perf-gate.txt`, and the full-test log
is `/tmp/bald-resolution-semantic-round312-full-test.txt`.

## Update - 2026-08-16 (round 311): model-based ELF COMDAT fuzzing

`fuzz-comdat-semantic.py` is the fifteenth subprocess fuzzer in the full gate.
It generates three to eight conflicting COMDAT signatures distributed across
two to five input objects. Every copy is a three-section group containing a
function, an externally named data object and a local data object. Their
contents deliberately differ, and the externally visible members independently
use weak or global binding. An independent first-in-link-order model predicts
the exact selected value for every signature and therefore the program's exact
exit status; GNU ld must first agree with that model.

Every case tests ordinary direct links and a randomly chosen prefix combined
with `-r`. GNU and Bald each produce a partial object, then both linkers consume
both producers' output with the remaining suffix. A consecutive span of the
same flattened input order is also placed in an archive and extracted under
`--whole-archive`; that path receives the same direct, partial and crossed
producer/consumer coverage. Half the cases add `--gc-sections`. `readelf`
independently verifies that every partial output preserves exactly the modeled
set of SHT_GROUP signatures, while twelve final executables per case must all
return the modeled value. Failures retain sources, objects, argv and the full
seeded manifest.

Three campaigns plus the full gate covered 2,440 cases (1,195
`--gc-sections`, 1,245 ordinary), representing 29,280 executed final programs.
No model disagreement or Bald finding occurred. This is a permanent target, so
future full gates continue exploring COMDAT ordering, binding, archive and
partial-link interactions.

The full gate is green with 194 integration tests, every native/cross/scale ELF
check, all 38 PE comparisons and Wine executions, all fifteen subprocess
fuzzers, the 595-cycle incremental soak, byte-identical self-host and executable
corpus. The 77 macOS/SDK/lipo omissions and SQLite corpus omissions remain loud
skips.

This round changes only test and documentation scripts: no production Rust or
PGO profile changed. Rebuilding from the existing profile reproduced the exact
shipping binary hash
`50c1dd74f7876b65e42775e72dc06c675cfa7c50bd9ff7ada37f3ceea8bd6825` and
profile hash
`eec9d12b7426492836d8c2d80cae5b1d3268c9b47d5963d37674a96e2bf96225`.
There is therefore no shipping-code performance change to benchmark. The full
test log is `/tmp/bald-comdat-semantic-round311-full-test.txt`.

## Update - 2026-08-15 (round 310): model-based ELF ICF fuzzing

`fuzz-icf-semantic.py` is the fourteenth subprocess fuzzer in the full gate.
It generates x86-64 graphs of independently sectioned functions and read-only
objects, split randomly across one to three input files. Structural types have
one to three instances and random cyclic references using `R_X86_64_64`,
`R_X86_64_32` and explicit `R_X86_64_PC32` relocations with positive, zero and
negative addends. Cases also vary merge-string content and addends, and
SHT_LLVM_ADDRSIG exclusions under `--icf=safe`; `--icf=all` additionally models
Bald's read-only-data folding.

An independent partition-refinement model starts from raw structural types and
iterates relocation-target equivalence to a fixed point. It predicts the exact
address partition of every generated `node_*` and `data_*` symbol. Bald must
match that partition exactly and execute with an independently known result.
LLD and Gold also link and execute every applicable case, but their address
partitions are deliberately not used as an exact oracle: both may under-fold,
and Gold can treat different relocation structures as output-equivalent where
Bald's documented policy does not. Every failure retains the objects, sources,
argv and a JSON graph manifest keyed by its random seed.

The fuzzer found a cyclic refinement defect. Each round started its new digest
from the previous class value rather than the candidate's immutable structural
seed. In mutually recursive partitions, `h(x, x)` could therefore erase the
distinction between different instruction streams and merge their numeric
classes. The final exact comparison blocked the observed direct wrong fold,
but it also prevented legitimate twins in one of the collided classes from
folding; a downstream caller could inherit the collapsed target class. Each
round now rebuilds the signature from the structural seed plus the preceding
target classes. This replaces one value source without adding work to the
refinement loop.

A focused integration regression constructs two same-topology recursive
classes with different instruction bytes, plus callers that execute them. It
requires both legitimate twin pairs to fold, the two structural classes and
their callers to remain distinct, and the program to return the expected
result. After the fix, three focused campaigns, the full gate, and a final
campaign against the shipping PGO binary covered 3,173 expanded cases (1,588
`all`, 1,585 `safe`) with no further finding.

The full gate is green with 194 integration tests, every native/cross/scale ELF
check, all 38 PE comparisons and Wine executions, all fourteen subprocess
fuzzers, the 595-cycle incremental soak, byte-identical self-host and executable
corpus. The 77 macOS/SDK/lipo omissions and SQLite corpus omissions remain loud
skips.

After exact-source PGO retraining, the same-run single-thread Callgrind gate
against commit `1993afb` changed by W1 +1.09%, W5 +0.07%, W6 +0.18%, W8
+0.25%, W10 +0.08%, musl +0.15%, and W6 incremental-null +0.84%. Every row is
inside the +1.50% ceiling. A targeted template-heavy C++ `--icf=all` comparison
changed by +0.11% and both outputs returned the expected value. The final PGO
profile is
`eec9d12b7426492836d8c2d80cae5b1d3268c9b47d5963d37674a96e2bf96225`;
the measured Bald binary is
`50c1dd74f7876b65e42775e72dc06c675cfa7c50bd9ff7ada37f3ceea8bd6825`.
The deterministic gate is `/tmp/bald-icf-semantic-round310-perf-gate.txt`, the
targeted ICF result is `/tmp/bald-icf-semantic-round310-icf-perf.txt`, and the
full-test log is `/tmp/bald-icf-semantic-round310-full-test.txt`.

## Update - 2026-08-15 (round 309): model-based GC reachability fuzzing

`fuzz-gc-semantic.py` is the thirteenth subprocess fuzzer in the full gate. It
generates valid x86-64 section graphs with 6–18 independently collected
functions, random strong and weak relocation edges, and a random split between
eager objects and archive members. Roots can come from `_start`, `-u` or
`--undefined`, `SHF_GNU_RETAIN`, `.init_array`, and references to
`__start_registry`/`__stop_registry`. Some edges pass through a local symbol in
a uniquely named orphan section, so the graph exercises both direct global
edges and Bald's local-section edge representation.

The oracle is not just a Bald/GNU output comparison. An independent model first
computes archive extraction (where strong references extract and weak ones do
not), then computes the GC closure over the loaded graph. GNU ld must agree
exactly with the model before its result is accepted as a reference. For each
link, GNU and Bald must expose exactly the modeled `node_*` symbols, preserve
exactly the modeled local bridge sections, and execute with the independently
known exit value. A mismatch retains the complete inputs, argv and JSON graph
manifest under its case seed.

The initial direct-edge design covered 2,205 cases. After adding the local
bridge representation, three focused campaigns covered 2,351 cases, and the
20-second full gate added 134, for 2,485 cases against the final design and
4,690 cases overall. No model disagreement or Bald finding occurred. This is a
new permanent semantic target rather than a one-off campaign, so future full
gates continue exploring GC/archive/root interactions.

The full gate is green with 193 integration tests, every native/cross/scale ELF
check, all 38 PE comparisons and Wine executions, all thirteen subprocess
fuzzers, the 595-cycle incremental soak, byte-identical self-host and executable
corpus. The 77 macOS/SDK/lipo omissions and SQLite corpus omissions remain loud
skips.

This round changes only test and documentation scripts: no production Rust or
PGO profile changed. Rebuilding from the existing profile reproduced the exact
shipping binary hash
`7de613b58c430b90142739d67f78935567c1d41fba3f2ecc1e022bf69d6b0162` and
profile hash
`8ca4bea9abb40d258af91289b82b1825714a609eb426bc035cf1c7efc07c5480`.
There is therefore no shipping-code performance change to benchmark. The full
test log is `/tmp/bald-gc-semantic-round309-full-test.txt`.

## Update - 2026-08-15 (round 308): fuzz interacting symbol-resolution options

`fuzz-symbol-options.py` is the twelfth subprocess fuzzer in the full gate. It
generates valid x86-64 links in five balanced families rather than mutating
bytes: multi-hop section and absolute `--defsym` aliases, `--wrap` through
archive members, forced archive extraction under `--gc-sections` and
`--whole-archive`, and shared-library export filtering with `--exclude-libs`.
Every case is linked by both GNU ld and Bald. Executables run with an independent
expected exit value, DSOs are loaded and called, forced static symbols are
compared with `nm`, and filtered dynamic symbols are compared with `nm -D`.
The exact generated argument vector is retained with any failing case.

The new oracle found three correctness bugs:

- Bald resolved symbol-valued `--defsym` assignments in one pass. A valid
  forward chain ending in a later absolute assignment therefore failed when an
  intermediate target had not been installed yet. Alias resolution now runs to
  a fixed point after absolute assignments and ordinary symbols are final;
  unresolved or cyclic tails still produce an error.
- `-u`/`--undefined`/`--require-defined` pulled a requested archive member into
  the link, but `--gc-sections` did not treat that request as a root and swept
  its defining section. Both the overlapped and monolithic GC paths now add the
  resolved forced symbols as roots. This work is proportional only to the
  explicitly supplied `-u` names and is absent from ordinary links.
- Archive extraction incorrectly applied `--wrap` to literal `-u` seeds. GNU
  treats `-u foo` as a request for `foo`; only undefined symbol occurrences in
  input files are renamed. Bald therefore pulled an unrequested
  `__wrap_foo` archive member. Forced-archive cases now compose random wrap
  sets and compare both raw and wrapper symbols.

Focused integration coverage reproduces the multi-hop absolute assignment,
the exact `-u + archive + --gc-sections` failure, and `-u` combined with
`--wrap`. Four disjoint campaigns plus the full gate covered 6,580 cases
against the expanded final implementation, exactly 1,316 in each family. All
were clean.

The full gate is green with 193 integration tests, every native/cross/scale ELF
check, all 38 PE comparisons and Wine executions, all twelve subprocess
fuzzers, the 595-cycle incremental soak, byte-identical self-host and executable
corpus. The 77 macOS/SDK/lipo omissions and SQLite corpus omissions remain loud
skips.

After exact-source PGO retraining, the same-run single-thread Callgrind gate
against commit `c3ea9c3` changed by W1 -0.17%, W5 -0.07%, W6 -0.02%, W8
-0.58%, W10 -1.03%, musl +0.13%, and W6 incremental-null -0.44%. Every row is
inside the +1.50% ceiling. The final PGO profile is
`8ca4bea9abb40d258af91289b82b1825714a609eb426bc035cf1c7efc07c5480`;
the measured Bald binary is
`7de613b58c430b90142739d67f78935567c1d41fba3f2ecc1e022bf69d6b0162`.
The deterministic gate is `/tmp/bald-symbol-options-round308-perf-gate.txt`;
the full-test log is `/tmp/bald-symbol-options-round308-full-test.txt`.

## Update - 2026-08-15 (round 307): fuzz DSO scripts and randomized version expressions

The semantic text fuzzer now makes the distinctions that were previously
invisible. Input-script cases include used and unused DSOs both inside and
outside `AS_NEEDED(...)`; GNU's and Bald's filtered `DT_NEEDED` sets must agree
with an independently known set, and both dynamically linked programs execute.
Other cases use real object/archive names containing spaces inside quoted
`GROUP`/`INPUT` entries and quote `OUTPUT_FORMAT`. The malformed text corpus now
starts from these nested, quoted and scoped forms too.

Version scripts are no longer selected only from fixed templates. Half of the
cases randomly distribute unique exact, `*`, multi-star, `?`, range and negated
character-class expressions between global/local clauses in one or two
inherited nodes. A separate fixed case quotes ordinary symbol expressions;
GNU's documented rule is that double-quoted expressions are literal, including
any wildcard bytes they contain.

Those additions found three more correctness bugs:

- the input parser recognized the `AS_NEEDED` token but flattened away its
  scope, so an unreferenced DSO inside it still appeared in `DT_NEEDED`;
- the first wildcard-precedence correction did not distinguish bare `*` from
  an explicit wildcard expression across nodes; and
- quoted version expressions retained their quote bytes and matched nothing.

The input-file-list parser is now structural rather than a parenthesis-losing
string split. Its bounded 4KB grammar tokenizes balanced groups, quoted and
backslash-escaped path spans, and carries `{path, as_needed}` per entry. Nested
script expansion ORs that scoped state with the outer command-line state, so
an outer `--as-needed` still applies transitively. This also fixes the old
accidental treatment of every quoted input and every file beginning with
`elf` as an output-format name. A focused integration regression puts a quoted
unused DSO inside script `AS_NEEDED` while the outer argv explicitly says
`--no-as-needed` and proves the DSO is absent.

The version lexer now represents double-quoted expressions as literal tokens.
The classifier follows GNU BFD's complete ordering: exact expressions first;
non-catch-all global wildcards then beat non-catch-all local wildcards;
specific local beats `global: *`; specific global beats `local: *`; and
`global: *` wins if only catch-alls remain. The last matching non-catch-all
global node supplies the version, without a textual-specificity score. Five
focused wildcard/literal regressions cover the discovered boundaries.

Three campaigns against the final implementation covered 3,411 semantic cases:
1,223 at seed 600000, 1,637 at seed 700000, and 551 in the 20-second full gate
at seed 0. The updated malformed text target covered another 18,635 inputs
(11,064 at seed 700000 plus 7,571 in the full gate). All were clean. The full
gate is green with 193 integration tests, every native/cross/scale ELF check,
all 38 PE comparisons and Wine executions, all eleven subprocess fuzzers, the
595-cycle incremental soak, byte-identical self-host and executable corpus.
macOS/SDK/lipo/SQLite omissions remain loud skips.

After exact-source PGO retraining, the same-run single-thread Callgrind gate
against commit `b74f799` changed by W1 +0.09%, W5 -0.17%, W6 -0.20%, W8
+0.28%, W10 +0.09%, musl -0.56%, and W6 incremental-null -0.68%. Every row is
inside the +1.50% ceiling. The final PGO profile is
`7c2ca45a06004d75db0043e86ec6593048c2d2b83fd43dd01a84c8674f2211be`;
the measured Bald binary is
`c544c112904ce91afacb5c9356528ff21c061a198c8480b650dbb26d5d7ca863`.
The deterministic gate is `/tmp/bald-text-semantic-round307-perf-gate.txt`;
the full-test log is `/tmp/bald-text-semantic-round307-full-test.txt`.

## Update - 2026-08-15 (round 306): semantic text fuzzing finds version-script precedence bugs

The arbitrary-byte text fuzzer remains useful for parser crashes, signals and
hangs, but a valid script can be parsed safely and still mean the wrong thing.
`fuzz-text-semantic.py` is therefore the eleventh subprocess fuzzer in the full
gate. It generates only the GNU grammar subset Bald claims to support and asks
GNU ld to validate every case before treating it as an oracle.

Version-script cases build the same six-function PIC object with GNU ld and
Bald, then compare only the generated symbols' decorated dynamic names and the
generated version-definition names. A separate loader process `dlopen`s each
DSO, calls every visible function, validates its return value, and returns a
bit mask of the symbols that `dlsym` could see. Cases vary anonymous and named
nodes, inheritance, exact patterns, `*`, `?`, bracket classes, comments,
whitespace, overlapping global/local wildcards and overlapping wildcard
exports in different version nodes.

Input-script cases link and execute an exit-42 freestanding program assembled
from an object and a lazy two-member archive. They vary `GROUP`/`INPUT`,
`AS_NEEDED` around static input, `OUTPUT_FORMAT`, `TARGET`, `-l` search,
reversed archive-before-user ordering, duplicate archives, script-relative
files and zero through six nested scripts. Candidate timeouts, link failures,
malformed output and semantic differences are findings; failures or timeouts
from GNU ld and inspection tools are separately reported as harness errors.
Every failure directory and its exact 64-bit case seed are preserved.

The new overlap population immediately found that Bald's documented
“most-specific wildcard wins” rule did not match GNU ld. There were three
observable failures in the same classifier:

- equally specific `global: helper_???` and `local: helper_*` matches were
  hidden by Bald but exported by GNU;
- even a textually more specific local wildcard (`global: api_*; local:
  api_a*`) must lose to the matching global wildcard; and
- when global wildcards in multiple nodes match, the last matching node owns
  the symbol, independent of textual specificity.

The classifier now follows GNU's actual precedence: exact global, exact local,
any global wildcard, then local wildcard; the last matching global wildcard
selects the version node. Three focused unit regressions cover the minimized
cases. Removing the specificity calculation also makes the corrected wildcard
path do less work.

Three post-fix campaigns with the expanded generator covered 3,119 cases: 845
at seed 5, 571 in the 20-second full gate at seed 0, and 1,703 at seed 100000.
All were clean. The complete gate is green with 193 integration tests, every
native/cross/scale ELF comparison, all 38 PE comparisons and Wine executions,
all eleven subprocess fuzzers, the 595-cycle incremental soak, byte-identical
self-host and the executable corpus. The macOS/SDK/lipo/SQLite omissions remain
loud skips.

After exact-source PGO retraining, the same-run single-thread Callgrind gate
against round 305 changed by W1 +0.20%, W5 +0.23%, W6 +0.00%, W8 +0.08%, W10
-0.20%, musl +0.38%, and W6 incremental-null +1.12%. Every row remains within
the +1.50% ceiling. The final PGO profile is
`af6da44f0ed7880954de5d67b80a0e1bbf1cc4c041d221fab378072cc9f42b93`;
the measured Bald binary is
`c71ae053bcfec6496c0b189502d5f7fd362430c3307a78a30ed2ddfb24cdda51`.
The deterministic gate is `/tmp/bald-text-semantic-final-perf-gate.txt`; the
complete full-test log is `/tmp/bald-text-semantic-full-test.txt`.

## Update - 2026-08-15 (round 305): broaden the response grammar and stress surface

The two immediate round-304 findings justified widening the response fuzzer's
grammar rather than merely running more seeds through the same generator.
Semantic cases now rotate through six equivalent token spellings: escaped
whitespace, whole single and double quotes, dense backslash escaping of
ordinary bytes, mid-token quoted spans concatenated with bare text, and quotes
containing escaped quote/backslash bytes. Object and response names vary
between ordinary UTF-8 paths and names containing spaces, non-ASCII codepoints,
both quote characters and literal backslashes. Cases also vary linear versus
branching response trees and every C whitespace separator. GNU ld still proves
each generated tree valid before Bald links and runs the same exit-42 oracle.

The malformed/stress population grew from seven to eleven modes. In addition
to cycles, depth, invalid UTF-8, unmatched quotes, dangling escapes and random
text, it now includes arbitrary binary input, embedded NULs, exponentially
shared response fan-out and up to 20,000 arguments. Candidate timeouts, signals
and panic diagnostics remain findings; reference-tool failures remain harness
errors.

Broadened semantic seed 11 found a third response-parser bug immediately:
GNU accepts quote spans in the middle of a token, while Bald only selected its
quote parser when the first byte was special. Replaying that fix exposed a
fourth mismatch: vertical tab is GNU response whitespace but is deliberately
excluded by Rust's `is_ascii_whitespace`. A follow-up grammar audit also found
that Bald's quote loop did not apply backslash escaping inside quotes, so paths
containing literal quotes could not be represented. The exceptional tokenizer
is now a small quote/backslash state machine matching those interactions, and a
new integration regression combines mid-token quotes, an ordinary-byte escape,
vertical-tab/form-feed separators, and a filename containing spaces, both quote
characters and a backslash.

The complete grammar cannot be selected from the first token byte, but ordinary
build response files should not pay a syntax branch on every byte. Each file is
therefore NUL-terminated after reading and one optimized `strcspn` detects
quote, backslash or vertical tab. Files with none use the previous
allocation-free tokenizer in a separate loop; only exceptional files enter the
state machine. After exact-source PGO retraining, the single-thread Callgrind
gate against round 304 changed by W1 -0.14%, W5 +0.06%, W6 +0.16%, W8 +0.24%,
W10 +0.34%, musl +0.37%, and W6 incremental-null +1.07%. Every row remains
inside the +1.50% ceiling, including the response-heavy and null-link rows.

Three disjoint final campaigns covered 7,724 cases: 1,653 GNU-oracled semantic
trees and 6,071 malformed/stress inputs. The 20-second full gate covered 1,704
cases at seed 0, the 60-second campaign covered 5,164 at seed 100000, and a
10-second campaign covered 856 at seed 200000. All were clean. The final full
gate is green with 193 integration tests, all native/cross/scale ELF checks,
all 38 PE comparisons and Wine executions, all ten subprocess fuzzers, the
595-cycle incremental soak, byte-identical self-host and the executable corpus.
Unavailable macOS/SDK/lipo/SQLite checks remain loud skips.

The final PGO profile is
`966af45cd4c3af2c70937aa737cff0ca5a27ebc18be41b2ccb1b99e894fce7bb`;
the measured Bald binary is
`240f41d585d67b4ff43fde2100c1c2cc2bbedbdc6c90c9fb3ac03fc97240ffc7`.
The deterministic gate is `/tmp/bald-response-expanded-final-perf-gate.txt`;
the complete final test log is
`/tmp/bald-response-expanded-final-full-test.txt`.

## Update - 2026-08-15 (round 304): fuzz recursive response files

`fuzz-response.py` now exercises the command-line layer that sits in front of
every object-format backend. Its semantic cases build a two-object freestanding
ELF executable, move the objects and response files under paths containing
spaces, vary single/double quoting and backslash-escaped spaces, and generate
up to seven nested response files. GNU ld first establishes that each generated
tree is valid; Bald must then link an executable with the same exit-42 oracle.
Its robustness cases cover direct and mutual recursion, excessive nesting,
non-UTF-8 input, unmatched quotes, dangling escapes and random text. Timeouts,
signals and panic diagnostics are findings, while oracle/harness failures are
reported separately. Every finding preserves its inputs and prints an exact
seed replay command. The fuzzer is now the tenth subprocess fuzzer in
`test-all.sh --full`.

The first seed immediately found that a self-referential response file recursed
until Rust overflowed its stack and aborted. Expansion now carries an explicit
depth and rejects a tree beyond 64 levels with a normal diagnostic. After that
fix, seed 14 found that a GNU-valid backslash-escaped space was recognized only
when the backslash was the token's first byte, so an ordinary absolute path was
split at the space. The parser now keeps the established allocation-free scan
for ordinary tokens and rewinds only a token whose apparent ending whitespace
is escaped. This handles space-containing build paths without adding another
whole-file scan or a per-byte syntax branch to the common response path. Two
focused integration regressions lock down cyclic nesting and nested,
mid-token-escaped paths.

Four disjoint campaigns against the final implementation covered 17,788 unique
cases: 3,952 semantic response trees and 13,836 malformed inputs. The 20-second
full gate covered 3,563 cases at seed 0; additional campaigns covered 10,673 at
seed 100000, 1,774 at seed 200000 and 1,778 at seed 300000. All were clean.
The final complete supported gate is green: 192 integration tests; 7/7 native
ELF semantic and 50/50 randomized comparisons; 10/10 cross-ELF cases; the
262k-symbol scale differential; 8/8 PE semantic and 30/30 randomized
comparisons with all 38 outputs executed under Wine; all ten subprocess
fuzzers; the 595-cycle incremental soak; byte-identical self-host; and the
executable corpus. macOS/SDK/lipo/SQLite omissions remain loud skips.

The initial general-parser implementation exposed a 7.47% instruction
regression on the deliberately hypersensitive W6 incremental-null case, so it
was not accepted. After preserving the ordinary-token scan and retraining PGO
from the exact source, the same-run single-thread Callgrind gate against round
302 changed by W1 +0.04%, W5 -0.14%, W6 -0.09%, W8 -0.18%, W10 +0.89%, musl
+0.14%, and W6 incremental-null +0.60%. Every row is within the +1.50% ceiling;
the response-heavy full-link rows are slightly improved rather than regressed.

The final PGO profile is
`7709901fadcffc1b0093a76d0e97d114983b5912c7fff0071aa3ce9984f99369`;
the measured Bald binary is
`6f6f2445618c9f07b4c10b949d78c2ea542b32ea9bcb3a8ddff27649e2f8b317`.
The deterministic gate is `/tmp/bald-response-fuzz-final-perf-gate.txt`; the
complete final test log is `/tmp/bald-response-fuzz-final-full-test.txt`.

## Update - 2026-08-15 (round 303): fuzz cross-linker relocatable pipelines

The relocatable regression added in round 302 found a real bug immediately,
but it still covered only one fixed input. `fuzz-relocatable.py` now generates
valid multi-stage ELF links rather than damaged bytes. GNU ld first creates a
partial object and final executable to establish that the generated case and
its oracle are sound. Bald then creates the same partial object, and the two
partials are final-linked in every remaining producer/consumer combination:
Bald-to-GNU, GNU-to-Bald and Bald-to-Bald. All four executables must print an
independently calculated value. Thus a pair of matching bugs in one linker's
writer and reader cannot pass by agreeing with itself.

Every case keeps duplicate C++ inline functions, templates and inline data
(COMDAT), a thrown exception crossing the partial-object boundary
(`.eh_frame`), COMMON definitions, initialized TLS, optional weak/strong
override, mergeable strings, per-function/data sections, and transitive lazy
archive extraction live at runtime. The generator varies GCC versus Clang,
`-O0`/`-O1`/`-O2`, PIC versus non-PIC and debug policy, shuffles ordinary
input and archive-member order, and asks `readelf` to validate each partial
object's ELF/section/group/relocation/symbol structure. Reference failures are
reported separately as harness errors; Bald failures preserve the complete
case and print an exact seed replay command. Timed cases disable the unrelated
full-link cache and keep Bald in the foreground so cleanup cannot race its
teardown worker.

The fuzzer is part of `test-all.sh --full` with the same configurable budget
as the other subprocess fuzzers. Three disjoint campaigns covered 186 unique
cases and executed 744 cross-linked final binaries: 35 cases from the
20-second full gate at seed 0, 51 at seed 1000, and 100 at seed 10000. All were
clean. The complete supported gate remains green, including 7/7 deterministic
and 50/50 randomized native ELF cases, 10/10 cross-ELF cases, the 262k-symbol
differential, all 38 PE comparisons and Wine executions, all nine subprocess
fuzzers, the 595-cycle incremental soak, self-host and the executable corpus.
Unavailable macOS/SDK/SQLite checks remain loud skips.

## Update - 2026-08-15 (round 302): widen correctness and linker-heavy corpora

The coverage audit found three material holes despite broad feature coverage:
the native differential never passed a relocatable object between different
linkers, no repeatable correctness case crossed the 262,144-global routing
threshold, and the linker-heavy showcase built enormous exported APIs without
measuring a consumer that imports them.

The native ELF differential now has a seventh deterministic case. Two C++
translation units provide duplicate inline/COMDAT code, unwind information,
debug information and per-function/data sections, while two C units provide
COMMON definitions. Bald and GNU ld each produce a partial `-r` object; each
partial object is then final-linked by both linkers, and all four executables
must print the independent `partial=37` oracle. This immediately found a real
interoperability bug: Bald's partial link correctly neutralized a relocation
from a discarded COMDAT FDE as `R_X86_64_NONE`, but a later Bald link tried to
classify that no-op as a real `.eh_frame` relocation and rejected its own
output. `.eh_frame` application now ignores relocation type zero before symbol
lookup. The focused integration regression and all four differential
round-trips pass.

`difftest-scale.py` adds a deterministic 262,144-global assembly fixture. It
also contains weak definitions, TLS, COMMON and absolute symbols, an
`SHF_MERGE` string, an undefined weak and a GNU IFUNC. Bald and GNU ld each
link an executable and a GNU-hash-only DSO; both outputs run, both DSO entry
points return 42, and normalized names and symbol types across the complete
ordinary and exceptional surfaces must match. The fixture generator is shared
with PGO training so the correctness case and the single deliberately
low-weight giant-symbol training link cannot drift apart.

The linker-heavy showcase now has seven workloads. Its new
`generated-api-consumer` reuses the 32,768-object provider whose 16 operations
per endpoint form 524,288 function exports, but times a separate DSO importing
one function from every endpoint plus provider data and TLS. It therefore
exercises broad DSO lookup, import resolution, PLT/GOT allocation and dynamic
relocation emission instead of another producer link. The output is loaded and
its score checked after every timed link. In seven seeded, order-balanced pairs,
Bald/Wild medians were 139.55/145.47 ms: `Wild/Bald=1.0295`, paired-bootstrap
95% interval `1.0124-1.1070`. Median task CPU was 227.5/906.1 ms. Bald used
more sampled aggregate RSS, 192.4 versus 70.1 MiB, and produced a 3.482 versus
3.472 MiB DSO; those tradeoffs are retained in the raw report. All six older
showcase rows also passed their runtime oracles, with `Wild/Bald` between
1.704 and 3.111.

After retraining from the final source, the same-run single-thread Callgrind
gate against round 301 changed by W1 +0.11%, W5 +0.32%, W6 +0.30%, W8 +0.25%,
W10 -1.54%, musl -0.54%, and W6 incremental-null -0.61%; every row remains
inside the +1.50% ceiling. The broader profile adds 728 bytes. Its stripped
binary is 4,072,744 bytes, 19,112 bytes (0.47%) larger than round 301's
4,053,632-byte binary.

The full supported gate is green: the Rust suite; 7/7 deterministic plus 50/50
randomized native ELF comparisons; 10/10 AArch64/RISC-V semantic comparisons;
the new scale differential; 8/8 deterministic plus 30/30 randomized PE
comparisons and all 38 executions under Wine; every 20-second fuzzer; the
595-cycle incremental soak; byte-identical self-host; and the executable
corpus. Mach-O execution and unavailable SDK/lipo/SQLite fixtures remain loud
skips rather than passes.

The final PGO profile is
`3cecb7787c1b726d3d323bb3c35aa46167cd1771e359e85f18681d9f24c4b9f0`;
the measured Bald binary is
`5e007f72c59c0b4e827e87686b9b9db954a510d57fe56c90b591a87d4ebc9253`.
The complete showcase report is
`/tmp/bald-linker-showcase-expanded-final.json`; the deterministic regression
gate is `/tmp/bald-expanded-corpus-final-perf-gate.txt`.

## Update - 2026-08-15 (round 301): specialize giant global-address tables

The 524,288-export generated-API DSO exposed another scale-specific cost in
`assign_addresses`: every ordinary section-defined global took the general
ELF resolver path and carried an incremental-cache origin through the parallel
record table. The general path must handle extended section indices, dropped
and merge sections, relaxation deletions, TLS, IFUNCs, COMMON and absolute
definitions. Almost the entire generated surface needs none of that machinery.

Links with at least 262,144 globals now use a narrow static-symbol record and
resolve a normal, directly placed section definition from its already parsed
symbol and placement. Every exceptional record falls back to the established
resolver. The specialization is disabled when the static symbol table is
stripped, when relaxation deletions exist, and while incremental origins are
being recorded. Ordinary links therefore retain their old resolver and record
shape. Both record forms reuse one parallel error collector and one stable
parallel compactor rather than duplicating the concurrency and unsafe scatter.

The exact source was retrained before measurement. On the target GNU-hash DSO,
two independently seeded 63-pair blocks combine to candidate/baseline
`0.99772` with paired 95% interval `0.97179-1.02061`: no wall-time change is
resolved on this noisy host. An 11-run hardware-counter pass found 5.0% less
task CPU and 3.3% fewer page faults; cycles fell 0.29%, while retired
instructions rose 0.45% after the source-matched PGO retrain. This is not
claimed as a deterministic instruction reduction, but it meets the
no-observed-latency-penalty bar while reducing total CPU on the intended giant
table.

The same-run single-thread Callgrind gate protects links below the giant-table
threshold. Candidate deltas were W1 -0.68%, W5 +0.66%, W6 -0.95%, W8 -1.21%,
W10 -1.76%, musl -4.24%, and W6 incremental-null -0.09%; every row passed the
+1.50% ceiling. That run also found and fixed a gate bug: its environment
scrubber enumerated shell-local `MOLD_*` variables and accidentally unset the
corpus path. It now removes only exported ambient variables.

Default/both-hash and GNU-only target outputs are byte-identical to the
control. A second giant-table differential mixed TLS, COMMON, absolute,
SHF_MERGE and GNU IFUNC globals into the generated corpus; both hash policies
were again byte-identical, exercising every important fallback while the fast
path was active. Focused static-symbol, four fast-relink and eight incremental
tests pass. The complete supported gate is green: the release suite, 6/6
native ELF semantic plus 50/50 randomized differentials, 10/10
AArch64/RISC-V cases, 8/8 PE semantic plus 30/30 randomized comparisons,
38/38 PE executions under Wine, every fuzzer, the 595-cycle incremental soak,
byte-identical self-host, and the executable corpus. The skip census still
reports unavailable macOS/SDK checks explicitly; no Mach-O execution is
claimed on this Linux host.

The baseline PGO binary is
`e74c3d24da8991bf4e9e804460e3b5819bd0270cfdcb6e3954e83643e87f5bac`;
the candidate is
`b46f1c681b3311516ad57829faf4d86e4abca7ef6eec9d88dc3eaa3f0e529861`;
the source-matched PGO profile is
`513f4bd751b1b64cd193d1f20cac21a378ca49224aa2ef5f6ad6b4f37b662f3a`.
Raw wall samples are `/tmp/bald-assign-final-exact-api-63.json` and
`/tmp/bald-assign-final-exact-api-repeat-63.json`; the deterministic gate is
`/tmp/bald-assign-final-perf-gate.txt`.

## Update - 2026-08-15 (round 300): reuse export classification for dynamic names

The large dynamic-string-table path reparsed every exported name with
`split_symver`, even though the preceding export-classification pass had
already parsed the same names and recorded every explicit version. When that
record is empty, the contiguous export tail is now known to be unversioned and
uses the original name slices directly. Undefined imports and COPY definitions
remain on the general parser, and any link containing an explicitly versioned
export retains the old path. This avoids a second scan of the very large export
surface without changing small links or `.symver` handling.

On the 524,288-export generated-API DSO under `--hash-style=gnu`, seven-run
hardware-counter means fell from 2,456,320,668 to 2,360,247,426 instructions
(-3.91%) and from 1,517.99 to 1,491.78 ms task CPU (-1.73%); cycles fell 1.99%.
Over 63 fresh-output, seeded balanced pairs, candidate/baseline wall time was
`0.99725` with paired 95% interval `0.96484-1.02992`. The interval does not
resolve a latency change on this noisy host, but the point estimate is
favorable and the deterministic work reduction is clear.

A reversed-arm 63-pair ordinary-link sweep found no regression: the reported
baseline/candidate ratios were W6 `0.996` (`0.981-1.037`), W8 `1.000`
(`0.978-1.018`), and W10 `1.002` (`0.977-1.016`). Those outputs contain only
120-341 dynamic symbols and cannot enter the new ≥4,096-symbol path. GNU-only
and default/both generated-API outputs are each byte-identical between
binaries. The complete gate is green: the release suite, 6/6 native ELF
semantic plus 50/50 randomized differentials, 10/10 AArch64/RISC-V cases, 8/8
PE semantic plus 30/30 randomized comparisons, 38/38 PE executions under Wine,
all fuzzers, the 595-cycle incremental soak, byte-identical self-host, and the
executable corpus.

The baseline PGO binary is
`680b3f8d03bf2fb63fe88f0afd4a74799eb5bf1365e1e7247ccdce4c79b813ab`;
the candidate is
`e74c3d24da8991bf4e9e804460e3b5819bd0270cfdcb6e3954e83643e87f5bac`.
Raw measurements are `/tmp/bald-unversioned-export-tail-guarded-api-63.json`
and `/tmp/bald-unversioned-export-tail-guarded-canonical-reversed-63.txt`.

## Update - 2026-08-15 (round 299): honor the requested dynamic hash-table policy

CPU sampling of the 524,288-export generated-API link found dynamic-symbol
hashing and table emission among the largest remaining layout/write costs.
Bald accepted GCC's `-hash-style=gnu` and GNU ld's
`--hash-style=sysv|gnu|both`, but treated them as no-ops and always emitted
both tables. That did unnecessary linker work, enlarged the output, and did
not honor the linker's requested ABI surface.

The option is now parsed and threaded through dynamic layout. GNU-only links
compute only GNU hashes and emit only `.gnu.hash`/`DT_GNU_HASH`; SysV-only
links do the corresponding thing for `.hash`/`DT_HASH`; `both` and the
no-option default preserve the previous output policy. The large-name cache
also specializes its hash loop, rather than calculating the discarded hash.

On the generated-API DSO under `--hash-style=gnu`, the output shrank from
85,304,656 to 81,110,288 bytes (exactly 4 MiB). Seven-run hardware-counter
means fell from 2,696,289,857 to 2,455,567,663 instructions (-8.9%) and from
1,598.23 to 1,514.71 ms task CPU (-5.2%). Wall time is neutral-to-faster on
this noisy 96-CPU host: over 63 seeded balanced pairs, candidate/baseline was
`0.99341` with paired 95% interval `0.96695-1.02566`. The canonical W6 row,
whose captured compiler line already requests GNU-only, was `0.999` over 63
pairs (`0.976-1.020`); 21-pair W8 and W10 intervals also included no change.
There is therefore no measured latency penalty on ordinary links, while the
work and output-size reductions at export scale are deterministic.

Correctness tests cover parser spellings and all three section/dynamic-tag
combinations, then execute each output through the system loader. The complete
gate is green: the release suite, 6/6 native ELF semantic plus 50/50 randomized
differentials, 10/10 AArch64/RISC-V cases, 8/8 PE semantic plus 30/30
randomized comparisons, 38/38 PE executions under Wine, all fuzzers, the
595-cycle incremental soak, byte-identical self-host, and the executable
corpus.

Two nearby hypotheses were measured and rejected. Disabling the concurrent
output-population helper was 2.5-7.2% slower by point estimate on the three
81-107 MiB showcase outputs (all intervals included no change). A vectorized
unversioned-symbol prescreen removed sampled instructions but was wall-neutral
(`1.00621`, 95% interval `0.96956-1.04006`) and was reverted. The baseline PGO
binary is `f7351aff74bc8980b1048ba6f6ea6d34f8df1a8ba2ffce24ac986d68ab40cfdf`;
the hash-style candidate is
`680b3f8d03bf2fb63fe88f0afd4a74799eb5bf1365e1e7247ccdce4c79b813ab`.
Raw samples are `/tmp/bald-hash-style-api-63.json`,
`/tmp/bald-hash-style-w6-63.txt`,
`/tmp/bald-populate-off-showcase-15.json`, and
`/tmp/bald-symver-memchr-api-31.json`.

## Update - 2026-08-15 (round 298): keep synchronous extent reservation off moderate outputs

A fresh phase audit covered both the six PGO-trained non-LTO workloads and the
six linker-heavy showcase rows. The canonical links remain flat: expansion is
the largest phase on the many-tiny-object and musl rows, while fused
copy/relocate is the largest phase on W6/W8/W10. The heavy rows exposed a much
less diffuse cost. Bald synchronously called `fallocate` for every fresh output
at least 64 MiB even though the original experiment had already found upfront
extent allocation slower on moderate files. On this host the syscall alone
took 25-50 ms for three 81-107 MiB outputs.

The late-reservation gate is now 128 MiB. This changes only the 64-128 MiB
class: the established 146-778 MiB winners still reserve their extents, early
prepopulated outputs still reuse their already-reserved mapping, and small or
reused outputs retain their old path. Direct PGO-binary comparisons used
fresh outputs, `BALD_CACHE=0`, the common ready/go direct-exec boundary,
seeded balanced pair order, descendant draining, and byte-identity checks:

| non-LTO workload | pairs | candidate/baseline | paired 95% interval | latency reduction |
|---|---:|---:|---:|---:|
| C++ monolith | 15 | 0.76102 | 0.63715-0.77822 | 23.90% |
| C++ SDK DSO | 15 | 0.74329 | 0.66147-0.79608 | 25.67% |
| generated API server | 31 | 0.90527 | 0.87455-0.92717 | 9.47% |

A separate 21-pair sweep over W1/W5/W6/W8/W10/musl found no regression in
the unaffected canonical rows; W1 improved (`0.947`, 95% interval
`0.921-0.975`) and the other five intervals included no change. All three
target outputs were byte-identical between binaries. The complete suite is
green, including native and cross-ELF differentials, 38/38 PE runtime cases
under Wine, every fuzzer, the 595-cycle incremental soak, self-host identity,
and execute-what-you-link checks.

The baseline PGO binary is
`5a98d13529c76e4e28af57bd37ba0d11838df209da445538715db1492be8b218`;
the candidate is
`f7351aff74bc8980b1048ba6f6ea6d34f8df1a8ba2ffce24ac986d68ab40cfdf`.
Raw targeted samples are
`/tmp/bald-late-fallocate-threshold-15.json` and
`/tmp/bald-late-fallocate-api-31.json`.

## Update - 2026-08-15 (round 297): add matched Clang ThinLTO/full-LTO applications

The comparable captured population had six GCC full-LTO links and no ThinLTO
link. `scripts/generate-clang-lto-app-corpus.py` now pins six application
revisions and builds every one twice with Clang and LLVM's archive tools:
`-flto=thin` and `-flto=full`. It preserves the final compiler-driver link
inputs, executes each built program's version check, verifies the effective
LTO flag in each record, and writes the compiler identity, revisions, recipes
and capture sizes to a manifest. Optional btop GPU backends and curl protocols
are fixed to prevent those major features from drifting with incidental host
packages. Project and mode selectors exist for recipe diagnosis; the default
remains the complete twelve-link matrix.

| application | revision | direct files | input MiB, Thin-full | Thin Bald/Wild | full Bald/Wild |
|---|---:|---:|---:|---:|---:|
| Ninja | `b51a1e3` | 34 | 1.17-1.17 | 0.93746 | 0.94701 |
| btop | `0f398ab` | 10 | 7.28-7.28 | 0.99611 | 0.98811 |
| ccache | `aa56422` | 7 | 5.94-6.04 | 0.98950 | 0.99931 |
| jq | `4bb50d7` | 4 | 2.58-2.61 | 1.00791 | 0.99304 |
| curl | `a3aaca1` | 45 | 2.68-2.72 | 0.99623 | 0.99612 |
| tmux | `851c5a9` | 156 | 13.08-13.09 | 0.95675 | 0.99131 |

Two tooling defects initially hid these variants. The capture wrapper resolved
the `/usr/bin/clang++` multicall name to `clang`, silently changing driver mode
and omitting the C++ runtime. It now preserves the selected executable spelling
while using the resolved path only for its recursion check. Corpus discovery
also keyed repeated links by only project and binary, so ThinLTO and full-LTO
builds of one output displaced each other. LTO stratum is now part of that
identity, and discovery recurses through explicit `capture/thin` and
`capture/full` directories. Focused tests cover both cases.

The new corpus found a real LLVMgold correctness failure. For valid bitcode
with no externally visible symbols, LLVMgold sets the linker-plugin
`claim_file` result but need not call `add_symbols`. Bald incorrectly required
both signals, classified the module as unclaimed and closed the descriptor
LLVMgold would read during `all_symbols_read`. ccache exposed the archive-member
form and curl the direct-object form. The plugin's explicit claim result is now
authoritative; the descriptor retention policy is otherwise unchanged. An
integration regression forces an empty bitcode translation unit through both a
direct input and `--whole-archive` in ThinLTO and full-LTO modes. All twelve
real application links now succeed through both Bald and Wild.

A nine-pair run compared shipping-PGO Bald
`7953553b01ba7b7c7488ed8ddb68c344634f03fafbabc1fbf6c22b0743ab23ef`
with PGO Wild
`a47b0a503954a1a2680af61139ab7c7c326128cece20070b0ec12a838166ec48`.
The host started at load 0.33/0.81/1.07 on 96 available CPUs; all 12 rows and
all 108 pairs passed, with no unavailable or excluded workload:

| fixed population | rows | Bald wins | Bald/Wild geomean | paired 95% interval | latency reduction |
|---|---:|---:|---:|---:|---:|
| Clang ThinLTO | 6 | 5 | 0.98034 | 0.97131-0.99231 | 1.97% |
| Clang full LTO | 6 | 6 | 0.98565 | 0.98284-0.99204 | 1.43% |

These intervals resample the common outer round jointly across each fixed set
of six applications. They quantify paired run noise for those applications,
not uncertainty over all possible programs. The timed interval includes all
plugin and backend work controlled or orchestrated by the linker; no compiler
floor is estimated or subtracted, and there is still no Thin/full mixed
aggregate. The raw schema-6 report is
`/tmp/bald-clang-lto-pgo-9.json`. Combined with the earlier GCC population, the
captured coverage is now twelve comparable full-LTO variants and six ThinLTO
variants.

## Update - 2026-08-15 (round 296): separate LTO performance populations

The captured-application harness previously labeled each row's raw `-flto`
flag but still combined LTO and non-LTO rows into one headline geomean. That
number answered a corpus-mixture question whose value changed with the number
of LTO applications sampled, while LTO includes backend work absent from an
ordinary final link. Schema 6 removes that mixed latency aggregate.

Every row now records a canonical `lto_stratum`, its effective raw policy
argument and all classification evidence. Compiler-driver link options are
applied left-to-right: a later `-fno-lto` disables an earlier request;
`-flto=thin` is ThinLTO; bare `-flto`, `full`, GCC `auto`/`jobserver` and
positive numeric worker modes are full LTO. An unfamiliar enabling value is
reported as `unknown-lto`, never silently folded into non-LTO. The JSON and
console output contain four separate fixed-population summaries even when a
stratum is empty, and exclusions retain their LTO classification as well.

This is a reporting boundary, not an adjustment to the clock. The timed scope
continues to be the exact linker argv recovered by an untimed compiler probe,
from the common pre-exec release through linker-parent exit. Linker-invoked LTO
plugin and backend work remains inside that wall time because plugin protocol,
partitioning, options and concurrency are partly linker-controlled. The
compiler driver's setup remains outside it. No guessed compiler floor is
subtracted from either arm.

As a check on the change, reaggregating the existing five-round schema-4 raw
samples produces 120 non-LTO rows at Bald/Wild 0.46696 (95% interval
0.46443-0.46916) and six GCC full-LTO rows at 0.69071
(0.68023-0.69823). The captured comparable population has no ThinLTO or
unknown-LTO row yet, so those summaries are explicitly empty. These are a
post-hoc application of the round-295 estimand to existing samples, not new
performance measurements.

## Update - 2026-08-15 (round 295): bind every benchmark number to its scope and inputs

A second end-to-end accounting audit found no arithmetic error capable of
overturning the large canonical latency wins, but it found six remaining ways
an exact-looking number could be misattributed or compared under a different
definition. This round repairs them without changing linker code:

- `bench-scorecard.py` now actually invokes `build-pgo.sh`, as this document
  already claimed. It hashes the complete tracked plus nonignored-untracked
  source trees before and after each build and aborts if either changes. A
  binary hash can no longer be silently associated with newer source merely
  because an old PGO stamp still exists. The showcase uses the same build
  boundary.
- Direct argv recursion could not see `-L`/`-l` resolution, linker scripts,
  plugins or thin-archive members. Untimed production-policy provenance links
  now run under descendant-following file-open tracing; the report keeps exact
  trace argv, measured argv templates and a path/size/SHA-256 identity for every
  opened regular file. Captured compiler probes collect the same manifest while
  already warming their inputs, and
  their reports retain the exact final linker argv, cwd, compiler-protocol
  environment and an effective-environment hash. Wild's PGO key is versioned
  again and now covers nonignored untracked source, library resolution and
  search-directory membership.
- Caller latency and descendant resource accounting intentionally have
  different end points. Every canonical raw sample now also records completion
  latency through cgroup drain. `bench-cpu.py` uses that matching interval for
  its average-core calculation instead of dividing descendant-inclusive CPU by
  parent-only wall.
- Aggregate RSS remains useful diagnostically but is not unique memory: forked
  shared pages are counted once per process and a sampler can miss a transient.
  The scorecard now resets cgroup `memory.peak` at its ready/go boundary and
  reports both the starting charge and peak when the memory controller is
  delegated. That captures early startup allocations without hiding launcher
  residue; scopes where child memory accounting is unavailable retain the
  accurately named RSS fallback.
- Canonical rows formerly used a ratio of marginal medians while captured rows
  used a median of paired ratios. All competitive harnesses now share the
  reciprocal, multiplicative estimand `exp(median(log(B/A)))`, resample whole
  pairs, interpolate bootstrap percentiles, and label aggregate intervals as
  conditional on their fixed workload population. Captured-app aggregates
  resample the common outer-round index jointly across rows, retaining
  cross-workload covariance. On round 290's raw data the
  definition change would move individual rows by at most 4.1%, the trained
  geomean by -0.7% and the held-out geomean by +1.6%; it does not change the
  qualitative result or resolve the Rust-release tie.
- Fixed AB/BA alternation could alias a periodic background task. Pair order is
  now seeded, balanced to within one, and retained alongside every cell's raw
  samples; captured workload order is independently seeded and reconstructible
  from the recorded seed.

The final pass also records effective limits at every cgroup ancestor, traces
the generated linker-heavy showcase, records the two-phase edited-relink
recipe, and rehashes all manifested inputs after timing. File digest caches are
stat-identity-aware, so a changed input cannot be mislabeled with a digest
cached before the run.

Schema versions are now 3 for the canonical scorecard, 5 for captured
applications and 2 for the linker-heavy showcase. Focused regression tests
exercise environment scrubbing, resolved-file tracing, reciprocal paired
statistics, pre-exec CPU/RSS exclusion, and a parent that exits while its
descendant remains alive. No new performance standings are claimed by this
accounting-only round; published round-290/294 numbers retain their original
estimand and schema.

## Update - 2026-08-14 (round 294): add a linker-heavy non-LTO showcase

The captured corpus already contained genuine heavy non-LTO links, but the
canonical synthetic rows were mostly tens of milliseconds and therefore poor
demonstrations of Bald's behavior once linker work itself becomes substantial.
`scripts/bench-linker-showcase.py` now reproducibly generates six programs that
cover large debug C++, exported C and C++ DSOs, eager archive extraction, and a
large vendor archive with sparse extraction. Compilation and archive creation
finish before measurement; there is no LTO or compiler driver in a timed
sample. The harness reuses the scorecard's direct-exec ready/go boundary,
cgroup process-tree CPU/RSS accounting, environment control, alternating
paired order, fresh outputs, and behavioral verification.

The intentionally large fixtures include a 4,097-object/197 MiB debug C++
monolith, an 8,193-object registry DSO, a 32,769-object generated API server
with 524,288 exported functions, a 16,384-member eagerly extracted service
archive, and a 65,536-member vendor SDK from which the consumer selects about
1%. The generator uses append-then-index archive construction: replacement
mode made the one-time 65,536-member setup pathologically slow even though
archive construction is outside every recorded linker interval.

An 11-round run on the 48-core/96-thread EPYC compared the current PGO Bald
`035c2be` against PGO Wild `c4e9aa4`. Inputs were warm and the host's starting
load average was 0.34/1.69/2.19. All outputs executed or loaded successfully:

| program | Bald median | Wild median | Wild/Bald | Bald latency reduction |
|---|---:|---:|---:|---:|
| C++ monolith | 83.58 ms | 162.66 ms | 1.946x | 48.62% |
| C++ SDK DSO | 136.12 ms | 190.28 ms | 1.398x | 28.46% |
| shared registry | 40.34 ms | 128.22 ms | 3.179x | 68.54% |
| generated API server | 269.24 ms | 475.79 ms | 1.767x | 43.41% |
| archive service | 65.31 ms | 111.36 ms | 1.705x | 41.35% |
| vendor SDK consumer | 67.42 ms | 150.73 ms | 2.236x | 55.27% |

The result is not just a fixed-startup artifact. On the heaviest row Wild
consumed 21.28 CPU-seconds versus Bald's 1.72 CPU-seconds while producing the
same 81.3 MiB output shape; Bald still delivered 43.4% lower wall latency after
Wild had enough work to amortize startup. Conversely, scaling the smaller
registry shape into that server reduced its apparent factor from 3.18x to
1.77x. Both rows are retained so the showcase exposes that scaling behavior
instead of presenting only the most flattering size.

The real application corpus supplies non-generated examples too. Excluding
every LTO row, `ripgrep-all`'s four direct link targets total 551.03 ms in Wild
and 224.60 ms in Bald (`Wild/Bald=2.453x`), while `termusic`'s two targets total
731.51 and 366.30 ms (`1.997x`). Those sums describe total direct-linker work,
not a claim about the wall time of a build system that may schedule targets
concurrently.

The raw generated-corpus report is `/tmp/bald-linker-showcase.json`. It records
every sample, exact linker/profile/source identities, load averages, manifest,
and a content hash for every byte of every workload's direct inputs and
response file.

## What this branch changed

77 commits on `claude/many-core-scaling`, 27 code files, +1849/-344. Through
round 171 every change below was byte-identical on w1/w5/w6/w7/w8/musl (and,
since they exist, the three mid corpora and a shared-library link), with
`test-all.sh` green. Round 172 deliberately changes deterministic symbol
ordering, so its correctness oracle is same-source reproducibility plus the
full integration and differential suites rather than identity to the older
linker build.

### Parallelised something that was serial

| change | effect |
|---|---|
| `.eh_frame` parsed per section in parallel, folded in input order | `eh_collect` 1.85 -> 0.65 ms; W10 0.970 |
| `.eh_frame` reconstruction overlapped with dynamic shape | combined region ~2.0-2.4 -> ~1.05 ms; layout ~-1.4 ms |
| deduplicated SHF_MERGE fragments written in parallel | `content.merge` 4.1 -> 1.5 ms; W10 0.887; write x7.6 -> x10.9 cpus |
| archive headers walked for boundaries only, members parsed in parallel | musl `expand` 0.920 |
| GOT keys deduped in the parallel scan, not the serial fold | `merge+classify` 0.530, layout 0.912 |
| import references and iplt targets likewise | W8 whole link 0.972 |

### Did less work

| change | effect |
|---|---|
| `Sym`/`Rela` packed so misaligned tables never copy | 34.05 MB -> 4.77 MB copied per link; Ir -3.2%; faults -15% |
| `Shdr`/`Ehdr` likewise | Ir -0.5% |
| `FragMap::map_offset`: cold paths outlined, walk by slice | link Ir 779.5M -> 765.9M |
| virgin zero pages where the fill is sequential | Ir -1.3%, faults -2.7% |
| gc live bitmap loads before the read-modify-write | W8 0.938 / 0.948 |

### Stopped paying for threads that were not needed

| change | effect |
|---|---|
| pool built only after the fast-relink check declines | musl null link 0.819 -> 0.178 ms |
| pool width tracks input count, not machine width | musl 0.819; 61-object link 0.812 |

### Shortened required output teardown

| change | effect |
|---|---|
| discard completed output PTEs in parallel before the final synchronous unmap | 27-49 MB outputs: teardown ~0.77-1.03 -> ~0.22-0.26 ms |

### Correctness and tooling

- `NSHARDS`/`SHARD_SHIFT` coupling is a build error, not a `debug_assert`
  compiled out of release (it silently corrupted indices).
- Warm-relink cache is served only to the binary that wrote it.
- `STT_FILE` symbols emitted; `.L` locals dropped from `.symtab`.
- Byte-identity references are write-once (`bench-setup.sh` used to overwrite
  the oracle on every run).
- `mid9`/`mid61`/`mid201` corpora, `BALD_STATS`, and direct-exec benchmark
  harnesses.

### Where it leaves the linker

bald beats mold on all six workloads (1.44x-1.94x). Round 188's final
cache-off standings also put it ahead of wild on all six: 1.09x-1.18x on the
three large links and 1.38x-2.18x on the smaller/archive-heavy links by the
minimum or median. Round 168 corrected cross-arm contamination from Bald's
background cache child; W6 and W8 were still 1.066x and 1.137x behind Wild at
that point. W10 was 1.56x behind at discovery. Round 164 corrected round 163's
closure: the layout->write barrier is structural, but independent work
*inside* layout and required pre-return teardown were still movable.

## How to measure this linker

290 rounds of updates follow, newest first. This section is the distillation:
what each instrument can and cannot see, and the traps that have actually
produced wrong conclusions here. Every claim below cost at least one round.

### The instruments, and their blind spots

| instrument | sees | cannot see | when it is the judge |
|---|---|---|---|
| paired A/B, interleaved | end-to-end truth | anything under the noise floor (5-15% here) | changes worth more than the floor |
| callgrind Ir at one pinned worker, same-run A/B | instructions removed without scheduler-spin drift | cache misses, page faults, contention, wake-ups | pure instruction-count changes |
| minor faults (in `--stats`) | when memory is first touched | instruction cost | anything changing allocation or fill |
| cachegrind `--cache-sim=yes` | miss counts per function | contention between cores | locality questions |
| phase timings (`--stats`) | which phase owns the work | anything below ~10% | locating work, never sizing it |

**Read at least two.** Rounds 117, 118 and 122 each had two instruments agree
and one dissent, and each time the dissenter was right about something the
others structurally could not see:

- r117: Ir said -1.74%, wall could not resolve it. Ir was right.
- r118: Ir said -2.7%, wall said +4.8% slower. **Wall was right** — the memset
  being removed was also pre-faulting pages, and Ir does not count faults.
- r122: Ir said -3.2%, wall said ~1-3%. Both right; the phase attribution
  offered alongside them was noise (r123).

### Traps that produced wrong answers here

1. **Benchmarking a link that fails.** A failed link is fast and its timings
   look plausible. Slicing a prefix off the W1 corpus does not link (call
   chain), and a whole refinement was built on those numbers (r132). *Execute
   every output and check its exit code — including corpora invented
   mid-investigation.* `mid9/mid61/mid201` exist so that gap is fillable
   properly.
2. **Benchmarking a stale binary.** A failed `cargo build` leaves the previous
   binary in place. Two byte-identical binaries then measured 11% apart across
   phases, complete with a plausible story (r123). *`cmp` the new binary
   against the baseline before trusting a number.*
3. **Overwriting the oracle.** `bench-setup.sh` used to regenerate the
   byte-identity references on every run, so re-running it to add a workload
   silently rebaselined them to the binary under test (r-tooling fix). They
   are now write-once; `BALD_REFRESH_REFS=1` to rebaseline deliberately.
4. **A timer inside the thing you are changing.** It cannot see what the
   change did to everything else. Batching 1342 allocations made its own
   region 45% faster and the phase containing it slower (r128).
5. **Sub-phase timers on a two-arm join.** `gc_drain`'s cost is split
   unpredictably with the prologue precompute, so its "duration" is not a
   quantity (r135).
6. **Tuning on a loaded box.** Rounds 130-132 fitted a constant on load
   average 2.9-6.7; a quiet-box audit falsified two of its three data points
   (r134). Check `uptime` before fitting anything.
7. **Cleaning a file while its producer is still alive.** A unique output
   path prevents a cache hit, but Bald's asynchronous cache child can outlive
   the measured parent, recreate the just-unlinked `.bald-cache`, and overlap
   the next arm. That accumulated 18.7 GB in the wall/thread harnesses, filled
   `/dev/shm`, and produced misleading W10 failures. Cold wall, A/B, and
   thread-count harnesses now set `BALD_CACHE=0`; the total-CPU harness keeps
   production defaults but drains the descendant cgroup before cleanup.
8. **Timing the launcher around the linker.** The captured-application harness
   first started a Python replay process inside every timed sample, then still
   timed the compiler driver's fixed link setup. Both additive terms pull a
   ratio toward 1.0. Use the compiler only as an untimed probe to recover its
   exact final linker argv and LTO environment, then measure a ready/go direct
   linker exec. Name the scope explicitly in every report.

### Attribution recipes

- Which function: `callgrind_annotate --auto=yes`.
- Which *caller*, when the function is generic or inlined:
  `--separate-callers=N`. When that bottoms out in rayon plumbing (the closure
  is inlined and has no symbol), **parse the raw callgrind file for `fl=`** —
  the source file of an inlined body is recorded even when the frame names are
  not (r125). Going deeper on `--separate-callers` will not help.
- Miss-heavy vs instruction-heavy: cachegrind, comparing a function's Ir share
  against its DLmr share. `is_pinned` is 0.4% of instructions and 1.7% of
  last-level read misses; `c_str_hash2` is 7.9% of instructions and ~0% of
  misses. They need opposite treatments.

### What is worth optimising here

- **Serial blocks inside a parallel phase** — the best wins of this branch
  (rounds 115, 116, 129) were all "this is serial and does not need to be".
- **Work that is redundant** (r117, r122) or **contended** (r135).
- Arm-balance reasoning applies **only to serial arms**. Two internally
  parallel arms share one pool: moving work between them redistributes rather
  than fills (r119).
- Not: constants fitted to one workload (r120, r133), or micro-optimisations
  whose risk is spread across many call sites for ~1% (r-values/merge_sym).

## Update - 2026-08-14 (round 293): preserve lazy extraction for GCC LTO archives

Bald used to offer every LTO archive member to the linker plugin before
ordinary archive extraction ran. GCC therefore claimed and considered dead IR
that GNU-style archive semantics would never extract. On the Doxygen link this
was visible in the plugin resolution file: Bald supplied 168 IR units and
64,041 resolution lines while Wild supplied 165 units and 63,906 lines. The
three extra units were `mscgen_usage.c.o`, `ParseException.cc.o`, and
`cfg.cpp.o`.

GCC slim-LTO objects cannot be selected from their proxy ELF symbol table: it
contains only the `__gnu_lto_slim` marker. Expansion now decodes GCC's embedded
`.gnu.lto_.symtab.*` linker summary and runs the ordinary mixed archive
reachability fixpoint before loading the plugin. Only reached IR members are
offered to GCC. Regular members remain lazy for the authoritative post-codegen
extraction pass, and only regular members reached by the early fixpoint
participate in plugin resolution; otherwise a dead regular definition can
incorrectly preempt a selected IR definition. Raw LLVM bitcode and unfamiliar
future encodings have no understood pre-plugin summary and fail closed to the
old conservative all-IR behavior.

The real Doxygen replay now selects 164 of 167 lazy IR members plus its one
direct IR input. Its resolution file is exactly 165 units / 63,906 lines, and
the resulting executable passes `--version`. Focused tests cover unreachable
IR without any usable plugin, weak undefined references, both directions of a
regular/IR transitive archive chain, and dead regular definitions beside a
selected IR definition. The complete 188-test ELF integration suite passes.

The pre-plugin fixpoint itself costs about 3.4 ms on Doxygen and under 1 ms on
ccache. An eleven-pair controlled cold direct-linker confirmation against the
preserved prior PGO binary measured:

| application | prior PGO median | lazy-LTO PGO median | paired new / old |
|---|---:|---:|---:|
| ccache | 1,180.506 ms | 1,165.192 ms | **0.97530** |
| Doxygen | 11,208.732 ms | 11,221.369 ms | **1.00021** |

The two-row paired geomean is **0.98767**. Doxygen is performance-neutral at
this noise floor (median paired delta +2.3 ms, with individual deltas spanning
roughly -108 to +91 ms), while ccache's median paired delta is -29.5 ms. Both
links discard three archive IR units; the other three GCC auto-LTO corpus links
do not enter the new preselection path. All fresh outputs validated. Raw data:
`/tmp/ccache-doxygen-lazy-extraction-ab-11-20260814.json`.

## Update - 2026-08-14 (round 292): route LTRANS isolation by partition working set

Round 291's size gate was not sufficient. A fresh GCC 13 `-flto=auto` build
of CMake 4.4.2 produced a self-contained 184,812,608-byte final link with 128
LTRANS partitions, but the unconditional isolation policy regressed its exact
seven-pair direct-linker median from 11,617.120 to 11,827.844 ms
(`new/old=1.01932`). CMake therefore supplied the balanced large-link control
that was missing when only Doxygen crossed the original production gate.

Per-partition timings explained the disagreement and expanded the shape audit
beyond those two programs:

| application | first cost-ranked LTRANS | slowest other | median LTRANS | first / slowest other |
|---|---:|---:|---:|---:|
| Doxygen | 5.50 s | 2.81 s | 1.13 s | 1.957 |
| CMake | 2.79 s | 2.50 s | 1.17 s | 1.116 |
| GDB 17.2 | 2.57 s | 2.47 s | 1.45 s | 1.040 |
| Redis | 1.24 s | 1.19 s | 0.67 s | 1.042 |
| Valkey | 1.21 s | 0.76 s | 0.46 s | 1.592 |
| tmux | 0.50 s | 0.62 s | 0.30 s | 0.806 |

GDB is a scheduler diagnostic rather than a scorecard row because Bald does
not yet implement its `--dynamic-list` option; that flag was removed equally
from the diagnostic links. Redis remains excluded from Bald/Wild standings
because Wild emits the wrong export-dynamic result, but is valid as an
internal LTRANS-shape control.

The useful distinction is cache working set, not just tail skew or input size.
Doxygen's costliest partition has only 44 LTO sections but co-locates its
scanner body (508,169 bytes) with private generated tables of 731,734 and
620,991 bytes. CMake's largest non-metadata LTO payload section is only 32,844
bytes; the corresponding maxima are 16,458 for GDB, 8,331 for Redis, 44,387
for Valkey, and 20,813 for tmux.

A controlled GDB-plus-Flex pair separated this from a project-specific rule.
Both variants have 1,000 scanner actions, the same large application
background, and a 12-MiB generated table. When the table was independently
partitionable, the leading compiler still took 3.22 seconds versus 1.80 for
the slowest other partition, but unconditional isolation regressed the
seven-run median by 1.49%. Giving the table private linkage and a runtime
scanner reference co-located its 12,585,694-byte section with the
779,909-byte scanner body; the leading compiler then took 3.90 versus 1.59
seconds and isolation won.

The MAKE trampoline now mmaps GCC's first cost-ranked LTRANS input and touches
only its ELF header, section headers, and section-name table. It reserves an
LLC only when that partition has at least two non-metadata `.gnu.lto_`
payload sections of 384 KiB or more. Truncated, extended-indexed, non-ELF, or
otherwise unfamiliar files fail closed to GCC's ordinary schedule. This gate
admits Doxygen and the co-located control while declining CMake, GDB, Redis,
Valkey, tmux, and the split-table control.

The final PGO binary retained the real win and removed the regression in one
interleaved seven-pair exact-linker run:

| application | pre-policy median | shape-gated median | new / old |
|---|---:|---:|---:|
| Doxygen | 11,547.836 ms | 11,202.503 ms | **0.97162** |
| CMake | 11,610.306 ms | 11,605.078 ms | **0.99955** |

Five-pair controlled confirmation measured the co-located case at 9,075.139
to 8,829.273 ms (`0.97291`) and the split case at 8,333.335 to 8,354.366 ms
(`1.00252`, neutral). Every old/new output was byte-identical. Doxygen retained
SHA-256 `4804f0cd0b22278314f521df8c2b3e623fc231008c7a2781391a879cd83ffdd6`;
CMake retained `dddb194f06d0112b5229f30fd07686743d57d128d5bc407d16faceb817f19255`.
Raw reports are `/tmp/bald-real-policy-shape-gate-ab-20260814.json` and
`/tmp/bald-controlled-policy-shape-gate-ab-20260814.json`. The default
validation gate passed all benchmark/routing harness checks and the complete
Rust suite; its visible census recorded 96 platform/toolchain skips.

## Update - 2026-08-14 (round 291): isolate GCC's critical LTRANS cache complex

Doxygen's remaining time is in GCC rather than Bald's ELF work. Temporary
phase instrumentation split the pre-compilation path into 141.5 ms claiming
168 IR units, 13.0 ms choosing prevailing definitions, and 7.5 ms generating
63,872 resolutions. GCC's generated makefile already starts its costliest
partition first, but that partition contains the unsplittable generated
`scannerYYlex` function and shares a 32 MiB L3 with five other compiler
processes on this 48-core/8-CCD EPYC.

For the existing very-heavy automatic GCC LTO route (more than 48 available
CPUs, at least 128 claimed units and 128 MiB), Bald now reads the process's
allowed CPU set and Linux's L3 sharing topology. It runs once as GCC's `MAKE`
trampoline, atomically annotates GCC's temporary makefile, and execs real
make: the first/costliest LTRANS recipe is pinned to one physical CPU while
every other recipe excludes that CPU's complete L3 complex. GCC retains 48
workers and its existing cost order. The route declines when the user supplied
`MAKE`, the host lacks multiple usable LLC groups, the tools are unavailable,
the output is shared/relocatable, or the user selected explicit LTO policy.
An unfamiliar or unwritable makefile falls back to GCC's normal schedule.

The cache boundary is the useful distinction: excluding one or three physical
cores was neutral (11.476 and 11.522 seconds); excluding all six cores sharing
the LLC measured 11.17-11.24 seconds. Reducing GCC to 42 jobs was slightly
worse at 11.283 seconds. A first implementation that ran the full Bald binary
as a trampoline for every compiler process erased the gain with about 300 ms
of aggregate startup and was replaced by the single make trampoline.

The exact final PGO binary produced five Doxygen samples of **11.239, 11.207,
11.233, 11.216, and 11.271 seconds**, median **11.233 seconds**. The adjacent
old-PGO control median was 11.538 seconds, so this round removes about 305 ms
or 2.64% in that session; against round 290's corrected five-run median of
11.507 seconds it removes 274 ms or 2.38%. Every output had the established
SHA-256 `4804f0cd0b22278314f521df8c2b3e623fc231008c7a2781391a879cd83ffdd6`.
Against the corrected PGO Wild median of 12.873 seconds, final Bald is
`Bald/Wild=0.87258`: **12.74% lower latency**, or `Wild/Bald=1.146x`.

Doxygen is the only current captured workload crossing both production gates;
tmux has 156 units but only 65 MiB, while btop and ccache are about 22 MiB.
Thus the other 125 comparable captured rows retain their prior routes. The
default validation gate passed (all benchmark/routing harness checks and the
full Rust suite); its visible census recorded 96 platform/toolchain skips.

## Update - 2026-08-14 (round 290): audit benchmark accounting end to end

Round 289's statement that the canonical scorecard was already correct was
wrong. This audit followed every number back to its start/stop boundary,
artifact identity, cache policy, environment, validation oracle, and aggregate
formula. It found several independent defects:

- The scorecard started cgroup CPU before its forked Python child had completed
  setup, and sampled that Python image for RSS. CPU now baselines at the same
  ready/go release as wall time; RSS arms only after `/proc/PID/exe` is the
  measured linker. A direct 20 ms `/bin/sleep` regression check reports about
  1.4 ms CPU and 1.5 MiB RSS rather than the old Python floor.
- Edited relinks set `BALD_CACHE=1`, but Bald interprets a nonzero value as a
  custom cache **path**, not a boolean. Every sample therefore shared a file
  literally named `1`. Incremental measurements now omit `BALD_CACHE`, using
  each output's isolated default cache; cold links alone set it to zero.
- The captured-application fix in round 289 removed Python but still measured
  compiler-driver setup. An untimed compiler probe now records the exact final
  linker argv and GCC LTO environment; timed samples execute that linker
  directly from a ready/go boundary. Post-parent descendants are drained
  outside the interval and before the next sample.
- Wild's default fork allowed PGO training commands and the final profile merge
  to race descendant/profile flushing. Training now uses `--no-fork`, as Bald's
  training already does. A content key covers Wild's tracked source, rustc,
  recipe, and every recursive common-corpus input, so an exact match is reused
  and a source or corpus change retrains rather than silently comparing a
  different stochastic artifact.
- Bald's internal stats began wall accounting at `main` entry but began CPU
  later, discarded pre-fork coordinator CPU after resetting `RUSAGE_SELF`, and
  ended route records before GCC plugin cleanup. Schema v7 includes the
  pre-fork coordinator, times terminal `lto-cleanup`, and states exact included
  and excluded wall/resource scopes. All packers and analyzers enforce it.
- The wall, CPU, PMU, concurrent, thread, legacy synthetic, captured, and Mach-O
  harnesses now share the same controlled environment and direct-exec boundary
  where applicable, use current PGO Wild by default, drain descendants between
  samples, and validate outputs. Concurrent makespan begins only after all
  children are ready; background compile throughput is counted over that exact
  window. A failed warm-up or timed output aborts before any standings table is
  printed. The Mach-O cold table also uses fresh outputs and interleaved arms.

The corrected canonical scorecard completed its entire fixed matrix. Default
policy wins 13/13 rows. Equal-workload `Wild/Bald` geomeans are **2.879x** on
the six trained workloads and **3.372x** on seven held-out workloads. The
weakest default row is held-out Rust release: 58.27 ms Bald versus 58.73 ms
Wild, `Wild/Bald=1.008`; its paired interval crosses parity, so this is not a
statistically resolved win. At four forced workers that same workload is also
effectively tied, 58.65 versus 58.66 ms (`Wild/Bald=1.000`). The corrected
edited relink is 8.22 versus 36.55 ms (`Wild/Bald=4.448`). Every output was
behaviorally executed. The run used Bald
`b73b25e527f0d9aaef1a2b79accef022ce5552f4fda9c0bcf066eea18ff47beb` with
profile `aece49bfe35879d6017fdff0d57276b2be583eb8d2b617def4f1c0e8611f2349`
and Wild `881122cdb628ccf86625151cead3fcca8bd2933efcf4f8dd3b363881f516ce7b`
with profile `9d20976bee1be608d7ec3d48a22365a253d871e94f6c792b98d45cf42d2cab04`.
The raw report is `/tmp/bald-scorecard.json`.

The corrected captured corpus has no missing-input shrinkage: all **126**
semantically comparable links completed five paired rounds; the same 12
`-rdynamic` cases remain excluded because Wild's output semantics are wrong.
Bald wins 126/126. `Bald/Wild` is **0.47574 geomean** and 0.46631 median—that
is 52.43% lower equal-workload latency. The closest rows are Doxygen 0.89327
(10.67% lower latency), cargo-udeps 0.85846, and btop 0.84206. The preceding
round-289 direct-compiler report was 0.49586 on the same 126 rows; removing the
remaining fixed driver term improves the measured ratio by 4.06%. Generic
captured outputs are still validated as successful nonempty ELF files rather
than executed with application-specific arguments, so canonical behavioral
claims remain confined to the fixed scorecard. The raw report is
`/tmp/bald-accounting-final-direct-linker-5.json`.

Accordingly, old captured-application absolute times and exact ratios, old
scorecard CPU/RSS columns, old edited-relink numbers, schema-v6 LTO totals, and
Wild profiles trained with the fork are superseded. The broad wall-latency
conclusion survives, but those measurements must not be mixed with schema-v7,
direct-linker, source/corpus-keyed results.

## Update - 2026-08-14 (round 289): repair captured-link and LTO resource accounting

Two independent accounting errors survived because both biased the story in
plausible directions.

First, `BALD_STATS` used `getrusage(RUSAGE_SELF)`. GCC LTO runs WPA and LTRANS
in descendants, so Doxygen's 11.5-second `lto` bucket printed `x0.02 cpus` and
only Bald's 18,110 minor faults. It was then incorrectly described as an
external, immutable GCC floor. The wall time was real, but the inference was
not: the linker chooses plugin resolutions, options, subprocess environment,
partitioning, and concurrency, and the last three linker-side routes already
changed that bucket materially.

Schema-v6 phase records now charge self plus reaped descendants to `cpu_ns`
and `minor_faults`, retain the descendant portions separately, and declare the
process-tree scope in the record. A direct Doxygen check reports 11,725.53 ms
at `x14.65 cpus`, of which `x14.61` is child work, plus 2,252,995 minor faults,
2,234,824 of them in descendants. Ordinary non-LTO phase records are unchanged
apart from the explicit schema.

Second, `bench-captured-apps.py` timed a fresh Python interpreter which then
execed the captured compiler. It now constructs the identical rewritten argv
before the clock and starts the recorded compiler directly. Thirty-one paired
nethogs links with unchanged PGO Wild and Bald binaries expose the size of the
mistake:

| launcher inside timed region | Wild ms | Bald ms | paired Bald/Wild |
|---|---:|---:|---:|
| Python replay + compiler driver | 62.31 | 50.92 | 0.79383 |
| compiler driver directly | 23.49 | 12.92 | 0.56111 |

The harness report is now schema v3 and records its exact scope, launcher,
CPU affinity, start/end load, warmed-by-probe page-cache condition, fresh
output/cache-off policy, environment scrub, LTO mode, and the important
limitation that generic captured outputs receive ELF validation rather than
behavioral execution. The fixed `bench-scorecard.py` was already direct-linker,
environment-scrubbed, cgroup-accounted, and execution-verified, so this launcher
bug does not affect its published standings.

The semantic audit also corrected the population denominator. The current
Wild exclusion is intentionally based on `-rdynamic` semantics, not a Redis
name. Twelve of 138 discovered links request executable exports that Wild
does not emit correctly: fastfetch, fio, htop, irssi, lighttpd, nmap, Redis,
sysbench, Valkey, wrk, xplr, and zsh. Therefore the earlier claim of 137
comparable links (only Redis excluded) is stale; the valid cross-linker
population has 126 rows. Reaggregating the old report on those same 126 gives
0.59708 geomean and 125 raw wins before correcting its launcher.

The corrected five-pair run with the final round-288 Bald and current PGO Wild
has 126/126 successful comparisons and 126 Bald wins. Bald/Wild is 0.49586
geomean (**50.41% faster**) and 0.49374 median. The closest row is cargo-udeps
at 0.83776 (**16.22% faster**), followed by git-branchless at 0.79602. The
change from the old 0.59708 same-set aggregate is not purely a harness effect:
that older report predates the recent GCC LTO routing, while the controlled
nethogs table above holds both linker binaries fixed. The canonical corrected
report is `/tmp/bald-accounting-full137-vs-wild-5.json` (the historical
filename says 137; the report itself correctly contains 126 comparisons and
12 exclusions).

The four comparable GCC auto-LTO applications were also rerun through the
corrected direct-compiler launcher for three pairs. Bald/Wild is 0.79980
geomean (**20.02% faster**), effectively identical to round 288's old-launcher
0.79978: btop 0.83964, ccache 0.75876, Doxygen 0.88908, and tmux 0.72243.
That is the expected control—20-40 ms of launcher overhead matters on nethogs,
not on 1.2-12.9-second LTO links. The report is
`/tmp/gcc-lto-accounting-corrected-vs-wild-3.json`.

The stats correction is dormant on an ordinary link. An exact PGO rebuild of
the preceding `6328489` commit was interleaved for 31 pairs against the
corrected build; all outputs executed successfully. The paired new/old ratios
were W6 1.001, W8 0.965, and W10 0.999. Treat that as performance-neutral:
there is no consistent normal-link regression, and the apparent W8 gain is
not attributed to accounting-only source changes. Baseline and corrected
binary SHA-256 values were `22ef38bc45d4` and `9e2b09f3b638` respectively.

An audit of the remaining replay-helper call sites found no second standings
bug. The prevalence and relocation tools use the helper to reproduce compiler
commands, but make routing decisions from Bald's in-process schema-v6 phase
records; their outer replay wall is either diagnostic metadata or ignored.
The fixed scorecard and the ordinary A/B, thread, CPU, and PMU harnesses launch
their measured linker directly. The CPU and PMU harnesses already use cgroups
and wait for descendants, which remains the authoritative way to include
forked work that outlives a linker's parent process.

## Update - 2026-08-14 (round 288): route large GCC LTO through transparent huge pages

The remaining Doxygen time is inside two dependent GCC stages invoked through
Bald's plugin orchestration rather than its ordinary ELF core. It is still
linker-controlled end-to-end work. `-ftime-report` puts whole-program analysis
at about 6.3 seconds,
followed by a 5.8-second LTRANS critical path. Monitoring the 128 streamed
partitions every 5 ms found that GCC emits them only from 5.85 to 6.19 seconds,
at the end of WPA, so producer/consumer overlap can recover at most a few
tenths. The critical partition is effectively one indivisible, Flex-generated
`scannerYYlex` function (168,369 bytes of machine code). Lowering GCC's maximum
partition weight from 1,000,000 through 64,000, raising the partition count to
320, changing streaming parallelism, changing LTO compression, reordering
LTRANS jobs, `-pipe`, tmpfs, affinity, and alternative partition algorithms
did not split or materially shorten it. Disabling its expensive RTL passes
would weaken the requested `-O3` output and was rejected.

The productive remaining dimension was the allocator inherited by GCC's
subprocesses. On Linux/glibc, `glibc.malloc.hugetlb=1` advises transparent huge
pages for malloc's large arenas; retaining allocations below 64 MiB in those
arenas avoids scattering compiler IR across ordinary mmap allocations. An
isolated phase run reduced WPA from about 6.29 to 5.96 seconds and the scanner
LTRANS from about 5.63 to 5.35 seconds. Kernel-wide `always` THP, larger heap
padding, larger tcaches, GCC garbage-collection thresholds, and direct hugetlb
mode added no repeatable benefit.

Bald now supplies
`glibc.malloc.hugetlb=1:glibc.malloc.mmap_threshold=67108864` only to GCC's
wrapper/compiler children when the existing automatic executable-LTO route
has at least 16 MiB of claimed IR. Bald itself was already running before the
tunables are installed. Smaller Ninja, iotop, and htop inputs remain on glibc's
defaults; explicit LTO routing remains untouched. An existing user
`hugetlb` or `mmap_threshold` setting wins, while unrelated `GLIBC_TUNABLES`
entries are preserved.

Five final prior-Bald/new-Bald pairs succeeded with unchanged Bald output
sizes. The new route wins all four eligible rows; htop is below the byte gate
and is neutral. The equal-workload geomean is 0.96998 (**3.00% faster**).
A separate seven-pair Doxygen confirmation is 12,143.04 versus 11,590.62 ms,
ratio 0.95623 (**4.38% faster**).

| application | prior Bald ms | new Bald ms | paired new/old |
|---|---:|---:|---:|
| btop | 1,750.73 | 1,663.78 | 0.94995 (**5.00% faster**) |
| ccache | 1,259.41 | 1,247.74 | 0.98346 (**1.65% faster**) |
| Doxygen | 12,129.37 | 11,544.13 | 0.95112 (**4.89% faster**) |
| tmux | 1,598.71 | 1,511.48 | 0.96461 (**3.54% faster**) |
| htop | 411.29 | 415.85 | 1.00177 (neutral, route excluded) |

Against current source-matched PGO Wild, all four semantically comparable
rows win. The longer five-pair run has a 0.79325 geomean (**20.68% faster**);
a three-pair confirmation after non-UTF-8 environment hardening measures the
exact final source at 0.79978 (**20.02% faster**). This meets the population
target, not the stronger claim that every member is 20% faster: final-source
btop leads by 15.56% and Doxygen by 10.87%. Htop remains excluded because Wild
omits its required executable dynamic exports.

| application | PGO Wild ms | PGO Bald ms | paired Bald/Wild |
|---|---:|---:|---:|
| tmux | 2,117.21 | 1,523.31 | 0.73302 (**26.70% faster**) |
| ccache | 1,660.08 | 1,231.07 | 0.74157 (**25.84% faster**) |
| btop | 1,963.23 | 1,651.28 | 0.84445 (**15.56% faster**) |
| Doxygen | 13,006.08 | 11,573.20 | 0.89132 (**10.87% faster**) |

Two source-matched PGO regenerations were rejected. Training with btop moved
unchanged tmux to 1.00733 and htop to 1.01699 versus the committed profile;
training with Doxygen still moved htop to 1.01182 over seven pairs. The
retained profile keeps htop neutral and every admitted allocator route faster;
its SHA-256 remains
`4ea282e33b1105e8977b18901692ed0cd0a1aefde2d9107cbf89318fb9a1c0ec`.
Final Bald SHA-256 is
`aeeef3580fabf516a5728615ecd9fe677b816d2fe4430d43ec09145adf972b44`.
The complete suite is green. Canonical raw reports are
`/tmp/gcc-lto-thp-ab-5-round288.json`,
`/tmp/doxygen-thp-production-ab-7-round288.json`, and
`/tmp/gcc-lto-thp-vs-wild-5-round288.json`; the exact-final-source
confirmation is `/tmp/gcc-lto-thp-finalsource-vs-wild-3-round288.json`.

## Update - 2026-08-14 (round 287): cap saturated GCC LTO backend concurrency

Doxygen's 12.9-second link is dominated by Bald-controlled GCC plugin work.
`BALD_STATS` attributes 12,905 ms of wall time to the GCC plugin/LTO backend
and only about 35 ms to Bald's parse, resolve, layout, and write phases
combined. Round 289 corrects the omitted descendant CPU/fault accounting and
the resulting false claim that this bucket was an immutable floor. The
preceding route
already gives this 168-unit, 145-MB IR set GCC's 128 balanced partitions;
raising the partition cap to 160-256 had not helped.

The missing decision was LTRANS concurrency. On this 48-core/96-thread host,
GCC `-flto=auto` lets 96 memory-heavy compiler processes compete at once. A
two-run sweep holding the 128-partition shape constant measured 12.993 seconds
at auto/96 workers, 13.088 at explicit 96, 12.988 at 80, 12.242 at 64,
12.175 at 48, and 12.081 at 32. A narrower sweep found a broad 32-48-worker
plateau: 16 workers took 16.716 seconds, 24 took 13.286, 28 took 12.387, and
32-48 ranged from 12.125 to 12.249. Partition counts from 80 through 160 were
effectively tied once concurrency was controlled. GCC's alternative
partitioners were decisively worse: `1to1` took 24.836 seconds and `max`
32.214, versus 12.147 for `balanced`. Pinning 48 jobs to CPUs 0-47 also lost
0.9%, so placement remains the Linux scheduler's decision.

Bald now caps the backend at 48 workers only when an automatic executable LTO
link has at least 128 claimed IR units, 128 MiB of claimed IR, and more than
48 available CPUs. It preserves the balanced partitioner and the existing
grain route. Explicit worker/partition choices, shared and relocatable links,
and every smaller auto-LTO shape are untouched. The thresholds are input
properties, not a Doxygen name check.

Seven production old/new pairs put Doxygen at 12,174.57 versus 12,952.37 ms,
a paired ratio of 0.93716 (**6.28% faster**), with byte-identical 30,008,320
byte Bald outputs. After source-matched PGO regeneration, five final pairs
against current PGO Wild put Bald at 12,163.97 versus 13,054.60 ms, ratio
0.93241: Bald is now **6.76% faster**, replacing round 286's 0.68% paired
loss. The Wild output is 30,041,047 bytes; both outputs run and report the
expected Doxygen revision.

The complete five-program GCC auto-LTO old/new audit succeeded. Only Doxygen
crosses the new route gate. A same-source nine-pair old/new-profile isolation
put ccache at 1.00236 and tmux at 0.97125, while 101-pair W10 runs in reversed
binary orientations bracketed the profile effect between 0.997 and 1.015.
The retained profile therefore restores coverage for the changed LTO
orchestration without a demonstrated neighboring regression. Final profile
SHA-256 is
`4ea282e33b1105e8977b18901692ed0cd0a1aefde2d9107cbf89318fb9a1c0ec`;
the final measured Bald is
`97de7bea01f7baba310874cd241dd2ba358bd5df2960b7fd624763afa9cfe105`.
The complete suite is green, including 187 ELF integration tests.
Raw reports are `/tmp/doxygen-lto-workers-broad-20260814.json`,
`/tmp/doxygen-lto-workers-narrow-20260814.json`,
`/tmp/doxygen-bald-auto-vs-capped48-valid-7-20260814.json`, and
`/tmp/doxygen-pgo-wild-vs-bald-finalprofile-5-20260814.json`.

## Update - 2026-08-14 (round 286): broaden GCC auto-LTO coverage and route by IR shape

Five self-contained GCC 13 `-flto=auto` application links now extend the
external captured corpus. They deliberately cover shapes absent from the
Ninja/iotop pair: a few very large template-heavy C++ units, archive-contained
mixed C/C++ IR, an export-dynamic C executable, a 156-unit debug build, and a
large generated C++ program whose IR is almost entirely inside archives.

| application | revision | direct files | direct bytes | GCC IR inputs | default/final partitions |
|---|---:|---:|---:|---:|---:|
| btop | `0f398abd64fe` | 14 | 22,253,392 | 14 | 28 / 46 |
| ccache | `aa5642289037` | 8 (five archives) | 22,267,112 | 81 | 26 / 72 |
| htop | `8da1d45fb5f8` | 87 | 2,411,216 | 87 | 6 / 33 |
| tmux | `851c5a933d48` | 156 | 65,473,856 | 156 | 25 / 128 |
| Doxygen | `5c84792736fb` | 11 (ten archives) | 145,108,448 | 168 | 128 / 128 |

The original fixed 2,000 minimum generalized strongly but over-partitioned
some C++ links: it created 124 btop and 128 ccache LTRANS jobs. A GCC-grain
sweep found that btop prefers 6,000 and ccache 4,000, while Ninja, iotop,
htop, tmux, and already-saturated Doxygen retain 2,000. Bald now selects those
three grains from the claimed IR byte/unit shape. In a same-PGO-binary
nine-pair isolation against an explicit old 2,000 control, final btop is
1,749.14 versus 1,901.49 ms (ratio 0.92584, **7.42% faster**) and ccache is
1,239.80 versus 1,324.32 ms (ratio 0.92986, **7.01% faster**). The preceding
fixed-grain change had already improved ccache 20.41%, htop 64.19%, and tmux
22.95% versus prior Bald; Doxygen was neutral because GCC already hit its
128-partition cap. Raising that cap to 160, 192, or 256 was 1-2% slower than
the 12.94-second 128-partition control.

The final five-pair PGO Wild comparison has four semantically comparable
rows, all successful:

| application | PGO Wild ms | PGO Bald ms | paired Bald/Wild |
|---|---:|---:|---:|
| tmux | 2,080.05 | 1,581.14 | 0.76228 (**23.77% faster**) |
| ccache | 1,658.14 | 1,289.82 | 0.78355 (**21.64% faster**) |
| btop | 1,950.79 | 1,757.72 | 0.89759 (**10.24% faster**) |
| Doxygen | 12,989.52 | 12,923.01 | 1.00679 (paired tie / 0.68% loss) |

The equal-workload geomean is 0.85714 (**14.29% faster**). Htop remains a
valid Bald-before/Bald-after routing workload but is excluded from Wild
standings: its `-rdynamic` link has 512 GNU-defined dynamic symbols and 509 in
Bald (GNU's three boundary symbols are the difference), while Wild emits only
five. The benchmark exclusion is consequently semantic for every
export-dynamic application rather than hard-coded to Redis.

The expanded boundary matrix also found and fixed two real partial-LTO gaps.
An all-LTO `-r` link now preserves GCC's slim IR for a later final link; a
mixed LTO/non-LTO `-r` link selects GCC's `nolto-rel` fallback so the final
plugin cannot claim the combined object and hide its regular definitions.
The integration test compiles, partial-links, final-links, and runs both
forms. Real btop replays also confirm that shared auto-LTO stays at GCC's
default grain, fixed-width LTO and explicit partition minimum/cap settings are
untouched, and the last effective `-flto=` option wins.

The complete suite is green (187 ELF integration tests). The canonical PGO
profile was regenerated after the object-parser change: 101 pairs put W10 at
1.004, 51 pairs put W6 at 0.999 and W8 at 1.000, while musl improves to 0.958.
The final Bald SHA-256 is
`f066a1b069d107902883dab6c0649759caa34d60c8bd8da0cc405e0329bae16e`;
the profile is
`3c650b962de357493fe3f70251d0e9377e8f144cd1c367e54daad42bc07d00a4`.
The 251-MiB corpus is
`/tmp/bald-gcc-auto-lto-expansion-20260814`; raw reports include
`/tmp/bald-gcc-auto-lto-survey-before-new.json`,
`/tmp/bald-gcc-auto-lto-sweeps/`, and
`/tmp/bald-gcc-auto-lto-final-vs-wild-5.json`.

## Update - 2026-08-14 (round 285): route GCC's automatic LTO into enough balanced partitions

Ninja's near-tie was not an ordinary linker bottleneck. `BALD_STATS` attributes
1,213 ms of its roughly 1,226-ms link to GCC's LTO plugin; Bald's own parse,
resolution, layout, and write work totals about 4 ms. Exec tracing showed that
Bald and Wild pass the same plugin options, both request `-fwpa=96`, and both
receive only six LTRANS jobs. Their six streamed LTO partitions are
byte-identical. Changing the nominal worker width above six is consequently
neutral: fixed widths 6, 8, 12, 16, and 32 all reproduce `-flto=auto`'s
roughly 1.24-second result, while widths 1, 2, and 4 are progressively slower.

The useful routing dimension is GCC's partition granularity. Its production
`balanced` partitioner defaults to a 10,000-estimated-instruction minimum,
which prevents a many-core host from seeing enough independent code-generation
jobs. Lowering that minimum retains balanced whole-program partitioning while
exposing the parallelism the user requested with `-flto=auto`. On Ninja the
sweep moved monotonically from 1,236 ms at 10,000 through 1,007 at 8,000,
882 at 5,000, and 713 at 4,000 to 512 ms at 2,000. A 1,000 minimum creates 60
partitions but is no faster. The discarded `-flto-partition=max` experiment
was 580 ms, slower than tuned balanced partitioning and documented by GCC as
an internal-testing mode.

Bald now applies `--param=lto-min-partition=2000` before GCC's plugin finishes
when all of the following input-derived boundaries hold: the command selected
`-flto=auto`, the host exposes at least 32 CPUs, GCC claimed at least eight IR
units totaling at least 256 KiB, the output is an executable, and the user did
not explicitly select a partition algorithm or minimum. Shared and relocatable
outputs, fixed-width LTO, small/low-parallelism links, and every explicit user
choice remain untouched. Ninja now produces 33 balanced LTRANS partitions.

Over 21 production PGO pairs, final Ninja is **513.92 ms versus 1,238.36 ms**
for the previous Bald, a **58.47% reduction** (ratio 0.41529). Against the
latest PGO Wild it is **520.88 versus 1,258.68 ms**, so Bald is **58.78%
faster** (ratio 0.41216). The independent iotop GCC-LTO capture improves
30.61% versus previous Bald (861.43 versus 1,240.39 ms) and is 31.49% faster
than Wild (867.58 versus 1,267.70 ms). A five-pair 138-program Bald/Bald audit
of the initially selected 1,000 minimum had no execution failures, improved
1.04% geomean overall, and left the 136 non-GCC-LTO rows at 0.99930 geomean;
the final 2,000 setting changes only the two eligible rows.

The 2,000 minimum is also the resource Pareto point. Seven-run descendant-aware
cgroup accounting on Ninja measured 497.50-ms wall, 6,047 ms total CPU, and
1,113 MiB aggregate peak RSS, versus 1,239.84 ms, 5,122 ms, and 426 MiB before.
Thus the 60% wall win costs 18% more total compiler CPU and higher transient
memory; the rejected 1,000 setting cost 7,512 ms CPU and 1,821 MiB without a
wall benefit. The exact final Ninja test binary passes all 425 upstream tests,
has the same dynamic symbol surface, and is indistinguishable on a generated
34-MiB, 1,500-target manifest (224.8 versus 223.2 ms). Its text grows by only
223 bytes and the ELF by 1,664 bytes.

The full Bald suite is green. The final PGO binary SHA-256 is
`6efa55bdabecd3446759957387094207383958350cb6b8b67c6f4ade4960feb7`;
the profile remains
`5d693485ca444c292ce66f50c27e323783584d0924c1380c7e0c4bb67da8c1ee`.
Raw reports are `/tmp/bald-ninja-lto-route2000-ab-21.json`,
`/tmp/bald-ninja-lto-route2000-vs-wild-21.json`,
`/tmp/bald-ninja-lto-min-partition-sweep.json`, and
`/tmp/bald-lto-route-corpus-ab-5.json`.

## Update - 2026-08-14 (round 284): add twelve native and Rust applications

The captured-application population now has twelve more independent projects,
split evenly between Rust and native C/C++ builds. Every final link is
preserved with its inputs rather than depending on compiler temporaries. The
new captures span fat-LTO Rust commands with only a few direct files, a
175-file conventional Rust link, small native dynamic links, a static-libcurl
archive link, and tmux's 156-object debug build:

| added application | revision | arguments | direct files | direct input bytes | full-run Bald/Wild |
|---|---:|---:|---:|---:|---:|
| bat | `b671e53c2cd0` | 32 | 3 | 23,656,750 | 0.60528 |
| bottom | `9272641d68a2` | 30 | 2 | 18,831,588 | 0.60097 |
| btop 1.4.4 | `0f398abd64fe` | 30 | 14 | 6,850,408 | 0.95948 |
| curl | `a3aaca10d9ac` | 56 | 45 | 2,301,006 | 0.81582 |
| delta | `95a0e224f55c` | 207 | 175 | 166,677,660 | 0.64170 |
| eza | `471bfbc7b03c` | 33 | 3 | 17,395,230 | 0.74840 |
| fd | `ee20f426ddf3` | 29 | 2 | 16,231,228 | 0.70260 |
| htop | `8da1d45fb5f8` | 119 | 87 | 4,261,768 | 0.88078 |
| jq | `4bb50d772bd3` | 17 | 3 | 2,977,096 | 0.77774 |
| just | `7c9dbbc3b5f4` | 32 | 3 | 19,937,122 | 0.64086 |
| Ninja | `b51a1e37c2fb` | 40 | 34 | 4,747,472 | 1.00031 |
| tmux | `851c5a933d48` | 189 | 156 | 63,855,512 | 0.61480 |

btop main required a newer C++ standard library than this host provides, so
the corpus uses the unmodified v1.4.4 release rather than patching the input
program. Ninja's Release configuration enables IPO; its roughly 1.25-second
row is intentionally an LTO-plugin workload rather than a four-megabyte
ordinary link.

The isolated new-population run has 12/12 valid links and 12 Bald wins, with a
0.72649 geomean (**27.35% faster**). The complete nine-pair run now has 137
comparable links, up from 125, with 137/137 successful. Redis is separately
reported as the one semantic exclusion. Bald wins 136 raw rows and its
Bald/Wild geomean is 0.60592 (**39.41% faster**, median 0.58215). Ninja's
1.00031 mixed-run result is a near-tie; a 101-pair isolated confirmation is
0.99048, a **0.95% Bald win**. Thus every new program has a confirmed Bald
win, although Ninja is a genuine narrow boundary rather than a 20% win.

The retained Bald PGO binary SHA-256 is
`4cde1d2aa2bef303c14d86396350d1f0dc585bc8dde9c1f2c336278f5f0f6c09`;
the PGO Wild binary is
`64185751f3070c1ec96ab6bdbc013d4d08db4893bbd0fc84f86b3bd995d5186b`.
The preserved captures total 342 MiB within the 2.6-GiB source-and-build root
at `/tmp/bald-corpus-expansion-20260814`. Raw reports are
`/tmp/bald-corpus-expansion-vs-wild-9.json`,
`/tmp/bald-ninja-vs-wild-101.json`, and
`/tmp/bald-expanded-137-vs-wild-9.json`.

## Update - 2026-08-14 (round 283): exclude semantically invalid Redis/Wild comparisons

Redis is no longer included in Bald-versus-Wild application-corpus standings.
Its captured link requests `-rdynamic`; Bald and GNU ld export 6,141 dynamic
definitions, while Wild exports only 446. The raw timings therefore compare
different work and must not affect wins, medians, or geomeans.

`scripts/bench-captured-apps.py` now recognizes the exact combination of a
Redis workload, an export-dynamic option, and a Wild arm. It excludes that row
before probing, prints the reason, and records it in the JSON `exclusions`
array and summary count. Redis remains in Bald-versus-Bald regressions, and
`--include-incomparable` retains an explicit diagnostic escape hatch.

Reaggregating the final round-282 report without its Redis row leaves 125
comparable links and 125 Bald wins. Bald/Wild is 0.59607 geomean (**40.39%
faster**) and 0.56552 median. This is a correction to the reported comparison,
not a linker performance change.

## Update - 2026-08-14 (round 282): keep tiny dynamic links off the full-machine pool

Nethogs' original capture was not a linker benchmark. Its final `g++` command
passed `main.cpp` alongside eight objects, so every arm spent roughly 300 ms
compiling the same source before invoking its selected linker. That produced a
misleading near-tie: unchanged Bald was 0.97941 against Wild over 31 pairs,
but most of the denominator was compiler work. The capture was rebuilt at the
same `459a786ca4c` revision with `main.cpp` compiled once and all nine objects
preserved. On that link-only capture, unchanged Bald is 0.86621 against the
latest PGO Wild over 51 pairs (**13.38% faster**).

The corrected capture exposed a real scheduling error. GCC's driver presents
14 concrete files totaling only 565,312 bytes, followed by nine `-l` entries.
The conservative pre-expansion estimate charges each unresolved library a
nominal 2 MiB, producing a fictitious 19,439,680-byte workload and selecting
the host's 24-worker ceiling. Expansion later reveals 1,088 units and 12.8 MiB
of archive contents, but no archive member is selected; the output is only
198,448 bytes. A controlled single-pool sweep measured 11.009 ms internal for
the automatic 24-worker route versus 7.147 ms at two and 7.555 ms at four.
End-to-end validation selected four: two workers are 0.85% slower over 151
pairs, while four has the safer boundary across the related native links.

The router now recognizes this class without a project exception. An eligible
command has at most 96 inputs, at least eight concrete files, at least four
ordinary dynamic-library references, and less than 4 MiB of completely priced
concrete input. It suppresses the nominal-byte two-stage route and uses the
existing four-worker small-link pool. Explicit worker controls remain
authoritative. A 31-pair audit of every matching application is 0.90992
geomean (**9.01% faster**) and wins all seven rows: memcached 0.87236, wrk
0.88311, OpenSSH 0.89199, lighttpd 0.90292, zsh 0.90334, nethogs 0.92190, and
iotop 0.99944. The complete 126-link Bald/Bald audit is 0.99460 geomean.

Against latest PGO Wild, final nethogs is 0.77605 over 101 isolated pairs
(**22.39% faster**; 45.44 versus 57.30 ms). Its noisier nine-round position
inside the complete corpus is 0.81107 (**18.89% faster**). The complete
corrected scorecard has 126/126 valid links, Bald wins 125, and Bald/Wild is
0.59869 geomean (**40.13% faster**, median 0.56661). Redis is again the only
raw loss, at 1.03509 under its unequal `-rdynamic` semantics.

`scripts/bench-captured-apps.py` now rejects compile-and-link commands that
name source files, resolves relative inputs against the captured working
directory when reporting their count and volume, and has focused tests for
both rules. The new self-contained link-only population is
`/tmp/bald-nethogs-linkonly-20260814`; without it the old twelve roots expose
125 valid links rather than silently retaining the compiler benchmark.
`scripts/test-all.sh` is green. The retained profile remains unchanged at
`5d693485ca444c292ce66f50c27e323783584d0924c1380c7e0c4bb67da8c1ee`;
the final PGO binary is
`4cde1d2aa2bef303c14d86396350d1f0dc585bc8dde9c1f2c336278f5f0f6c09`.
Raw reports are `/tmp/bald-nethogs-linkonly-vs-wild-51.json`,
`/tmp/bald-nethogs-final-ab-151.json`,
`/tmp/bald-small-dynamic-final-gate-ab-31.json`,
`/tmp/bald-small-dynamic-full126-ab-5.json`,
`/tmp/bald-nethogs-final-vs-wild-101.json`, and
`/tmp/bald-small-dynamic-vs-wild-full126-9.json`.

## Update - 2026-08-14 (round 281): refresh the PGO Wild baseline to upstream main

The Wild comparison binary was five commits behind upstream. Its checkout was
fast-forwarded from `5a9a8a1f242a49b695b5c7be09529a6cd46526d9` to
`c4e9aa44642661e09cf5d7b2e033272fdc471c5b`, the August 14 upstream `main`,
then rebuilt with `scripts/build-wild-pgo.sh`. This is a source-matched PGO
build trained on the same common full-link corpus as the prior canonical Wild
build. The new profile SHA-256 is
`9f27d600bcc01f8d7f16ee0ecbc7b783982dfb57ad5179997da5b74867e3e5cd`;
the new Wild binary SHA-256 is
`64185751f3070c1ec96ab6bdbc013d4d08db4893bbd0fc84f86b3bd995d5186b`.

A 15-pair old/new A/B over six representative captured links separates the
upstream update from Bald's changes. Comparing canonical scripted PGO builds,
new-Wild/old-Wild is 1.01364 geomean (**1.36% slower**) and 1.00797 median.
Nethogs (0.99331), memcached (0.99487), and iotop (1.00073) are effectively
flat; cargo-udeps is 1.01522, iperf3 is 1.01833, and repgrep is 1.06094. The
older full-corpus scorecard used a separate temporary fair-PGO binary rather
than the later repository-managed canonical build. On this same six-link
slice that fair build is 2.39% faster than the old canonical build, explaining
why a direct fair-old/new comparison reports a larger 4.11% change. Both old
artifacts are retained so the provenance difference remains measurable.

The definitive nine-pair comparison of unchanged Bald against the refreshed
Wild has 126/126 valid links. Bald wins 124 and its equal-workload Bald/Wild
geomean is 0.59866 (**40.13% faster**, median 0.56717). Against round 280's
0.60671, refreshing Wild improves the reported Bald/Wild ratio by 1.33% and
the stated lead by 0.80 percentage points. Nethogs is the new noise-floor raw
loss at 1.00214; iotop wins at 0.97606. Redis remains a nominal 1.04473 loss
under its already documented unequal `-rdynamic` semantics, where Wild omits
thousands of required exports.

No Bald source, binary, or PGO profile changed in this round. Raw reports are
`/tmp/wild-old-fair-vs-canonical-targeted-9.json`,
`/tmp/wild-old-vs-latest-canonical-targeted-15.json`, and
`/tmp/bald-vs-wild-latest-c4e9aa4-full126-9.json`.

## Update - 2026-08-14 (round 280): prefault compact archive and Rust outputs during the link

The 126-link expansion exposed a paging class that the giant-output route
could not select. Doxygen emits a 177-MiB executable from only 16 linker
inputs, so the old 200-input gate left every output page to fault during the
write phase. A forced, correctly sized 192-MiB reservation reduced its
internal write phase from 114.97 to 38.83 ms and the complete measured link
from 231.77 to 162.35 ms. Cppcheck and Aria2 have the same few-large-archives
shape; a second population consists of compact Rust debug links whose
GC-able rlibs produce 22-103 MiB outputs.

The early output-prepopulation router now recognizes those shapes without a
project-name exception:

- A GC-sections command with at most 176 inputs prices its direct inputs and
  routes at 64 MiB or more. Its reservation is one quarter of input plus 8 or
  16 MiB, rounded to 16-MiB buckets and bounded to 32-192 MiB.
- A non-GC command with at most 100 inputs stats only explicit `.a` files and
  routes when they total at least 192 MiB. Its reservation is one quarter of
  archive volume plus 48 MiB, bounded to 80-192 MiB.

The semantic and count gates matter. H2O carries 152 MiB of input but emits
only 15 MiB, so it is excluded before the archive scan. Kondo's 185 linker
inputs sit beyond the compact-GC cap; forced 32- and 48-MiB reservations did
not win there. This replaced an initial broad metadata sweep that improved
the targets but cost neighboring links 1-2%.

Against the exact pre-round Bald PGO binary, the final 15-row selected run is
0.79309 geomean (**20.7% faster**) and wins every row. The individual paired
ratios include Doxygen 0.70212, Cppcheck 0.73764, CycloneDX Cargo 0.74650,
cargo-aoc 0.76342, cargo-zigbuild 0.76935, cargo-rr 0.77027, McFly 0.78855,
and Cargo-deb 0.96666. The smallest admitted ripgrep-all helper independently
confirms at 0.93534 over 21 pairs.

The definitive nine-pair comparison against PGO Wild has 126/126 valid
links, Bald wins 125, and its equal-workload Bald/Wild geomean is 0.60671
(**39.3% faster**, median 0.57777). The previous round was 0.62872, so this
route improves the complete scorecard by **3.5%**. Redis remains the only raw
loss at 1.05015 under its already documented unequal `-rdynamic` semantics;
iotop (0.99168), nethogs (0.98210), iperf3 (0.91852), and memcached (0.99460)
all win in this run.

The corpus harness no longer counts an existing captured output path as a
direct input when the compiler command contains its `-o` argument; timings
were unaffected, but route provenance had overstated input bytes. A canonical
source-matched PGO retrain was tested and rejected: it moved the complete
126-link geomean by only -0.12%, made the median slightly worse, and
redistributed individual rows inconsistently. The retained profile remains
authoritative. `scripts/test-all.sh` is green. Final profile SHA-256 is
`5d693485ca444c292ce66f50c27e323783584d0924c1380c7e0c4bb67da8c1ee`;
the final PGO binary is
`8e2d6719330d0e6722684b30993a02084a47790da051421c0d2867843efabff3`.
Raw reports are `/tmp/bald-compact-shape-final2-ab-15.json`,
`/tmp/bald-compact-rga-open-final-ab-21.json`,
`/tmp/bald-compact-retrained-vs-retained-full126-5.json`, and
`/tmp/bald-compact-route-vs-wild-full126-9.json`.

## Update - 2026-08-14 (round 279): expand to 126 links and remove redundant LTO plugin probes

The application corpus now combines twelve captured populations and grows
from 54 to 126 executable links. Discovery now treats preserved captures as a
project's explicit manifest: once any sibling is preserved, stale ephemeral
siblings whose temporary inputs happen to remain on this host are not silently
rediscovered. Preserved final outputs also bypass the old 120-argument Rust
floor, which had incorrectly filtered small C/C++ links. A focused harness
test covers both cases. Valkey was rebuilt at the captured revision without
LTO and Irssi was rebuilt with its thin-archive members preserved; both now
replay with both linkers. The resulting scorecard has 126/126 successful links
and zero unavailable or excluded captures.

The two new difficult programs were GCC-LTO links. Expansion had already
classified every compiler-IR unit, but the LTO path nevertheless offered every
ordinary object and archive member to GCC's plugin. GCC serially inspected and
declined each one. Bald now offers only `RawInput::Lto` units while retaining
the regular units' symbol summaries for plugin resolution. Iotop's claim
subphase fell from 50-100 ms to 2-4 ms and its post-codegen input read from
20-40 ms to about 2 ms; Redis's claim subphase fell from 118-135 ms to
65-84 ms. The plugin also opens an exact existing backing file instead of
copying every claimed object into a memfd, and undefined IR references supplied
by a DSO are now reported as `LDPR_RESOLVED_DYN`.

Against the exact pre-round PGO binary, a 15-pair direct A/B is 0.91672 on
iotop (**8.3% faster**) and 0.97760 on Redis (**2.2% faster**). In the complete
Wild comparison, iotop moves from 1.07570 to 0.98822 (**8.1% incremental** and
now a 1.2% Bald win), while Redis moves from 1.08701 to 1.03742 (**4.6%
incremental**). The 126-link equal-workload geomean moves from 0.62998 to
0.62872, so Bald is **37.1% faster than PGO Wild overall**; the modest aggregate
movement is expected because only the two LTO-heavy rows pay most of this
cost. A quieter 21-pair frontier run has Bald/Wild ratios of 0.91387 on iperf3,
0.98231 on iotop, 0.99431 on nethogs, and 1.03621 on Redis. Redis is therefore
the sole repeatable raw loss in that isolated set.

Redis is not equal semantic work, however. Its command contains `-rdynamic`:
Bald and GNU ld both export 6,141 dynamic definitions, while Wild exports only
446, omitting thousands of definitions that the option requires. Wild's raw
lead is therefore measured and retained, but it is not a correctness-equivalent
result. Matching GNU ld's `LDPR_PREVAILING_DEF_IRONLY_EXP` plugin resolution
kept the correct ABI and was 1.386% slower over 21 pairs than Bald's existing
conservative resolution, so it was rejected. LTO worker-count sweeps were
neutral, and a canonical source-matched PGO retrain was 0.16% slower on iotop
and 0.32% slower on Redis, so the retained profile remains authoritative.

The investigation also fixed an LTO lifetime bug exposed by `-g -save-temps`:
GCC can emit a `.debug.temp.o` beside an extracted archive member, so Bald now
keeps the extraction directory alive until every generated object is mapped.
The archive-LTO integration test exercises that exact path. Unit, LTO,
integration and complete `scripts/test-all.sh` suites pass. Final PGO profile
SHA-256 is
`5d693485ca444c292ce66f50c27e323783584d0924c1380c7e0c4bb67da8c1ee`;
the exact PGO binary is
`8fff72a5ccdf8a923cc4363d0703ecd65c498897fdd17484fb20ba6803ae47fc`.
Raw reports are `/tmp/bald-expanded-126-final-20260814.json`,
`/tmp/bald-expanded-126-lto-final.json`,
`/tmp/bald-expanded-frontier-isolated-final.json`, and
`/tmp/bald-redis-final-vs-wild.json`.

## Update - 2026-08-14 (round 278): make cargo-udeps' output route proportional and release captured callers

The expanded corpus made cargo-udeps the only Bald loss against PGO Wild.
Its 395 direct inputs price at 652,960,098 bytes, but the first 64 contain
only 973,568 bytes: almost all useful input arrives through later Rust
archives. The generic output-prepopulation route therefore reserved and
faulted its 512-MiB minimum for an 80,984,392-byte (77.2-MiB) output. Those
faults completed before layout, leaving `ftruncate` to synchronously discard
435 MiB in the write phase; that shrink alone measured 55-64 ms.

A shape route now recognises moderate 300-499-input commands whose first 64
direct inputs total at most 1 MiB. It reserves one eighth of direct input
volume plus two aligned MiB, clamped to 80-128 MiB. Cargo-udeps selects 80
MiB, enough to hide all output faults with 2.8 MiB of headroom rather than
manufacturing hundreds of MiB of dirty tail. This is an input-derived rule,
not a project-name exception; no other prepopulation-eligible application in
the 54-link population has this sparse a front sample. A 101-pair foreground
comparison against the prior exact PGO build is 0.80360, a **19.6% core-link
improvement**.

The investigation also exposed a separate caller-visible scheduling bug.
Bald and Wild both fork and notify a parent when the output is complete, but
only Wild closed the teardown child's inherited stdout/stderr after notifying.
When Cargo or a benchmark captured diagnostics, it waited for EOF on Bald's
still-open pipes and thereby charged the supposedly hidden teardown. Bald now
flushes both streams before notification, then closes both descriptors in the
child. Default and `--no-fork` links produce byte-identical executables and
identical `-M` output; failing links still retain their complete diagnostic and
nonzero exit status. The isolated 151-pair captured-output A/B is 0.84706,
**15.3% faster**.

Together, the source-matched PGO build is 0.67675 against the pre-round Bald
default over 151 cargo-udeps pairs, a **32.3% improvement**. Against PGO Wild
with both linkers at their shipped default fork policy, cargo-udeps is 0.86569
over 151 pairs: Bald now wins its former worst case by **13.4%**. The corrected
nine-pair scorecard over all 54 captured executable links has zero unavailable
or invalid rows, Bald wins 54/54, and its equal-workload Bald/Wild geomean is
0.57664 (**42.3% faster**). Cargo-udeps remains the closest row.

This also corrects an earlier comparison error: the temporary Bald corpus
driver forced `--no-fork`, while the PGO Wild path was a direct symlink and
therefore retained Wild's default `--fork`. Matching both at `--no-fork`
makes Bald 12.8% faster on cargo-udeps, but default/default is the production
number reported above. Future application comparisons must match fork policy;
the repository's canonical scorecard already does so.

The rejected cargo-udeps candidates were useful boundaries: forcing one
post-expand worker pool lost 6-13%; four lazy-definition shards reversed from
-1.3% to +2.1% in confirmation; six prepopulation workers lost 1.4%;
`MADV_POPULATE_WRITE` prepopulation lost 3.8%; skipping output
`MADV_DONTNEED`, alternative streaming chunks and write-pool widths were
neutral or slower. Zellij's incomplete external build/capture was removed and
`cargo clean` recovered 1.7 GiB; the source checkout remains available.

`route-production-sweep.py` now accepts both `extraction` and `expanded` as
valid schema-5 refinement phases, matching current route records. The complete
release workspace suite and `scripts/test-all.sh` pass. Final PGO profile
SHA-256 is
`5d693485ca444c292ce66f50c27e323783584d0924c1380c7e0c4bb67da8c1ee`;
the exact PGO binary is
`3146025502514d57a1f0d4ae70e338fa6fabf8c1d3b9ed98e322ce4987763c6a`.
Raw reports are
`/tmp/bald-cargo-udeps-current-vs-prior-nofork-101.json`,
`/tmp/bald-cargo-udeps-close-pipes-ab-151.json`,
`/tmp/bald-cargo-udeps-current-vs-prior-default-151.json`,
`/tmp/bald-cargo-udeps-retrained-default-vs-wild-151.json`, and
`/tmp/bald-final-pgo-default-vs-wild-full-corpus-9.json`.

## Update - 2026-08-13 (round 277): expand the captured-application corpus

The captured-application scorecard is no longer limited to one population
root. `scripts/bench-captured-apps.py` now accepts repeated `--capture-root`
arguments, assigns a stable project ID by removing the population-order prefix,
and deterministically de-duplicates repeated project/binary pairs. A preserved,
self-contained capture wins over an ephemeral record, followed by the newest
record and then the larger command. Reports retain each workload's source root
and capture path as provenance. A focused regression test covers stable naming,
cross-root selection, and the root-order tie-break; it is part of
`scripts/test-all.sh`.

Combining the three existing populations yielded 46 executable links. Two
secondary ripgrep-all outputs, `rga-fzf` and `rga-preproc`, initially failed
because the earlier job preserved only the primary `rga` link; both records
still named rustc temporary `symbols.o` files. Rebuilding that package with all
three substantial executables selected for preservation repaired the captures.
This is now a hard corpus failure rather than a silent exclusion: all 46 links
must probe successfully with both linkers.

Rust 1.97.1 also unlocked eight projects or executable links that the Rust 1.94
capture pass had not preserved. They were captured at these revisions:

| added application | revision | arguments | direct input bytes | wide Bald/Wild |
|---|---|---:|---:|---:|
| Kondo | `1d351ca80b3d` | 198 | 102,750,140 | 0.69276 |
| cargo-dist | `25b2af882b16` | 543 | 870,585,004 | 0.69585 |
| cargo-udeps | `f9d686686ae8` | 437 | 652,960,098 | 1.21039 |
| cargo-auditable | `a7bce5d96622` | 221 | 87,706,536 | 0.69338 |
| cargo-modules | `35ef777e2492` | 314 | 2,046,459,158 | 0.81722 |
| Gitoxide (`gix`) | `dbd162d38833` | 281 | 1,214,724,976 | 0.72376 |
| Ruff | `18bb80d07b71` | 362 | 1,787,220,268 | 0.73812 |
| UV | `62538397e59a` | 554 | 3,732,261,556 | 0.71203 |

Zellij was not counted: its native binary embeds twelve separately built WASI
plugins, and a plain native Cargo build correctly failed when those artifacts
were absent. The corpus does not substitute placeholders for that production
build prerequisite.

The resulting population contains **54 executable links from 50 projects**, up
from 22 links from 20 projects in the original application scorecard. A
nine-pair randomized sweep completed with **54/54 successful**, zero unavailable
captures, and Bald ahead on 53/54. Its equal-workload Bald/Wild geomean is
0.70435 (**29.6% faster**) and median is 0.69307 (**30.7% faster**). The sweep
used the retained Bald PGO binary
`66dae26f0cd01e66f7f364fbf9d39ab53892bc79f7df3c786d81c2a53eb5fcbc`
and the fair PGO Wild binary
`6d89c6088416fd42e1ba8cac727e6abf47cd8741b19c9b031d0313e639a35127`.

The wide run's apparent closest win, Mise at 0.96714, became 0.86561 in a
31-pair isolated confirmation. Repaired `rga-fzf` likewise confirmed at
0.63955. The new cargo-udeps row is different: its wide 1.21039 loss reproduced
at **1.29911** over 31 isolated pairs (Wild 215.63 ms, Bald 281.87 ms). The
wider corpus therefore found a real input-dependent performance gap instead of
merely increasing the confidence of the existing scorecard.

Raw reports are
`/tmp/bald-expanded-54-vs-pgo-wild-20260813.json` and
`/tmp/bald-expanded-closest-confirm-vs-pgo-wild-20260813.json`; the new
self-contained population occupies 7.5 GiB at
`/tmp/bald-routing-expanded-current-2026-08-13`.

## Update - 2026-08-13 (round 276): the post-routing cold-link wall

The round-275 routing policy already wins every canonical cold-link row and
every deliberately oversubscribed representative row by more than 20% over
PGO Wild. A final profile-driven search tested the most plausible ways to
move the floor again. None survived cold wall-time validation, so this round
deliberately retains round 275's source and PGO profile byte for byte.

The late-pool lifecycle is locally optimal. Five direct paired experiments
over the affected captured applications all lost against the established
4-worker expansion, pre-created 8-worker pool, and conditional fresh
16-worker refinement:

| alternative | candidate/control geomean | result |
|---|---:|---|
| create the post-expand pool only after expansion | 1.03250 | 3.25% slower |
| pre-create the possible 16-worker destination | 1.02755 | 2.76% slower |
| omit the destination pool's broadcast prime | 1.00133 | neutral/slower |
| leak the unused 8-worker pool instead of joining it | 1.01247 | 1.25% slower |
| leak the 4-worker bootstrap pool instead of joining it | 1.01018 | 1.02% slower |

The cost is interference, not pool construction: keeping extra idle workers
alive makes useful work slower, while omitting the broadcast is neutral. A
per-section relocation route was also rejected. Applying merge-first only to
non-allocated sections was flat across nine moderate applications (1.00015
geomean) and only 0.22% faster across three large applications; narrowing it
to `.debug_info` raised plain W10 instructions by 0.67%. The existing
whole-link `many_merge_frags` specialization remains better.

Three algorithmic/layout candidates then passed byte-identity checks but
failed the target metric:

- Restricting legacy `.gnu.lto_` and `.zdebug_` name probes to non-allocated
  `SHT_PROGBITS` sections cut plain one-worker instructions by 0.98-2.13% on
  W1/W5/W6/W8. It nevertheless made the complete 22-application cold corpus
  0.65-0.72% slower under the old profile, a fresh source-matched profile,
  and a 4:1 old/fresh blend. The fresh profile reduced the deterministic gate
  by 1.0-2.1%, confirming that the wall loss was layout/front-end behaviour,
  not hidden extra work.
- An AVX2 section clone fused each pair of 16-byte NUL probes into one
  32-byte probe. Plain W10 fell 508.97M -> 502.24M instructions, but the route
  disturbed smaller fallback code and an 8:1 established/surgical profile
  blend still raised W1/W5/W10 by 0.49/0.86/0.23%. Fifteen cold pairs over
  Rainfrog, sccache, Mise, cargo-deb and Helix lost by 0.56% geomean; Mise was
  0.99% slower.
- Splitting the shard-sorted fragment record from 20 packed bytes into a
  naturally aligned 16-byte hot record plus a four-byte input-offset side
  table preserved output bytes but raised W10 instructions by 0.11%. The same
  five-application, fifteen-pair cold check lost by 1.10% geomean, including
  Mise +1.99% and cargo-deb +3.89%. The extra indirection costs more than the
  smaller sequential/scattered footprint saves.

The full 22-application parser comparisons completed with zero unavailable or
invalid captures; the earlier missing-temporary-input corpus problem remains
fixed. The rejected profile hashes and raw JSON reports are session artifacts,
not production inputs. The retained profile remains
`415b5c5ea8a86d1857c3d32791353ad98d90ea53b5f79ba023110dc7a90cc5bd` and
the exact PGO binary remains
`66dae26f0cd01e66f7f364fbf9d39ab53892bc79f7df3c786d81c2a53eb5fcbc`.

## Update - 2026-08-13 (round 275): bound oversized explicit pools by link shape

The remaining weak Wild comparisons were not missing parallelism. They were
paying for far too much of it. At an explicitly requested 96 workers, the
301-input C++ release link spent 20.6 ms expanding inputs, versus 1.8 ms at
four workers, while the complete link only needed about 6 ms after expansion
at a sensible width. The Rust release link showed the complementary problem:
with expansion fixed at eight workers, its complete post-expand sweep measured
23.14 ms at 12 workers and 38.79 ms at 96. Starting or scheduling 96 workers
was more expensive than the useful work in both cases.

Explicit ELF widths above 64 now take a shape-routed path for commands with at
least 64 inputs. Below 512 inputs the requested width is capped at 12 for the
link's later phases; expansion uses eight workers below 300 inputs, four for
byte-light 300-511-input commands, and 12 for byte-large commands in that
band. At 512 inputs and above, later phases retain the requested width while
expansion stays bounded by the established 8/24-worker density route. Widths
of 64 or less are untouched: a W10 control at 48 workers regressed when this
policy was forced, so the measured oversubscription boundary is not
interpolated downward.

The lower band is admitted by command fan-in rather than the direct-byte
estimate. That estimate substantially underprices archives: cargo-deb,
pay-respects and wasm-pack present only 2-9 MiB before expansion but become
94-308 MiB of archive members. All three preferred the 8 -> 12 route by
17-28% in the independent captured corpus. When bootstrap and post widths are
both 12, the executor is now retained rather than dropped and rebuilt. A
direct 31-pair comparison of that lifecycle change improves W10 by 4.89%
(candidate/baseline 0.9511, 95% interval 0.9171-0.9768); Rust release is flat
at 0.9986 and the distinct C++ 4 -> 12 route is unchanged within noise.

The exact final PGO binary against the same PGO Wild binary at 96 workers is:

| workload | Bald | PGO Wild | Wild/Bald speedup |
|---|---:|---:|---:|
| W8 GC | 53.84 ms | 78.55 ms | **1.459x** |
| W10 Rust debug | 44.69 ms | 95.87 ms | **2.145x** |
| Rust release | 28.71 ms | 57.95 ms | **2.018x** |
| C++ release | 13.00 ms | 42.73 ms | **3.287x** |
| archive 100% | 18.20 ms | 30.31 ms | **1.666x** |

The equal-workload geomean is **2.031x**. Thus even the weakest deliberately
oversubscribed point beats PGO Wild by 31.4%; the original 20% target is clear
on every representative scaling workload.

The complete default-policy scorecard also wins all 13 cold-link rows. Its
smallest win is W6 at **2.068x**; W10 is 39.44 versus 92.84 ms (**2.354x**),
the trained equal-workload geomean is **3.058x**, and the held-out geomean is
**3.842x**. Those are fresh outputs with Bald's cache disabled and both
linkers' descendants charged through cgroups.

The independent application corpus is complete: all 22 logical executable
captures probe and replay successfully, including both Pueue and both
Termusic binaries. Against the pre-routing PGO binary, the pre-lifecycle exact
build improved 21/22 seven-pair rows with a **0.81670 candidate/baseline
geomean (18.33% faster)** and 0.80309 median; the lone Termusic tail became a
1.47% win over 31 pairs. The final retained-pool source/profile pair is flat
against that build across the same 22 applications (1.00287 geomean, 1.00070
median), while retaining the isolated W10 win. At normal automatic widths the
new explicit-width route is inactive; the 22-app audit is correspondingly
flat (1.00290 geomean, 1.00134 median), and extending the six largest tails
puts their geomean at 0.99553.

PGO training now invokes Bald with `--no-fork`. Otherwise its asynchronous
profile/cache child can outlive one corpus pass, recreate a directory being
cleaned for the next pass, and race the final raw-profile merge. Three
source-matched foreground passes were merged at one part against four parts
of the proven round-274 profile; broader 22-app A/B rejected both 8:1 and
16:1 alternatives. The one-worker deterministic gate passes all seven rows:
W1 -1.43%, W5 +0.05%, W6 +0.26%, W8 +0.48%, W10 -0.03%, musl -0.06%, and
W6 null -1.08%, all below the +1.50% limit.

Final profile SHA-256 is
`415b5c5ea8a86d1857c3d32791353ad98d90ea53b5f79ba023110dc7a90cc5bd`;
the exact PGO binary is
`66dae26f0cd01e66f7f364fbf9d39ab53892bc79f7df3c786d81c2a53eb5fcbc`.

## Update - 2026-08-13 (round 274): keep speculative output paging off moderate Rust links

The canonical Rust-debug link was the only default-policy scorecard loss: the
round-273 PGO binary took 300.25 ms while PGO Wild took 100.09 ms. Matching
both linkers at 1, 4 and 96 workers did not remove the loss. Phase statistics
instead found only 1.44 busy cores during a 183-ms expansion and roughly 585
MiB peak RSS for a 49-MiB output. The early layout prepopulation route was
faulting its minimum 512-MiB reservation during archive expansion. Its
runtime-tail gate was valid for giant compiler-driver links, but did not bound
total input volume: this command had 321 inputs, a qualifying 136-MiB tail,
and only 160 MiB of direct input.

Prepopulation now also requires at least 192 MiB of priced total input. This
is deliberately below the smallest measured beneficiary: after excluding the
old captured output that the corpus inventory had mistaken for an input,
cargo-insta prices at 219 MiB. Route traces confirm cargo-insta remains
`prepared=true`, while W10 becomes `prepared=false`. Unit tests pin both sides
of the 192-MiB boundary and preserve the cheap tail-first rejection order.

A 31-pair, same-session comparison against the exact round-273 PGO binary
shows the isolated effect:

| W10 cold link | median | candidate / comparison |
|---|---:|---:|
| round 273 | 271.64 ms | - |
| round 274 | **38.84 ms** | **0.144** |
| PGO Wild | 95.84 ms | round 274 / Wild **0.414** |

Thus the routing correction makes W10 about **85.6% faster than round 273**
and **59.0% faster than PGO Wild** in the direct paired run. It does not
reduce deterministic linker work: the one-worker callgrind gate changes W10
by -0.03%. The win is avoiding 512 MiB of input-independent speculative page
faults on a moderate output.

The source-matched PGO boundary audit, 41 pairs each, was neutral-to-better:
cargo-insta 0.98352, pay-respects 0.98969, cargo-deb 0.99436 and
cargo-zigbuild 1.00759 (candidate/baseline; geomean 0.99375). A nine-pair
sweep over every usable captured application completed all 22 links with no
exclusions or invalid outputs: 17/22 improved, geomean 0.98845, median
0.98591, and the range was 0.94562-1.02301. This also catches a subtle corpus
accounting trap: a capture's original output can still exist, but it is not a
replay input and must not be included when reasoning about the linker's route.

The complete canonical scorecard was then rerun with both linkers trained on
the same corpus. Every default-policy cold link beats Wild by far more than
20%; the smallest win is W6 at 1.992x. W10 is 40.95 versus 95.44 ms
(**2.331x**), the trained equal-workload geomean is **2.934x**, and the
held-out geomean is **3.796x**. The deliberately oversubscribed 96-thread C++
scaling point remains only a 1.076x win (CI includes parity); it is not the
automatic policy. All other matched scaling rows win by 1.304-1.706x.

The scorecard tooling was repaired along the way. Wild's current capture
scripts emit `exec "${L[@]}"` rather than the older
`exec $LINKER_WRAPPER "$L"`; `bench_rwargs.py` accepts and tests both forms.
The scorecard now validates every held-out capture before spending a minute
building PGO Wild, so a missing or malformed capture fails early and
explicitly rather than producing an incomplete comparison.

The same-run instruction gate passes all seven rows (largest increase: W1
+1.31%, below the +1.50% limit). `test-all.sh --full` passes the complete
release suite, 50/50 ELF differential sweep, all eight fuzzers, incremental
soak, self-host byte identity and executable corpus checks; unavailable
platform-only PE/Mach-O and SQLite stages remain loudly reported. Final
profile SHA-256 is
`31c1e25b3c3c67ab4eba7671f1702c926b58c52236f8ff588401d9ce0567b5e4`;
the exact PGO binary is
`d943688935e34d029dac25da84b725c18e9d2ae3cd5188771c5efbfc4887688e`.

## Update - 2026-08-13 (round 273): refine hidden archive fan-out after expansion

The moderate Rust route was still based only on command-line files and their
sampled size. That can price a command at 11-23 MiB before opening it even
though its rlibs expand into 1100-1800 object-like units and 124-394 MiB. A
blanket wider pool is not the answer: 11-pair 16-worker/automatic sweeps over
35 complete captured applications ranged from an 8.7% loss to a 17.5% win
and were flat overall (automatic/16 geomean 1.0031). The pooled corpus is fully
usable; all 35 final application captures linked, with no missing temporary
`symbols.o` exclusions.

Automatic 4 -> 8 moderate byte-light links now retain a cheap late refinement.
After archive expansion, Bald replaces the speculative eight-worker pool with
a fresh 16-worker pool only when there are at least 1024 expanded units and
either:

- at least 336 command inputs and 64 MiB expanded object-like bytes, or
- at least 256 MiB expanded object-like bytes regardless of command count.

The second arm catches byte-dense archive expansion without widening Gping's
smaller 186-MiB shape. Hosts with fewer than 16 available workers and every
other established route are unchanged. Workload records expose the discarded
eight-worker pool as `intermediate_workers` and record the `expanded`
refinement phase.

The input-volume observation has no second `RawInput` pass. Ordinary archive
bytes are accumulated in the required serial header-chain walk, stored once
on the per-command expansion group, and reduced once per command input while
the groups are flattened. This matters: an initial serial flat-vector scan
made the deliberately restrained Gping row 2.9% slower; the source-matched
final form is flat there and removes the instruction overhead on small gates.

Two separate 41-pair cold A/B populations compare the final source-matched PGO
binary with round 272. Ratios below one mean the new binary wins:

| captured application | refined? | candidate/baseline | improvement |
|---|---:|---:|---:|
| RustScan | yes | 0.90351 | **9.65%** |
| Silicon | yes | 0.93205 | **6.80%** |
| Git-cliff | yes | 0.93257 | **6.74%** |
| Dust | yes | 0.93701 | **6.30%** |
| Macchina | yes | 0.95380 | **4.62%** |
| cargo-public-api | yes | 0.95893 | **4.11%** |
| cargo-audit | yes | 0.97196 | **2.80%** |
| Diskonaut | yes | 0.96648 | **3.35%** |
| Starship | yes | 0.99321 | 0.68% |
| XSV | no | 0.98680 | 1.32% |
| Gping | no | 1.00234 | -0.23% |
| Hyperfine | no | 1.00208 | -0.21% |
| Zoxide | no | 1.00879 | -0.88% |
| stress-ng | no | 1.01787 | -1.79% |

The five newly discovered refined shapes have a 0.94368 geomean (**5.63%**
faster); the four older refined shapes have a 0.95709 geomean (**4.29%**
faster). The small non-refined wall deltas change sign across repeated 41/61
pair runs and are not present in deterministic work counts. Across all 14
rows, including those controls, the geomean is 0.96853 (**3.15%** faster).

Rejected alternatives were: global 20-worker routing (large wins and losses),
an expanded-unit-count-only rule (false positives on XSV/stress-ng), a
post-extraction relocation-count route (about 1% slower because the decision
arrives after modern extraction already overlaps downstream preparation), and
several debug-relocation lookup/radix variants whose plain-build promise did
not survive PGO.

The final one-worker same-run instruction gate is:

| workload | round 272 | round 273 | delta |
|---|---:|---:|---:|
| W1 | 35,858,629 | 35,846,825 | -0.03% |
| W5 | 43,707,390 | 43,669,817 | -0.08% |
| W6 | 356,952,013 | 358,494,719 | +0.43% |
| W8 | 415,194,780 | 415,074,762 | -0.02% |
| W10 | 505,311,324 | 494,991,364 | **-2.04%** |
| musl | 4,514,823 | 4,483,584 | -0.69% |
| W6 null | 1,697,613 | 1,698,497 | +0.05% |

The complete release workspace test suite passes in a separate target tree.
Final profile SHA-256 is
`4f808f7b53d4d309885a1d0df3a19dc520d1d7635c8edc9c29f04c0aa354ab43`;
the exact PGO binary is
`49cc194ca6ab877d39cde682446b8a64fd123d8b18f4ba6d2218434ceb654a0f`.

## Update - 2026-08-13 (round 272): finish absolute-64 debug relocations before generic dispatch

The next structural experiment tried to remove random symbol/FragMap reads
from output writing by pretranslating merge relocations into a compact patch
stream. A census showed why the narrow all-merge version could not matter:
Rainfrog has 24,106,162 eligible merge-32 relocations, but only 2,598 of them
are in sections containing nothing else. The useful population is mixed into
`.debug_info`. A bitmap plus four-byte translated values covered those mixed
sections byte-identically, but a 31-pair same-binary run (the other arm set
only `BALD_MERGE32_PLANS=0`) made the plan **0.57% slower**. It still reads the
Rela stream during output and performs every fragment translation earlier, so
the extra scan, allocation, write and read outweigh the locality change. The
entire plan and its instrumentation were removed.

That census exposed work which really could be deleted. The dominant
`.debug_info` relocation populations are:

| application | merge `R_X86_64_32` | ordinary `R_X86_64_32` | merge `R_X86_64_64` | ordinary `R_X86_64_64` |
|---|---:|---:|---:|---:|
| Rainfrog | 24,102,297 | 15,130,076 | 98,555 | 7,622,767 |
| sccache | 6,494,292 | 217,850 | 0 | 591,964 |
| Mise | 4,051,265 | 158,710 | 0 | 2,060,042 |
| cargo-deb | 259,830 | 24,083 | 0 | 145,265 |

The merge-heavy x86 loop already terminates merge `R_X86_64_32` immediately.
It now also terminates **every `R_X86_64_64`** after symbol/fragment
resolution: the result needs no range check and no place address, so computing
`P`, running the widened width dispatch and entering the generic relocation
match were unused work. Extending the shortcut to ordinary 32-bit relocations
was measured separately and rejected: it raised plain W10 instructions by
1.28M relative to the 64-only form. The retained 64-bit form is byte-identical
and reduces matched plain one-worker W10 from 516,189,977 to 510,316,524
instructions (**-1.14%**).

Changing the relocation function invalidates its LLVM counter hash. The final
profile therefore replaces only that one record with source-matched training;
every unchanged record remains from round 271. The exact one-worker PGO gate
against the retained binary is:

| workload | round 271 | round 272 | delta |
|---|---:|---:|---:|
| W1 | 35,844,472 | 35,858,103 | +0.03% |
| W5 | 43,710,837 | 43,704,210 | -0.01% |
| W6 | 357,305,549 | 356,951,968 | -0.09% |
| W8 | 415,517,406 | 415,166,463 | -0.08% |
| W10 | 522,805,570 | 505,301,908 | **-3.34%** |
| musl | 4,514,216 | 4,515,799 | +0.03% |
| W6 null | 1,697,993 | 1,698,782 | +0.04% |

Thirty-one cold pairs on the four profiling applications put
candidate/baseline at cargo-deb 1.0064, sccache 1.0029, Rainfrog 0.9987 and
Mise **0.9847** (equal-program geomean 0.9981). The two sub-percent losses are
below the host's wall floor; importantly, the closest Wild row improves:
Mise's Bald/Wild ratio moves from 0.79349 to approximately **0.7813**, a 21.9%
lead. A seven-pair 22-application audit is neutral overall (candidate/baseline
geomean 1.0003, median 0.9982; 12 wins / 10 losses), so there is no corpus-wide
shift hiding behind the targeted result.

The release test set passes: 14 binary unit tests, 20 AArch64 tests, 186 ELF
integration tests, 106 Mach-O tests, 12 PE tests, 10 RISC-V tests and the
output-apply invariant test. Final profile SHA-256 is
`3de97b7a7d44bdd3b6c072dfc5fbd85476ac92058fa4bef06cef2a8f5c66bef8`;
the exact PGO binary is
`095e300ab44c7596172c4d5b957b4012e3bf658a4ac1d5bb7c7deb2e4bbe8599`.

## Update - 2026-08-13 (round 271): confirm the 20% floor; reject larger merge lookup state

The 22-application sweep in round 269 was intentionally long enough to create
filesystem writeback pressure. It established coverage, but its four nominally
closest rows were not reliable estimates of isolated cold-link latency. The
unchanged round-270 PGO binary was therefore compared directly with the same
PGO Wild build in separate 31-pair runs, with alternating arm order, fresh
outputs, `BALD_CACHE=0`, and ELF validation on every sample:

| captured application | Bald/Wild | Bald lead |
|---|---:|---:|
| Rainfrog | 0.74388 | **25.6%** |
| Mise | 0.79349 | **20.7%** |
| cargo-geiger | 0.71045 | **29.0%** |
| cargo-deb | 0.68606 | **31.4%** |

Those were every row below a 20% Bald lead in the complete sweep; its other 18
applications already cleared the target. The corpus-wide conclusion is thus
22/22 wins, with every apparent sub-20% row clearing 20% when isolated. This
does not replace the full sweep: the sweep supplies population coverage and
the confirmations quantify its writeback-sensitive tail.

The follow-up also tested whether Rainfrog's merge-heavy write path still had
a structural shortcut. None survived end-to-end measurement:

- A compact loop for uniform `R_X86_64_32` merge relocation jobs removed
  5.61% of one-worker W10 instructions. With the broad source-matched profile,
  however, 31 cold pairs regressed Rainfrog 1.75% and sccache 0.73%. An
  application-heavy profile reversed those two and cargo-deb, but regressed
  Mise 1.56%; a 4:1 broad/application profile blend regressed three of four.
- A 64-byte fragment-start bitmap replaced the average three-entry dependent
  `FragMap` walk with one popcount. It removed 3.88% of W10 instructions, but
  its larger random-read footprint regressed all four cold targets: cargo-deb
  0.28%, Rainfrog 1.09%, Mise 2.22%, and sccache 2.62%.
- Post-scan exact whole-section aliasing found 5,041 Rainfrog and 7,853 Mise
  aliases, but they represented only 0.3 MB in either program versus 948 MB
  and 340 MB of merge input. The thousands of hits were tiny metadata
  sections, not a useful fraction of the debug-string work.
- A two-way per-job merge-offset memo, a lock-free cross-job memo, and a
  paired fragment scan all changed sign or regressed on source-matched
  repetition. The 32-entry direct memo and compact 64-byte radix remain the
  cache-capacity minimum.

The apparent contradiction between fewer instructions and slower links is a
hardware result, not measurement ambiguity. A Rainfrog counter run retired
18.7 billion instructions at only 0.33 IPC with 166 million cache misses; the
write phase is dominated by parallel copy, relocation lookup and output-page
traffic. Enlarging its lookup state makes that latency problem worse. All
experimental source and profile changes were reverted. The retained binary is
still SHA-256
`6518d589f97c9faf4346fde24a18c7f60261be8eb6b187fb06ed4fe51397dc2a`
with profile
`4471ca804781a3800e714ab00a7bdd4d19e1e361f6feaaf30a17dbd9b26b2058`.

## Update - 2026-08-13 (round 270): route giant merge equality to an equal-first SIMD loop

Hardware-cycle profiles of the closest captured applications split the
remaining time differently. Mise spreads its cost across parse, resolve, GC,
layout and write, while Rainfrog spends most of write in merge relocations and
most of merge layout in string hashing/deduplication. In Rainfrog's dedup
table, instrumentation counted **8,663,550 byte comparisons; 8,663,220
(99.996%) were genuinely equal**, covering 780 MB at an average 90.1 bytes.
The general slice-equality path dispatches to libc `memcmp`, whose unequal and
three-way-ordering machinery is unnecessary for that overwhelmingly-equal
shape.

The new route activates only for an x86-64, duplicate-heavy population with at
least 8 Mi fragments. It retains the existing PGO-trained dedup loop everywhere
else. The giant clone compares two unaligned SSE2 lanes per iteration, ORs the
differences, and tests them together; short fragments still use slice equality.
The route is based on the already-computed fragment population and unique-heavy
classification, not an application name. Rainfrog has 10,080,512 representative
fragments; the next three profiling targets have 2.97M, 2.18M and 0.19M.

Nine paired phase-stat runs put Rainfrog's prescan dedup median at **84.71 ->
69.17 ms (-18.3%)**. The end-to-end effect is smaller because this overlaps
other work: 31 isolated cold pairs gave candidate/baseline **0.99513**, and a
final exact-build 17-pair confirmation gave **0.98980**. A seven-pair
22-application sweep gave **0.99808 geomean / 0.99682 median** with all 22
captures replayable. The full sweep is chiefly a regression audit—the route
selects only Rainfrog—and agrees with the named subphase rather than turning
ambient row noise into claims.

The one-worker deterministic gate on trained/small workloads is also clean:
W1 +0.097% instructions, W5 +0.080%, W6 -0.017%, W8 -0.019%, W10 +0.020%,
and musl +0.026% (inside its measured +0.067% floor). Rainfrog output is
byte-identical between the exact baseline and final candidate.

Several related experiments were rejected:

- A 64-entry relocation merge-offset memo recovered 2.2-5.7% more lookups than
  32 entries, but its small end-to-end wins changed sign on repetition; 256
  entries had a 1.0041 four-target geomean. The effect is below the wall floor.
- A 32-byte fragment radix window made Rainfrog 1.5% slower. Packing
  `MergeFrag` from 16 to 12 bytes was neutral (four-target geomean 0.99998),
  and a separate compact input-offset scan lost 1.1-3.6% on all four targets.
- AVX2 equality was 1.46% slower on Rainfrog despite halving vector width
  iterations; extending SSE equality below 32 bytes was 0.45% slower. Both
  were reverted. The narrow route keeps only the measured SSE2 long-string
  case.

## Update - 2026-08-12 (round 269): repair the corpus and route output paging by runtime tail

Round 268's two unavailable applications were a capture bug, not a reason to
shrink the scorecard. `BALD_CAPTURE_PRESERVE` accepted only one glob, so the
multi-binary Pueue and Termusic builds preserved their client links but left
the server links pointing at rustc's deleted temporary `symbols.o`. The
compiler wrapper now accepts path-separator-delimited globs and matches either
the full output path or its basename. New self-contained captures of `pueued`
and `termusic_server` both replay with zero missing inputs. Discovery groups
Cargo's changing 16-hex metadata suffixes into one logical executable and
prefers a self-contained capture. An unavailable probe now makes the driver
fail instead of silently reducing the reported population. The repaired corpus
is **22/22 replayable applications** across 20 projects.

The expanded corpus also exposed an input-dependent paging mistake. Early
output faulting was gated by at least 550 inputs and the first 64 inputs'
volume. Medium Rust applications put their large runtime and standard-library
archives at the command tail, so that gate missed links where faulting could
overlap layout work. The replacement first requires 200 inputs and at least
128 MiB in the last 96. Only a positive tail gate prices the remaining inputs
and feeds the existing output-extent predictor. Against the old automatic
route (forced early paging off), nine alternating pairs improved every newly
routed application:

| captured application | new route / old route | route speedup |
|---|---:|---:|
| cargo-geiger | 0.76965 | **23.0%** |
| Helix | 0.80949 | **19.1%** |
| Pueue daemon | 0.82109 | **17.9%** |
| csvlens | 0.82762 | **17.2%** |
| wasm-pack | 0.83356 | **16.6%** |
| Pueue client | 0.84326 | **15.7%** |
| taskwarrior-tui | 0.84392 | **15.6%** |
| Jujutsu | 0.86566 | **13.4%** |
| wiki-tui | 0.89229 | **10.8%** |
| sccache | 0.89522 | **10.5%** |
| cargo-insta | 0.93149 | **6.9%** |

The equal-program route geomean is 0.84738, a **15.3%** improvement, with
11/11 wins. Small-output links such as pay-respects and cargo-deb fail the tail
gate; forcing paging on them was neutral or slower. This is routing rather
than a change to link semantics.

The final repaired-corpus comparison uses nine alternating cold pairs per
application, fresh outputs, `BALD_CACHE=0`, PGO builds of both linkers, ELF
validation, and the retained canonical Bald PGO profile. Bald wins every row:

| captured application | Bald/Wild | Bald lead |
|---|---:|---:|
| McFly | 0.65977 | **34.0%** |
| csvlens | 0.77596 | **22.4%** |
| Rainfrog | 0.88415 | **11.6%** |
| sccache | 0.77910 | **22.1%** |
| Mise | 0.87784 | **12.2%** |
| Jujutsu | 0.76697 | **23.3%** |
| Pueue client | 0.62747 | **37.3%** |
| Pueue daemon | 0.65528 | **34.5%** |
| pay-respects | 0.61592 | **38.4%** |
| Navi | 0.68379 | **31.6%** |
| wiki-tui | 0.67017 | **33.0%** |
| taskwarrior-tui | 0.60826 | **39.2%** |
| Spotify Player | 0.76993 | **23.0%** |
| ncspot | 0.76489 | **23.5%** |
| Termusic server | 0.75526 | **24.5%** |
| Termusic client | 0.71704 | **28.3%** |
| cargo-geiger | 0.82833 | **17.2%** |
| cargo-insta | 0.66271 | **33.7%** |
| cargo-deb | 0.86003 | **14.0%** |
| cargo-zigbuild | 0.69994 | **30.0%** |
| wasm-pack | 0.64393 | **35.6%** |
| Helix | 0.75802 | **24.2%** |

The equal-program geomean is 0.72562 (**27.4% faster**) and the median is
0.73615 (**26.4% faster**), with Bald ahead on **22/22** applications. The
sustained sweep remains writeback-sensitive; the paired ordering is the claim,
not cross-round absolute latency.

Regenerating PGO during validation exposed a second stale-corpus failure: W10's
response file survived a Rust update while its hashed sysroot archives did not.
`bench-setup.sh` now validates every absolute W10 input and automatically
recaptures a stale response file. The repaired retrain completed, but a direct
seven-pair, 22-application profile A/B was neutral (new/retained geomean
1.00154) and redistributed performance substantially, so the established
profile remains the shipping choice.

The exact pre-change-binary one-worker instruction gate is green: W1 +0.03%,
W5 +0.01%, W6 +0.00%, W8 +0.00%, W10 +0.13%, musl +0.01%, and W6 null
-0.01%, all well inside the +1.5% limit. The release workspace suite and the
available execute-what-you-link corpus checks pass.

## Update - 2026-08-12 (round 268): widen the captured-application scorecard

The four giant applications in rounds 266-267 were useful for developing the
output-writing route, but they were not a representative claim about the
application corpus. A new `scripts/bench-captured-apps.py` driver discovers
the substantial final executable links in a compiler-capture population and
runs the whole replayable set. It probes both linkers, randomizes application
order per round, alternates arm order within each pair, uses a fresh output
with `BALD_CACHE=0`, validates every result as ELF, and records all raw samples
as JSON. `--project` provides an exact, repeatable subset for confirmation
runs without changing any other method.

Discovery found 22 candidate executable links across 20 captured projects.
Both linkers rejected `pueued` and `termusic_server` because their captures
refer to rustc temporary `symbols.o` files that no longer exist; excluding
those incomplete captures leaves 20 replayable application links. The broad
run used nine alternating pairs per application. Its four closest or visibly
noisy rows were then rerun alone with 25 or 31 pairs. The wide-sweep column is
left intact rather than silently replacing its outlier; a Bald/Wild ratio
below one means Bald wins:

| captured application | wide Bald/Wild | wide Bald lead | isolated confirmation |
|---|---:|---:|---:|
| McFly | 0.70098 | **29.9%** | — |
| csvlens | 0.93215 | **6.8%** | 0.81606 (25 pairs) |
| Rainfrog | 0.88216 | **11.8%** | — |
| sccache | 0.90331 | **9.7%** | — |
| Mise | 0.91416 | **8.6%** | — |
| Jujutsu | 0.91872 | **8.1%** | 0.75862 (25 pairs) |
| Pueue | 0.73283 | **26.7%** | — |
| pay-respects | 0.62532 | **37.5%** | — |
| Navi | 0.67520 | **32.5%** | — |
| wiki-tui | 0.75462 | **24.5%** | — |
| taskwarrior-tui | 0.69590 | **30.4%** | — |
| Spotify Player | 0.76793 | **23.2%** | — |
| ncspot | 0.76099 | **23.9%** | — |
| Termusic | 0.70650 | **29.4%** | — |
| cargo-geiger | 1.01137 | -1.1% | **0.90626 (31 pairs)** |
| cargo-insta | 0.66918 | **33.1%** | — |
| cargo-deb | 0.81904 | **18.1%** | — |
| cargo-zigbuild | 0.70662 | **29.3%** | — |
| wasm-pack | 0.74306 | **25.7%** | — |
| Helix | 0.95586 | **4.4%** | 0.84567 (31 pairs) |

The single broad sweep puts Bald ahead on 19/20 applications, with an
equal-program geomean ratio of 0.78630 (**21.4% faster**) and median ratio of
0.75780 (**24.2% faster**). Cargo-geiger was the one apparent loss; its
isolated 31-pair confirmation instead puts Bald ahead by **9.4%**, so every
one of the 20 complete applications has a confirmed Bald win.

The sustained wide sweep generated enough large output to create filesystem
writeback pressure, so it is a coverage audit, not a source of absolute
latencies comparable to the quiet isolated runs in round 267. The movement in
the four isolated confirmations quantifies that noise instead of hiding it.

## Update - 2026-08-12 (round 267): overlap giant-output copy and merge writing

Round 266 removed the page-fault contention that had made overlapping output
writers neutral or slower. The post-route traces then exposed a 38-62 ms
deduplicated-SHF_MERGE writer serialized after ordinary copy on Spotify,
ncspot, and Mise; Rainfrog's ordinary copy remained much longer, but still
left merge writing on its critical path.

Fresh links whose early prepared mapping covers an output of at least 256 MiB
now run ordinary copy/relocation and retained merge-stream writing together.
The writers are disjoint: fresh ordinary jobs exclude `MERGE_SEC`, while every
retained stream targets a merge output section. Reused outputs deliberately
keep the old ordering because their inline gap clearing may cover ranges that
merge fragments later fill. The largest retained streams are also divided
into stealable 4,096-write pieces; 2,048 was neutral against that choice and
8,192 regressed Mise by 3.3%.

Against round 266, alternating fresh-output pairs measured Spotify 0.96383
(-3.6%), ncspot 0.97711 (-2.3%), and Mise 0.99095 (-0.9%). A same-binary
Rainfrog on/off run isolated the new scheduling from PGO layout and measured
0.98071 (-1.9%, 21 pairs). All outputs succeeded. The source-matched PGO
comparison still clears the 20% target on every giant application:

| captured executable | Wild PGO median ms | Bald PGO median ms | paired Bald/Wild | Bald lead |
|---|---:|---:|---:|---:|
| Spotify Player | 432.109 | **262.617** | **0.60314** | **39.7%** |
| ncspot | 427.820 | **258.801** | **0.57882** | **42.1%** |
| Mise | 752.083 | **522.570** | **0.69892** | **30.1%** |
| Rainfrog | 1,163.598 | **811.723** | **0.70069** | **29.9%** |

Those comparisons use 15 pairs per application and validate all 120 outputs.
The canonical PGO corpus, not the held-out applications, trained both linkers.
After retraining Bald for the changed write control flow, the same-run
one-worker gate against round 266 is green: W1 -0.19%, W5 +0.66%, W6 +0.16%,
W8 +0.28%, W10 +0.46%, musl +0.48%, and W6 null +0.05%.

Three measured dead ends define the next wall. Reducing final
`MADV_DONTNEED` concurrency from 16 workers to eight was neutral and four was
2.5% slower on Mise. Splitting Rainfrog's 71 MiB DuckDB member by section made
that member 14 ms faster but the full write 19 ms slower from bandwidth
contention (wall +0.9%). Only 2-5% of the 0.9-2.1 million retained merge runs
are adjacent in both source and output, so coalescing cannot remove enough
copies. A Rainfrog profile attributes only 5.5% of user cycles to raw memcpy;
relocation application and merge scan/dedup/comparison dominate instead.

The release workspace suite and execute-what-you-link corpus check pass. The
regenerated PGO profile SHA-256 is
`62c2901afdfb0a2060843e9b2ebc39f4d0b9c6658fb4527416619e0673917a07`;
the shipping binary SHA-256 is
`0c800c5e8256690d3e1db897fbca941889d89a4ef1af6072ec040468ccc06c91`.

## Update - 2026-08-12 (round 266): route output paging by input pressure

Round 265 deliberately enabled early output faulting only for Mise. The larger
captured corpus showed that this left the same serialized fresh-mmap cost in
four other giant Rust links. Of 1,235 successful routing records, 18 links emit
at least 128 MiB, but the old 900-input/96-MiB-prefix gate selected only Mise.
The broader cheap gate (at least 550 inputs and 24 MiB among the first 64)
selects exactly Rainfrog, Mise, Spotify Player, ncspot, and Termusic in that
corpus.

The route now also chooses how much output to prepare. Only the five gated
links price their remaining direct inputs. Their outputs are 27-34% of that
volume, so three-eighths plus 32 MiB of headroom, rounded to 256 MiB buckets,
selects 512 MiB for Spotify/ncspot/Termusic, 1 GiB for Mise, and 1.75 GiB for
archive-heavy Rainfrog. Estimates are clamped to 512 MiB-2 GiB. The whole-list
estimate avoids both a workload-name table and a fitted positional sample;
against fixed optimal extents its paired ratios are 1.006 on Mise and 0.996 on
Rainfrog, inside 0.6% in opposite directions.

The paging and scheduling variants say extent coverage, not more workers, is
the useful decision. Covering Rainfrog's full output improved its route by
5-7% over a 1 GiB estimate; 16 direct-fault workers were neutral against eight
(reversed paired ratio 0.997). Disabling the later `MADV_POPULATE_WRITE`
fallback was neutral on Rainfrog and about 1% slower on Spotify, so it remains
as insurance for underestimated tails. The early prepared extent is already
fully fallocated; exact-size output no longer repeats that filesystem
allocation. `strace` verifies one reservation followed only by the final
truncate when the estimate covers the output.

The final source-matched PGO comparisons use alternating fresh-output pairs,
`BALD_CACHE=0`, and check every result. A Bald/Wild ratio below one is a Bald
win:

| captured executable | Wild PGO median ms | Bald PGO median ms | paired Bald/Wild | Bald lead |
|---|---:|---:|---:|---:|
| Spotify Player | 431.939 | **271.478** | **0.61142** | **38.9%** |
| ncspot | 428.880 | **266.619** | **0.61551** | **38.4%** |
| Rainfrog | 1,141.918 | **814.873** | **0.69819** | **30.2%** |
| Mise | 759.099 | **545.085** | **0.71930** | **28.1%** |

Spotify and ncspot use 21 pairs, Rainfrog 15, and Mise 31; all 88 pairs (176
measured links) succeeded. The nearest excluded shapes remain neutral: Cargo
Seek at 499 inputs measured 0.999 automatic/disabled with the arms reversed,
and Helix's 371 MiB output at 442 inputs measured 1.002.

The same-run one-worker gate against round 265 passes all seven rows: W1
-0.51%, W5 +0.25%, W6 -0.08%, W8 -0.68%, W10 -0.26%, musl -0.49%, and W6
null -0.39%. The release workspace suite passes. Mise and Rainfrog outputs are
byte-identical to round 265; an existing Spotify output relinks identically;
post-route undefined-symbol failure removes the exact early-created inode; the
transitive mold and scaled C++ ICF corpus checks pass. The regenerated
source-matched PGO profile SHA-256 is
`a132ee70159005aca5d5b8995a2141eda3fc5ed46dcd2155ff35d700c76cfcfe`;
the shipping binary SHA-256 is
`ce2cbb4b28cb422e7b25aea1541a6fb7e922723d31605fe7f0eeff6984d5c8ad`.

## Update - 2026-08-12 (round 265): hide giant-output faults behind the link

Mise's 806 MB fresh output exposed a structural cost that the older 20-90 MB
corpus did not: a shared writable mapping gets no useful fault-around, so the
parallel output workers repeatedly entered the kernel to allocate a page and
install a writable PTE. `MADV_POPULATE_WRITE` after layout helped, but still
raced the writers. Starting it before input expansion and retaining the same
file and mapping through `write` moved that work under expand, extraction,
resolution, GC, and layout. Eight sequential populate workers put Bald 17.3%
ahead of source-matched PGO Wild, but did not reach the round's 20% target.

The remaining kernel primitive mattered. Eight workers directly store the
existing zero byte once per host page in 2 MiB sequentially assigned ranges.
On the fresh, fully reserved inode this does not change the file contents, but
it installs exactly the writable PTEs later writers need. It beat
`MADV_POPULATE_WRITE` by 9.2% in a 15-pair run and by 12.0% with the arms
reversed over 31 pairs. Striped ranges lost 13%, 8 MiB advisory batches lost
4.5%, and 1 MiB batches and 16 workers were neutral; locality and contiguous
extent allocation, rather than more concurrency, are the constraint.

The production path is deliberately narrow and failure-safe:

- Linux only, non-relocatable links only;
- at least 900 command-line inputs and 96 MiB in the first 64 inputs (the
  captured Mise link has 1,100 inputs and about 110 MiB in that prefix; every
  other captured application misses at least one threshold);
- an existing output keeps the established reuse path;
- a fresh output uses `create_new`, reserves the full 1 GiB estimate with
  `fallocate`, and falls back to the ordinary late open if create, reserve, or
  mmap fails;
- error unwinding removes the early output only if the path still names the
  exact device/inode this link created;
- the same file and mapping are handed into the writer, truncated to the exact
  805,978,528-byte layout, and never remapped when the estimate is sufficient.

The final source-matched PGO comparison used 41 alternating fresh-output pairs
with cache reuse disabled and every output checked:

| linker | median | paired Bald/Wild ratio |
|---|---:|---:|
| Wild PGO | 767.507 ms | |
| Bald PGO | **521.258 ms** | **0.68459** |

Thus Bald is **32.1% faster than Wild** on the directly comparable Mise cold
link, beyond the requested 20% margin. Against round 264 Bald itself, the new
pipeline's 31-pair ratio was 0.72998 before retraining. Refreshing the stale
W10 capture for the current Rust toolchain and retraining the unchanged common
corpus removed all PGO control-flow mismatch warnings and improved the new
Mise path another 2.1% (paired ratio 0.97898). The committed profile SHA-256 is
`1763828d5dda5d6ed6e21e67b5bf1a878156dc9f443883177e555d2eeaaf1ad4`.

The refreshed profile stayed neutral or improved across 31-pair checks of the
established corpus: W1 0.984, W5 1.000, W6 0.997, W8 0.971, W10 0.996, and
musl 1.003. The same-run one-worker gate against round 264 also passed all
seven rows (`-0.84%` to `+0.18%` instructions). Held-out captured applications
that do not cross the automatic gate were neutral or faster: Rainfrog 0.994
and Spotify 0.976 after retraining; the earlier source A/B also put McFly at
1.008 and ncspot at 0.979. The workspace suite, output-reuse check,
byte-identity oracle, failed-link cleanup check, and available corpus check all
pass.

## Update - 2026-08-12 (round 264): relax legacy Rust GOT references

Mise's remaining output cost came from LLVM-generated x86-64 Rust objects that
use plain `R_X86_64_GOTPCREL`, rather than the newer GOTPCRELX relocation, for
local indirect calls and address loads. Bald consequently allocated and filled
a GOT slot and dynamic relocation even after resolution had proved that the
definition was concrete and non-preemptible.

Plain GOTPCREL can also describe arbitrary data, so this is not treated as an
unconditional assembler promise. The scan and apply passes now perform the
same conservative classification: the relocation must be in an executable
input section, carry the standard `-4` addend, match the complete RIP-relative
`call *` or REX.W `mov` instruction form, and target a concrete
non-preemptible definition. Imports, preemptible symbols, undefined weak
symbols, other opcodes, and non-executable sections retain real GOT slots.
Integration tests cover the relaxed call/load, undefined-weak fallback, and a
data relocation deliberately preceded by call-like bytes.

On Mise this removes roughly 306k address GOT entries. Relative dynamic
relocations fall from 567,757 to 261,471, and the output shrinks from
815,780,256 to 805,978,528 bytes. A same-run one-worker instruction gate
against round 263 records the intended large Rust effect without a displaced
regression:

| workload | instruction change |
|---|---:|
| W1 | +0.38% |
| W5 | +1.08% |
| W6 | +0.88% |
| W8 | +0.14% |
| W10 | **-3.78%** |
| musl | +0.36% |
| W6 null | +0.22% |

Alternating fresh-output pairs with the final retrained binary against round
263's source-matched PGO build improved every captured Rust executable: Xplr
0.965, Yazi 0.915, Trunk 0.937, Sniffnet 0.979, and Mise 0.978
candidate/control. The first four use 12 pairs and Mise uses 16; all links
succeeded. The matching PGO-vs-PGO Bald/Wild ratios were 0.696, 0.841, 0.860,
0.820, and 0.928. Because Mise was previously inside order-dependent noise, two
additional 31-pair runs reversed the arms: Bald was 3.6% faster with Wild
first and 5.2% faster with Bald first. Mise therefore moves from near parity
to a reproducible Bald win on this host.

The remaining giant-output experiments did not survive A/B measurement.
Per-shard merge staging regressed about 1%; overlapping the ordinary and merge
writers was neutral to slower; synchronous `MADV_POPULATE_WRITE` regressed
about 56%; output-order job sorting was direction-sensitive; compacting
`LazySym` regressed about 1%; and discarding output chunks as build-ID hashing
finished regressed about 1.5%. All are reverted. The full release workspace
suite and routing checks pass, and the deterministic instruction gate is
green. The source-matched PGO profile SHA-256 is
`7575700ac24197fbf538b606942d954091334198c57c3c187f5e6ea8fd180061`; the
shipping Bald binary SHA-256 is
`deedbe04a2fcb288cbd7e9f0cbac12b7b001de3605d9acc6209dc90aa4edbda2`.

## Update - 2026-08-12 (round 263): overlap GC preparation with extraction

Mise's cold link was dominated by work that was individually parallel but
scheduled in consecutive phases. On wide GC links, per-file GC analysis now
runs as each archive member is parsed, while the extraction fixpoint still has
idle workers. Eager objects use the same pipeline beside archive selection.
The post-extraction precompute then moves those per-file results into final live
file order instead of rescanning relocations. An eight-worker gate preserves
the existing one-worker and narrow-link path.

The pipeline exposed a second cost in its handoff and unwind processing. FDE
metadata is now stored per file, so pipeline assembly moves vectors rather than
copying and rebasing a flat stream. Large per-file FDE lists split into
4096-entry Rayon groups. Armed FDEs use a compact descriptor plus one flat LSDA
array per group instead of giving every LSDA-bearing FDE its own `Vec`; Mise has
892,822 FDEs and the old representation made 210,998 tiny allocations. GC
precompute/assembly fell from about 58 ms to about 3 ms, and FDE arming from
about 30 ms to 6-8 ms.

Three independent giant-output costs were also removed:

- Fresh Linux outputs of at least 128 MiB reserve their extent before mmap
  writers fault pages, avoiding ext4 delayed-allocation lock contention.
- Large SHF_MERGE dedup records its unique fragments in final output order;
  output streams roughly 100 groups instead of revisiting about 2.95 million
  hash-scattered fragment records.
- Non-whole Rust rlibs skip the conventional metadata-only `lib.rmeta` member.
  Mise contains 795 such members with 568 MB of payload. `BALD_SCAN_RMETA=1`
  retains the diagnostic old path.

Against the round-262 source-matched PGO binary, 31 alternating fresh-output
Mise pairs measured 802.35 -> 721.19 ms, with a candidate/control paired ratio
of 0.900 (**10.0% lower wall time**). The initial Wild comparison used 61
alternating cold pairs, fresh outputs, `BALD_CACHE=0`, and the same captured
compiler invocation in both arms:

| linker | median ms | paired Bald/Wild ratio |
|---|---:|---:|
| Wild | 756.33 | |
| Bald | **742.80** | **0.976** |

That table compares PGO Bald to an ordinary release Wild build. It remains
useful as a shipping-build measurement, but it is not an equal-optimisation
comparison. Training Wild on the same six common full-link workloads improved
its Mise paired time by 1.18%. Repeated 101-pair, reversed-arm comparisons of
the two PGO builds put Bald/Wild between 1.000 and 1.020 as the session and
fresh Wild profile changed: **Mise is near parity, with a slight but noisy Wild
edge**. The earlier claim that Bald wins Mise therefore does not survive the
fair PGO comparison.

The compact FDE representation also improved held-out Rust links versus the
otherwise-identical vector-FDE build over 21 pairs: Xplr 0.991x, Yazi 0.951x,
Trunk 0.959x, and Sniffnet 0.978x candidate/control. Mise and Xplr outputs are
byte-identical to the round-262 control and execute successfully.

The PGO-vs-PGO enlarged-corpus standings use 61 alternating pairs per row. A
Bald/Wild ratio below one is a Bald win:

| captured executable | Wild PGO median ms | Bald PGO median ms | paired Bald/Wild |
|---|---:|---:|---:|
| Xplr | 272.57 | **192.94** | **0.707** |
| Yazi | 289.82 | **262.62** | **0.906** |
| Trunk | 537.29 | **470.74** | **0.878** |
| Sniffnet | 619.82 | **508.69** | **0.816** |
| Mise | **about 725-738** | about 737-740 | 1.000-1.020 |

Wild PGO also improved all six common training rows by roughly 2-5% versus
release Wild. Even so, PGO Bald won every one of the 12 available canonical
trained/held-out scorecard rows. `scripts/bench-scorecard.py` now builds Wild
with same-corpus PGO and records its profile hash, so future competitive runs
cannot silently return to the asymmetric comparison. Wild has no incremental
link mode, so its profile deliberately omits Bald's tiny incremental ladder.

Rejected experiments include compacting the global-symbol metadata (0.44%
slower) and staging every lazy archive symbol into sharded buckets (2.54%
slower); both are fully reverted. The full workspace suite passes. The final
same-run one-worker instruction gate ranges from -0.27% to +0.44% across
W1/W5/W6/W8/W10/musl/W6-null, inside the +1.5% limit. The source-matched PGO
profile SHA-256 is
`96edee9d7c2544387b3f806568c0bfc460a8177d1c0b9051fa4e8a80e3ec38a4`; the
shipping Bald binary SHA-256 is
`dfc6cfd0f29877ec9365d901dd381d6e90317a1cc193a4f1c31575911ffc485a`.

## Update - 2026-08-12 (round 262): build huge export tables in parallel

Round 261 removed Xplr's second dynamic-name hash walk, but its approximately
158k `-rdynamic` exports still made three large serial structures before output.
The export-visibility scan is now parallel once the resolved-global table has
at least 4096 entries, with indexed collection preserving deterministic dynsym
order. Huge dynamic tables then compute exact string offsets, fill `.dynstr`,
and calculate both ELF hashes in parallel. Their global-to-dynsym lookup is a
dense vector instead of a second six-figure hash table. Ordinary dynamic links
retain the sparse map and serial string path, avoiding dispatch and dense-table
costs at small sizes.

Mise exposed a different SHF_MERGE shape: 71% of its representative fragments
are distinct and their names average more than 110 bytes, while the previously
tuned debug corpora are only 20-30% distinct with shorter fragments. Large
merge sets whose representative bytes average at least 96 bytes now reserve
75% of their final dictionaries; the established 30% policy remains in place
for duplicate-heavy sets. This prevents a costly grow-and-rehash pass without
returning to the old worst-case reservation for every fragment.

An 11-pair fresh-output replay against the round 261 PGO binary measured Xplr
at 272.62 -> 213.00 ms, with a paired candidate/control ratio of 0.788
(**1.270x speedup**). Mise was unresolved: its arm medians were 883.85 ->
876.59 ms, but its paired candidate/control ratio was 1.012. The reservation
removes measured hash-table work but is below this host's end-to-end noise.

The final nine-pair cold standings use fresh outputs, `BALD_CACHE=0`, the
production automatic route, and the same compiler-driver capture in each arm.
A Wild/Bald ratio above one is a Bald win:

| captured executable | Bald median ms | Wild median ms | Wild/Bald paired ratio |
|---|---:|---:|---:|
| Xplr | 209.43 | 275.86 | **1.322x** |
| Sniffnet | 552.22 | 616.88 | **1.119x** |
| Trunk | 546.93 | 593.55 | **1.103x** |
| Yazi | 305.28 | 308.22 | **1.034x** |
| Mise | 910.07 | 742.66 | 0.815x |

Thus Bald now wins four of these five enlarged-corpus links. Mise is the one
remaining loss: it takes about 22.5% more wall time than Wild in this run.
Fresh `perf stat` and phase traces explain why. Bald retires only about 14.3B
instructions to Wild's 37.2B, but averages approximately 11 CPUs to Wild's 51;
their output phases are already at parity, leaving expansion, resolution/GC,
and layout as the gap. Raising Bald's worker ceiling from 16 through 64 was
flat or slower. Splitting eager objects, lazy archive objects, or individual
archive members into separate GC pipelines also moved or increased the cost:
the existing combined precompute already overlaps the two large sets, while
the member pipeline damaged allocation and traversal locality. All of those
structural experiments were reverted.

The final same-run one-worker instruction gate against round 261 remained well
inside its +1.5% regression limit:

| workload | instruction change |
|---|---:|
| W1 | -0.06% |
| W5 | +0.09% |
| W6 | -0.03% |
| W8 | -0.33% |
| W10 | +0.06% |
| musl | -0.08% |
| W6 null | -0.13% |

Xplr and Mise outputs are byte-identical to round 261 and both execute. The
full workspace suite is green. The source-matched PGO profile SHA-256 is
`713897fca416a9fc83a4e69c0392c4a9284306c6668a227b68a262466eac0b92`; the
shipping Bald binary SHA-256 is
`a3de4c0248a040abec47ea13a0496cfca7d7c40e6c719c5bbb6c1266102d91be`.

## Update - 2026-08-12 (round 261): remove the dense-fan-in bootstrap and cache export hashes

The enlarged Rust-program corpus exposed two independent cold-link costs. Links
that already name at least 512 substantial inputs were still starting expansion
on four workers, then discarding that pool and creating a twelve-worker pool.
Those commands have already revealed enough parallel work to choose the final
width: they now use one sixteen-worker pool from expansion through output. The
rule is gated by both input count and bytes, so byte-light response files and
ordinary links retain the existing routing policy.

Xplr exposed a separate algorithmic issue under `-rdynamic`: its roughly 158k
exported symbols were recovered from `.dynstr` and hashed twice during output,
once for each of the SysV and GNU hash tables. Dynamic layout now computes both
hashes in one pass while each name is already hot during string-table
construction. The cache is enabled only for at least 4096 dynamic copies plus
exports; smaller dynamic links retain the old direct writer path.

Paired cold compiler-driver replays used fresh tmpfs outputs, `BALD_CACHE=0`,
the production automatic route, and source-matched PGO builds on both arms:

| captured executable | round 260 ms | round 261 ms | speedup (95% CI) |
|---|---:|---:|---:|
| Mise | 921.07 | 748.59 | **1.241x** (1.181-1.305) |
| Yazi | 336.85 | 309.57 | **1.071x** (1.015-1.130) |
| Sniffnet | 523.62 | 455.55 | **1.177x** (1.119-1.238) |
| Trunk | 457.83 | 423.89 | **1.092x** (1.032-1.155) |
| Xplr | 256.74 | 250.41 | **1.057x** (1.012-1.104) |

Xplr has only 184 command inputs, so its gain is independent of the scheduling
rule. In its final profile, dynamic output writing fell from 7.26% to 0.69% of
user-space samples. The remaining work is spread across dynamic shape, applying
relocations, merge deduplication, parsing, and kernel page faults rather than a
single dominant serial block.

The same final Bald build still trails Wild on these unusually large debug
links, but the gaps narrowed materially. Wild-median/Bald-median was 0.677 on
Mise, 0.777 on Yazi, 0.896 on Sniffnet, 0.864 on Trunk, 0.853 on Xplr, and
0.949 on iotop. The iotop row is not actionable linker time: about 1289 ms of
its 1300 ms route is inside GCC's LTO plugin, while Bald's post-LTO parse and
write work is about 2.4 ms.

The final same-run one-worker instruction gate stayed within its +1.5% bound:

| workload | instruction change |
|---|---:|
| W1 | -0.07% |
| W5 | +0.14% |
| W6 | +0.29% |
| W8 | +0.65% |
| W10 | +0.58% |
| musl | -0.31% |
| W6 null | -0.49% |

Disabling the output-population thread regressed Mise and Xplr by 6-7%.
Changing the population direction initially looked promising in short samples,
but a 21-pair run was neutral on Mise and unresolved on Sniffnet, so neither
experiment was retained.

The dense-fan-in and huge-export outputs are byte-identical to the round 260
control. The full workspace suite is green, as are the available transitive-link
and ICF corpus checks. The source-matched PGO profile SHA-256 is
`57ef26a85d5aed92b50ae2e91e3cc47e43b3208a1f606de325e4fb27d2aa2f04`; the
shipping Bald binary SHA-256 is
`4861216a3ee4e61f43074408834499b7e67903faf0b03e18ebd7c96872766ce2`.

## Update - 2026-08-12 (round 260): cache final base-relative classifications

The expanded executable corpus exposed a different cold-link remainder from
round 259's wide-worker scheduling: Rust debug executables repeatedly asked
whether the same resolved globals move with the image base. That answer is
needed while sizing dynamic relocations, emitting `.rela.dyn`, and building
`.relr.dyn`. Each query used to chase `file_globals -> globals -> definition`
and, for imports, probe the final PLT/COPY maps. On Mise this predicate alone
accounted for 3.35% of sampled CPU.

The relocation scan already builds one dense flag byte per global. Dynamic
layout now retains that table and finalizes its `GF_BASE_REL` bit after PLT,
COPY, and preemption decisions are known. Every later global query is one
indexed byte load; local symbols keep their direct symbol-table test. A
debug-build invariant compares every cached bit with the old authoritative
predicate, so changes to dynamic binding semantics cannot silently make the
cache stale.

Paired cold compiler-driver replays used fresh tmpfs outputs, `BALD_CACHE=0`,
the production automatic route, and source-matched PGO builds on both arms:

| captured executable | round 259 ms | round 260 ms | speedup (95% CI) |
|---|---:|---:|---:|
| Mise | 814.52 | 765.00 | **1.064x** (1.035-1.094) |
| Yazi | 294.99 | 278.61 | **1.057x** (1.009-1.112) |
| Sniffnet | 430.98 | 420.10 | 1.025x (0.999-1.052) |
| Trunk | 392.37 | 379.04 | **1.035x** (1.010-1.061) |
| Xplr | 257.96 | 243.91 | 1.059x (0.998-1.120) |
| iotop | 1350.87 | 1354.73 | 0.997x (0.988-1.009) |

The shipping same-run one-worker instruction gate confirms that the wall wins
come from less work and shows no displaced regression:

| workload | instruction change |
|---|---:|
| W1 | +0.00% |
| W5 | -0.22% |
| W6 | **-1.26%** |
| W8 | **-1.50%** |
| W10 | -0.52% |
| musl | +0.16% |
| W6 null | -0.27% |

Several plausible alternatives were rejected before this representation. A
per-relocation pair of classified site vectors was end-to-end neutral because
its allocation and memory traffic repaid the saved output work. A dedicated
absolute-64 apply fast path regressed Mise 2.6% by perturbing the already
profile-trained relocation loop. Overlapping ordinary and merge output streams
was neutral, while sorting all large members by size regressed Mise 4% and
Sniffnet 9% by destroying output-page locality. Cardinality-estimated merge
hash reservations reduced rehashing but were also wall-neutral.

All six measured outputs are byte-identical to round 259 and execute. The full
workspace suite is green (183 ELF integration tests plus AArch64, RISC-V, PE,
Mach-O, unit and doc tests), as are the available transitive-link and ICF
corpus checks. The source-matched profile SHA-256 is
`9cfcd93c215c272257b95266ae6cfd227a1e5a8035553a4f4e2c532bd5fe9d46`.

## Update - 2026-08-12 (round 259): specialize very-wide cold links

The remaining matched-96 losses had three distinct causes, all outside the
linker's core algorithms. Dense archives made each lightly used parser worker
pay for a 2 MiB aligned arena mapping; 96-worker Rayon pools repeatedly parked
between Bald's short dependent phases; and W8 opened and faulted hundreds of
inputs more slowly at 96 workers even though its later phases still benefited
from that width.

This round addresses those shapes without changing the normal pool path:

- byte-light links with at most 64 direct inputs and more than 32 expansion
  workers take their first 256 KiB arena block from one shared 64 MiB anonymous
  reservation, then promote to the ordinary 2 MiB THP arena if they fill it;
- non-thin archives averaging at most 2 KiB per member use coarser name and
  member task grains only above 32 workers;
- Bald vendors Rayon-core 1.13.0 and preserves its upstream 32-round wait loop
  through 32 workers, while a duplicated wide-only loop waits 256 rounds before
  parking; and
- explicit widths above 32 on links with at least 512 inputs use a fresh
  bounded expansion pool, then build the requested post-expansion pool. The
  requested width remains authoritative for resolution, layout, and output.

The structural A/Bs separate those effects. Against the source-matched round
258 build, the combined wide changes measured 0.569 on archive-100 and 0.805
on W10 at 96 workers. The scheduler alone, in otherwise identical non-PGO
builds, measured 0.872 on W8-96 (95% CI 0.856-0.889). Stock versus vendored
Rayon remained neutral at one and four workers; independently, stock-Rayon old
versus new linker source measured 1.003 (CI 0.990-1.016) and 1.001 (CI
0.988-1.014) on archive-100. A 12/16/20/24/28/32 expansion-width sweep found a
shallow 12-24 plateau; the focused 20-versus-24 gate was 1.002 (CI
0.996-1.008), so the established 24-worker ceiling remains.

The final paired scorecard used 15 rounds per cell on the 48-core/96-thread
EPYC host. Bald won all 13 default-policy workloads: the equal-workload
Wild/Bald geomean was **2.872x** (CI 2.797-2.933) on the trained set and
**3.965x** (CI 3.885-4.094) on the held-out set. The matched scaling rows also
contain no remaining loss:

| workload | 1 thread | 4 threads | 96 threads |
|---|---:|---:|---:|
| W8 GC | 1.567x | 1.395x | 1.369x |
| W10 Rust debug | 1.717x | 1.589x | 1.282x |
| Rust release | 1.664x | 1.550x | 1.145x |
| C++ release | 1.699x | 1.683x | 1.165x |
| archive-100 | 1.380x | 1.578x | 1.804x |

Every entry is Wild median / Bald median and every 95% interval is wholly
above 1.0. The smallest lead is Rust release at 96 threads, 1.145x with CI
1.041-1.281; archive-100 at 96 threads is 1.804x with CI 1.620-1.960.

The PGO profile remains the standard six-workload corpus. Adding archive links
at 1/4/96 workers was neutral on archive and W8, so it was rejected. The
training driver now refuses an empty command list: an instrumented build with
no linker corpus can otherwise emit build-script profiles and look like a
successful training run. The scorecard also derives Wild's toolchain from its
declared workspace `rust-version` instead of carrying a stale hard-coded
version.

## Update - 2026-08-11 (round 258): scan merge fragments beside archive parsing

Cold W10 still had a short serial-looking merge scan after archive extraction,
even though extracting the Rust rlibs had already fanned their full object
parses across the worker pool. This round attaches a pure per-section analysis
to those existing parse jobs: as each live archive member is parsed, its
SHF_MERGE fragment boundaries, hashes, and stable shard order are prepared
while the object bytes are hot. The later layout pass reuses those scans and
retains the order-sensitive global dedup in command-line order, so output
semantics and deterministic fragment ownership do not move.

The pipeline is deliberately sparse in effect. It starts only for the existing
large-archive parse path, records results by the stable loaded-file index, and
self-disables when parsing produced no reusable scans. Speculative errors are
discarded and replayed by the ordinary active-section path, which prevents a
malformed section in a discarded COMDAT from becoming an observable early
failure. Relocatable links retain their old path. Independently, the global
dedup resolves each merge section's immutable byte slice once instead of once
per content shard.

Two broader structural variants did not survive measurement. Sorting merge
fragments into streaming content groups raised the W10 prescan dedup phase from
about 3.3 ms to 8.9 ms; the existing sharded hash table is substantially
better. Preparing GC's per-object graph beside the same parse jobs merely
moved the join to the next dependency and raised one-worker W10 instructions
by 0.17%. Both variants were removed.

After source-matched PGO training, two 201-pair cold W10 runs reversed binary
orientation and put candidate/control at **0.991** and **0.990**. The first
run's raw medians were 41.48 -> 41.29 ms; the reverse run measured 42.19 ms
candidate versus 42.65 ms control. The exact one-worker gate independently
shows 1.03% less W10 work:

| workload | round 257 | pipelined merge scan | delta |
|---|---:|---:|---:|
| W1 | 35,575,376 | 35,671,452 | +0.27% |
| W5 | 43,357,554 | 43,633,173 | +0.63% |
| W6 | 359,735,104 | 362,339,108 | +0.72% |
| W8 | 418,974,248 | 421,187,651 | +0.52% |
| W10 | 505,696,449 | 500,446,298 | **-1.03%** |
| musl | 4,461,078 | 4,464,481 | +0.07% |
| W6 null | 1,698,037 | 1,698,207 | +0.01% |

The small non-target instruction shifts remain below the 1.5% gate and did
not reproduce as wall regressions. Reversed 101-pair W5/W6/W8 checks changed
direction with binary orientation; W1 was 0.998 candidate/control. This is a
targeted cold Rust-link scheduling win, not a general claim for those rows.

The final W10 output remains byte-identical at
`79dc365e4222569465bec7fe36d6102dc5367ba9fd10552eeaad99aa28bc6b7a`
and executes. The final PGO binary is
`0d762cce4869541e92f062d9f7bc0a0f049e712c186919dceba51144d23e1776`
against profile hash
`03c806a0dbb2952813df3d8b2b7bec7f3facff5bc835df5c642e967087ed5bbd`.
The full suite is green: 183 ELF integration tests, 50/50 ELF differential
cases, every available fuzzer clean, and all 595 incremental-soak cycles
byte-identical. PE/Mach-O differential runs, musl self-host, and the SQLite
corpus remain loud environment skips.

## Update - 2026-08-11 (round 257): retire proven bounds and tiny fragment radices

Round 256 left two unusually uniform streams behind: merge-fragment lookup in
debug relocation output, and GC's packed edge/mark tables. This round follows
their construction invariants instead of changing their algorithms or their
scheduling.

The relocation applier already rejects a bad symbol index before indexing its
parallel `values` and `merge_sym` arrays; those dominated loads no longer emit
their own checks. Its relocation cursor, the allocated-relocation scanner, and
the fragment radix walks likewise use the loop or builder bounds that already
prove their indices. `FragMap::map_offset_prepared` is now explicitly unsafe,
so its public contract states that the supplied radix must have come from the
same map rather than hiding that precondition inside a safe API.

Merge symbol value calculation also avoids building a radix when the answer
is immediate. Offset-zero section symbols resolve from the first fragment,
and merge maps with at most 16 fragments use a short reverse walk. A measured
cutoff sweep kept 16: widening it to 32 added instructions, while binary
search was substantially worse. Removing saturating slice construction from
both radix lookup and construction supplied the larger merge-side reduction.

GC had the same pattern at a wider scale. Its edge arena, section-offset
table, referenced-symbol bitmap, rank table and live bitmap are all sized from
the exact file/symbol/section collections that create their indices. The hot
consumers now use those construction proofs rather than repeating bounds
checks. Cached GC tables are still file input, so their pinned nodes, direct
edges and offset ordering are validated before any invariant-backed path can
consume them. The per-section 32-slot edge filter now uses section stamps:
this avoids clearing every slot for sections carrying only a few relocations.

On matched plain builds, one-worker W10 falls from 543,517,119 to 527,734,894
instructions (**-2.90%**), with output SHA-256 unchanged at
`79dc365e4222569465bec7fe36d6102dc5367ba9fd10552eeaad99aa28bc6b7a`.
After source-matched PGO training, the complete same-run gate against round
256 is:

| workload | round 256 | round 257 | delta |
|---|---:|---:|---:|
| W1 | 35,698,185 | 35,579,068 | -0.33% |
| W5 | 45,081,373 | 43,363,383 | **-3.81%** |
| W6 | 368,602,970 | 359,749,147 | **-2.40%** |
| W8 | 432,856,541 | 418,981,392 | **-3.20%** |
| W10 | 507,351,431 | 505,689,022 | -0.32% |
| musl | 4,477,865 | 4,465,290 | -0.28% |
| W6 null | 1,698,375 | 1,702,965 | +0.27% |

Cold wall time remains below the host's resolution. Two 201-pair W10 runs
reversed the binary orientation and put candidate/control at 0.994 and
approximately 0.996. Raw medians were 41.57 -> 41.47 ms in the first run and
41.70 ms candidate versus 41.60 ms control in the reverse run. The consistent
paired direction supports the exact gate, but a sub-percent wall result is
still not claimed as resolved on this host.

The stopping point was measured as well. A generalized zero-offset mapper,
single-bucket singleton, binary-search tiny-map path, merge-symbol unchecked
load, and parser-validated relocation specialization were neutral or
regressed; the last two GC micro-probes saved only 0.0007% and 0.0003% and
were removed. Earlier short-fragment dedup, whole-section dedup and range-fill
builder alternatives remain negative. The remaining top costs are required
relocation dispatch, byte copying/hashing and fragment comparison rather than
another redundant table walk.

The final PGO binary is
`74202eb748164edd9b6b0cde49ec2fe1e279a84bd5a531be2de5a26082864e6b`
against profile hash
`86f056d7d57589ea4d5779e7cb58392bfae6d7b0dd65268bfdb9a13d8ed009cc`.
Fresh and null-reused W10 outputs are byte-identical and execute. The full
suite is green: 183 ELF integration tests, 50/50 ELF differential cases, all
eight available fuzzers clean, all 595 incremental-soak cycles byte-identical,
and the executable corpus passed. PE/Mach-O differential runs, musl self-host,
and SQLite remain loud environment skips.

## Update - 2026-08-11 (round 256): split local and global address loops

A fresh 50-link, cache-disabled W10 profile put the two address-assignment
loops at 4.21% of aggregate cycles even after round 255's placement reuse.
DWARF stacks also attributed `FragMap::build_bucket`'s 1.67% to local-symbol
value calculation, not to the later relocation-output phase. This made the
remaining symbol-loop structure worth measuring directly.

ELF already partitions every symbol table at `first_global`, but the per-file
pass walked the combined slice. Each symbol repeatedly tested which side of
that fixed boundary it occupied, and the loop carried both local value/symtab
logic and global-resolution logic. It now walks the two stable ranges
separately. The global range only copies resolved values, performing a
placement lookup solely for the rare `STT_SECTION` merge flag. The local range
retains value and symtab construction without any boundary tests. It also
computes the dropped/`.eh_frame` placement predicate once and shares it between
value assignment and symtab filtering, avoiding both a second test and name
work for symbols that cannot be emitted.

Before retraining, the exact one-worker gate was already broad: W1 -0.43%, W5
-0.61%, W6 -1.00%, W8 -0.84%, W10 -0.37%, and musl -0.10%. The source-matched
PGO gate strengthened the result:

| workload | round 255 | split symbol ranges | delta |
|---|---:|---:|---:|
| W1 | 35,963,980 | 35,700,177 | **-0.73%** |
| W5 | 45,478,820 | 45,090,121 | **-0.85%** |
| W6 | 373,839,165 | 368,612,215 | **-1.39%** |
| W8 | 438,335,821 | 432,838,437 | **-1.25%** |
| W10 | 511,193,977 | 507,349,223 | **-0.75%** |
| musl | 4,481,837 | 4,478,095 | -0.08% |
| W6 null | 1,702,296 | 1,698,893 | -0.19% |

Wall results remain beneath the host's noise floor. Current-binary 101-pair
candidate/round-255 checks were 1.007 on W1, 0.986 on W5, 1.008 on W6, 0.993
on W8, and 0.972 on musl. Two 201-pair cold W10 sessions reversed binary
orientation and bracketed candidate/control at 0.994 and 1.006. Raw medians
moved 42.53 -> 41.88 ms in the first session; the reverse session was 42.76 ms
candidate and 42.72 ms control. As in round 255, the reproducible exact-work
reduction is the acceptance signal rather than a sub-noise wall claim.

The merge profile closed three plausible alternatives. Instrumentation found
301,215 hash-table candidate probes: 297,763 were genuine equal fragments, so
prefix rejection cannot remove the 4.82% `memcmp` cost. Storing exact fragments
of at most one word inline avoided 104,101 confirmations but made plain W10
0.58% worse because every fragment paid packing and selection overhead.
Enabling whole-section dedup over all 19.9 MB found 1,659 aliases but removed
only about 3,000 fragment confirmations while scan time rose 1.81 -> 3.37 ms.
A single-pass range-fill replacement for `FragMap::build_bucket` was also
slightly negative (+0.04% instructions). All three probes were removed.

The final PGO binary is
`8b6bff6ed6dbaf84d7bc67b0ad11a7046d887a3d1b3b8a334c908aeffb31544e`
against profile hash
`c0cc7aa2449a53181ae22de39356629836c5f72e356dbe1d6f82a5481976da05`.
Fresh and full-cache-reused W10 outputs are byte-identical to round 255
(`79dc365e...`) and execute. The full suite is green: 183 ELF integration
tests, 50/50 ELF differential cases, every available fuzzer clean, 595
incremental-soak cycles byte-identical, and the executable corpus passed.
PE/Mach-O differential runs, musl self-host, and the SQLite corpus remain loud
environment skips.

## Update - 2026-08-11 (round 255): reuse resolved section placements

The next W10 aggregate profile put address assignment behind the dominant
relocation and merge work. Timelines ruled out another scheduling change: all
per-file address assignment completed in roughly 1.4 ms, and the oversized
`libstd` member itself took only 0.2-0.4 ms. The useful target was instead
duplicate work inside the symbol loops.

Global and local symbol processing already resolved a symbol's effective input
section and fetched its placement to test garbage collection or build the
output symbol table. `section_sym_value` then decoded the section index and
indexed the placement table again. Address assignment now carries the matched
`(section index, placement)` pair through value calculation and symbol-table
emission. The per-file pass also avoids any placement lookup for ordinary
global symbols: those only copy their value from the global-resolution table;
locals and the rare `STT_SECTION` global still perform the lookup they need.

Archive-member materialization had a smaller version of the same problem.
`scan_member` has already walked every section header and diverts members with
`.gnu.lto_*` sections to the plugin, but the full parser repeated the prefix
test for every section. Parser-native globals now prove that this second scan
is unnecessary. A plain one-worker W10 comparison removed 0.85% of retired
instructions before retraining.

The source-matched PGO gate confirms broad deterministic-work improvement:

| workload | round 254 | placement reuse | delta |
|---|---:|---:|---:|
| W1 | 36,167,963 | 35,961,943 | **-0.56%** |
| W5 | 45,902,907 | 45,476,065 | **-0.92%** |
| W6 | 378,014,800 | 373,849,076 | **-1.10%** |
| W8 | 441,870,125 | 438,303,007 | **-0.80%** |
| W10 | 518,925,278 | 511,192,374 | **-1.49%** |
| musl | 4,480,262 | 4,484,749 | +0.10% |
| W6 null | 1,703,170 | 1,698,676 | -0.26% |

The wall-clock effect is near the host's resolution, as expected for a 1.49%
instruction change. In 101-pair current-binary checks, candidate/round-254 was
1.002 on W1, 0.985 on W5, 0.990 on W6, 0.992 on W8, and 0.973 on musl. Two
201-pair cold W10 sessions reversed binary orientation: the paired ratios in
candidate/control terms were 0.994 and 1.011, an explicitly inconclusive
bracket; raw medians nevertheless moved 43.32 -> 43.14 ms and 44.15 ->
44.01 ms. The exact gate, rather than that sub-noise wall result, is the
acceptance signal for this round.

Several tempting scheduling or metadata changes were built and removed. GC
edge storage already comes from virgin no-fill arena pages, GC precompute is a
short arm rather than a tail, and the large archive member accounts for only
0.3-0.5 ms there. Carrying compression metadata out of the archive scan merely
moved the same section-name work earlier. An additional output-overlap variant
was exactly neutral after PGO retraining. These measurements are why the kept
change is less work, not different scheduling.

The final PGO binary is
`9f7a2f6ea5d3ec3fb5010515d58e6c7f61cadd0abebb97231911a534b103101c`
against profile hash
`7a4782a5d28aa148cfd6010f479f881b5f052818d6b2515cd2e6501b7e5a1120`.
Fresh and full-cache-reused W10 outputs are byte-identical to round 254
(`79dc365e...`) and execute. The full suite is green: 183 ELF integration
tests, 50/50 ELF differential cases, every available fuzzer clean, 595
incremental-soak cycles byte-identical, and the executable corpus passed.
PE/Mach-O differential runs, musl self-host, and the SQLite corpus remain loud
environment skips.

## Update - 2026-08-11 (round 254): start the cold output tail before it becomes a tail

Round 253 removed enough archive-selection work that the next cold W10 profile
shifted decisively into output. In a 50-link aggregate cycle profile,
`apply_relocations` was the largest symbol at 13.32% self; `select_live`, the
previous round's target, had fallen from 3.06% to 1.86%. The relocation loop's
algorithms were already exhausted in round 222, so this pass measured how that
work reached the pool instead of reopening its match arms.

The fresh-output path deliberately avoids a flat copy-job vector. Its Rayon
unit is one object file, which normally gives a cheap, locality-friendly dense
section walk. W10 has one pathological unit: the 10.77 MB `libstd` archive
member produces 1,301 copy jobs, 1.80 MB of kept output, and 99,593
relocations. Opt-in timelines showed it starting 11.7-14.7 ms into a 20-23 ms
copy phase, then running indivisibly for 6.5-8.0 ms and often determining the
end of the phase.

Fresh links with at least 64 inputs now find their largest input by mapped byte
length. When it is at least 2 MiB, that one object starts in a join arm beside
the ordered file ranges before and after it. The rest of the traversal retains
its existing order and page locality; small links and large links without an
oversized input take the old loop exactly. On W10 this selects the measured
`libstd` member at index 998. The `BALD_WRITE_STATS` diagnostic reports that
choice, and `bench-ab.py` now accepts `BALD_W10_RSP`, matching the existing
gate override so a captured link survives Rust toolchain-path rotation.

The control-flow change was retrained on the fixed corpus; the training harness
now honors the same W10 response-file override. The resulting profile also
improves code placement outside the new join: 101-pair default-width checks
put W1, W5, W6, and W8 at 0.983, 0.988, 0.985, and 0.979
candidate/round-253. The exact instruction table below independently confirms
that this is broad deterministic-work improvement rather than wall noise.

Two 201-pair PGO W10 sessions used fresh tmpfs outputs, disabled the full-link
cache, executed every output, and reversed binary orientation. Candidate /
round-253 paired medians were **0.965** and **0.963**. Raw medians moved
44.68 -> 42.83 ms in the first session; in the reverse session candidate and
control were 42.82 and 44.82 ms. Thread-width checks also remained positive:
paired candidate/control was 0.970 at one worker, 0.978 at four, 0.944 at
eight, and 0.957 at sixteen (101 pairs each).

The source-matched one-worker gate confirms that no algorithmic work was
hidden in the wall result:

| workload | round 253 | early heavy output job | delta |
|---|---:|---:|---:|
| W1 | 39,792,299 | 36,165,241 | **-9.11%** |
| W5 | 48,453,371 | 45,903,639 | **-5.26%** |
| W6 | 418,865,758 | 378,014,927 | **-9.75%** |
| W8 | 486,375,503 | 441,891,992 | **-9.14%** |
| W10 | 569,809,860 | 518,912,661 | **-8.93%** |
| musl | 4,718,336 | 4,480,633 | **-5.03%** |
| W6 null | 1,712,244 | 1,702,751 | -0.55% |

Three broader schedulers were built and removed. Splitting every large
object's section array into 256-section nested tasks improved an occasional
minimum but was neutral at the paired median (1.007 candidate/control).
Reversing the complete indexed walk started `libstd` early but destroyed
output-page locality: `write.content.copy` rose from 20-23 ms to 26-35 ms.
Prioritising the two largest inputs did not reproduce against the retained
single-input policy: direct 301-pair orientations reported 0.994 and 1.015,
so the extra scope/vector machinery has no demonstrated benefit.

The final PGO binary is
`9fae481e1c848df4ab875aa4c12b3e504ea33f79baaf2596d12928c26e1a2ffe`
against profile hash
`a25313a6cf1683dc53d49ead5483b304547ff1a278ec205e35a933f742360248`.
W10 is byte-identical to round 253 (`79dc365e...`) and executes. The full suite
is green: 183 ELF integration tests, 50/50 ELF differential cases, every
available fuzzer clean, 595 incremental-soak cycles byte-identical, and the
executable corpus passed. PE/Mach-O differential runs, musl self-host, and the
SQLite corpus remain loud environment skips.

## Update - 2026-08-11 (round 253): one-wave archive indexing and a compact FIFO

Archive selection still carried two costs fitted before the production pool
settled at twelve workers. Large lazy-name tables used all sixteen resolution
shards. Every shard rescans the archive metadata and retains only its own
route, so sixteen tasks finish as a 12+4 tail wave and perform twice the scans
needed for one full wave. The large-archive path now uses eight shards; small
archives remain on the existing single-shard path below 16,384 definitions.

The order-sensitive extraction drain also stored
`(&[u8], route, confirmation, upgrade)` in both its seed vectors and a
`VecDeque`. Once enqueued, it never reads the name bytes—only their length—and
the queue is append-only FIFO. Entries now carry `(route, confirmation,
length, upgrade)`, shrinking 40 bytes to 24, and a contiguous `Vec` plus read
cursor removes ring-buffer bookkeeping without changing a single pop or
member-selection order.

Two 201-pair W10 cold-link sessions used fresh outputs, disabled the full-link
cache, executed every result, and reversed binary orientation. Candidate /
round-252 paired medians were **0.978** and **0.989**. Raw medians moved
49.28 -> 48.13 ms and, in the reverse session, 50.86 -> 50.35 ms. Sixty
interleaved internal traces confirm the mechanism: `lazy_maps` fell
0.653 -> 0.625 ms, the parse-overlapped drain fell 1.762 -> 1.472 ms, and
map + seed + drain fell 2.732 -> 2.462 ms (**-9.9%**).

The exact one-worker comparison removes 7.68M W10 instructions (**-1.33%**).
The complete same-run gate remains below its +1.50% ceiling:

| workload | round 252 | compact eight-shard extraction | delta |
|---|---:|---:|---:|
| W1 | 39,297,864 | 39,794,911 | +1.26% |
| W5 | 48,456,862 | 48,454,927 | +0.00% |
| W6 | 418,725,135 | 418,880,327 | +0.03% |
| W8 | 486,286,047 | 486,392,904 | +0.02% |
| W10 | 577,499,825 | 569,799,793 | **-1.33%** |
| musl | 4,721,871 | 4,718,729 | -0.06% |
| W6 null | 1,713,886 | 1,712,134 | -0.10% |

Cold held-outs remained safe: W5 1.002, W6 0.969, W8 0.976, and a longer
reversed W1 audit 1.002 candidate/control (its raw median favored the
candidate). Musl's 6 ms link measured 1.013 while its exact instruction count
improved 0.06%, below this host's clock resolution.

Three superficially stronger alternatives were measured and removed. Routing
the definitions once into buckets cut 13.21M instructions, but its serial
scatter made `lazy_maps` 0.661 -> 0.839 ms; parallel ordered buckets reduced
that to 0.736 ms, still slower than rescanning. Four shards cut another 3.45M
instructions and slightly improved the internal timer, yet lost **2.9%** cold
wall against eight because only four workers could build tables. Finally,
partitioning the Bloom filter to eliminate atomic writes raised W10 by 1.55M
instructions and made map + seed 0.490 -> 0.508 ms. This round deliberately
ships the cold-latency point rather than the minimum-CPU point.

## Update - 2026-08-11 (round 252): smooth the large merge-dedup task tail

Round 251 made fragment dedup faster with sixteen content shards, but W10's
production pool has twelve workers. Sixteen uniform tasks therefore finish as
an imbalanced 12+4 wave: four workers take a second full shard while eight go
idle. The large-volume specialization now uses 32 shards. Its final wave is
half-sized, giving the optimal 3/2-task distribution for twelve workers;
smaller links retain the exact eight-shard path and avoid the extra counting
sort and per-shard table setup. Sixty-four shards cannot improve that task
distribution and would add setup work, so the sweep stops at 32.

Two 101-pair W10 cold-link sessions used fresh outputs, disabled the full-link
cache, executed every result, and reversed the first binary between sessions.
Candidate/control paired medians were **0.986** and **0.991**. Raw medians
moved 57.24 -> 56.19 ms and, in the reverse session, 56.91 -> 55.68 ms. A
21-pair instrumented run confirms the mechanism: merge scan rose 1.816 ->
1.910 ms, dedup fell 3.772 -> 3.382 ms, and their combined median fell
5.765 -> 5.194 ms (**-9.9%**).

The one-worker gate records the deliberate scheduling trade rather than
hiding it: W10 executes 0.78% more instructions, while every non-target full
link is effectively unchanged and all rows remain below the +1.50% limit.

| workload | round 251 | 32 large shards | delta |
|---|---:|---:|---:|
| W1 | 39,302,184 | 39,295,274 | -0.02% |
| W5 | 48,451,375 | 48,453,787 | +0.00% |
| W6 | 418,730,979 | 418,694,737 | -0.01% |
| W8 | 486,289,953 | 486,294,606 | +0.00% |
| W10 | 573,007,916 | 577,516,546 | +0.78% |
| musl | 4,715,640 | 4,717,601 | +0.04% |
| W6 null | 1,703,337 | 1,710,511 | +0.42% |

Held-out cold links stayed inside the host's established noise floor: W1
1.007, W5 1.004, W6 0.993, and the 101-pair W8 audit 1.009. The full release
suite is green: 50/50 ELF differential links, all eight fuzzers, the 595-cycle
byte-identity soak, and the available executable/ICF corpus. Platform-only and
unavailable-corpus skips remain loud.

A wider SIMD scan was also measured and removed. Runtime-dispatched AVX2 cut
about 1.47M instructions from `scan_merge_string_hash` itself, but raised the
whole W10 link by 0.075% through dispatch/code-layout cost. Reversed 101-pair
wall runs disagreed (0.997 in one orientation and roughly 1.015 in the other),
so wider lanes do not clear the acceptance bar.

## Update - 2026-08-11 (round 251): specialize merge shard width by byte volume

Round 250 made the merge/classify arm the W10 limiter: a fresh trace put its
7.6 ms against roughly 6.7 ms for resolution/GC. Sixteen fragment shards had
historically shortened Rust dedup but regressed C/C++ links, while the old
runtime-adaptive implementation erased its own win with dynamic offset tables
and per-section allocation. The critical-path change made that rejected lever
worth revisiting, but only with its fixed overhead removed.

The scanner, cache decoder, dedup, and rebase are now monomorphized at both
8 and 16 shards. One branch per link selects 16 only at 8 MiB or more of
merge-section bytes (W10 has 19.9 MiB); smaller corpora retain the exact
eight-shard arrays and loops. The finished layouts prove both paths: W10 is
byte-identical to the fixed-16 experiment, while W6 is byte-identical to round
250's fixed-eight output, and both execute. Because one binary may see a link
cross the threshold after its inputs change, merge-scan cache blobs now record
their offset-table width; a mismatch rejects the cached scan, with a unit test
pinning the tag.

Two 101-pair, production-default W10 runs with binary roles reversed measured
candidate/control paired ratios of **0.949** and **0.992**. Raw medians moved
44.28 -> 42.47 ms (-4.1%) and, in the reverse run, 43.53 -> 42.04 ms (-3.4%).
The exact post-suite PGO artifact independently repeated **0.959** paired.
Seven interleaved instrumented pairs put the merge-scan median at 2.168 ->
2.183 ms (neutral), fragment dedup at **5.786 -> 4.792 ms (-17.2%)**, and the
whole merge/classify arm at **8.824 -> 7.752 ms (-12.1%)**.

The full one-worker deterministic gate shows that the small path avoided the
old tradeoff:

| workload | round 250 | adaptive shards | delta |
|---|---:|---:|---:|
| W1 | 39,267,677 | 39,296,405 | +0.07% |
| W5 | 48,186,597 | 48,452,821 | +0.55% |
| W6 | 418,498,187 | 418,706,874 | +0.04% |
| W8 | 486,038,777 | 486,299,585 | +0.05% |
| W10 | 566,507,016 | 573,006,103 | +1.14% |
| musl | 4,714,570 | 4,715,074 | +0.01% |
| W6 null | 1,703,176 | 1,704,645 | +0.08% |

The extra W10 serial work is the deliberate second counting-sort/shard setup
that exposes more parallelism; native wall time is the judge for that change.
Held-out 101-pair runs were neutral-to-better (W5 0.985, W6 0.995, W8 0.988
paired). The fixed-16 form, by contrast, still raised W1/W5 instructions
2.34%/2.06% and was rejected rather than shipped globally.

One other candidate was measured and removed: replacing hashbrown `entry`
with `find` plus `insert_unique` cut W10 by 1.03M instructions (-0.18%), but
two reversed 101-pair runs both made cold wall time about 1.2-1.3% worse. The
29% unique fragments paid a second cold probe, outweighing cheaper duplicate
hits. The full release suite is green: 50/50 ELF differential links, all eight
fuzzers, the 595-cycle byte-identity soak, and the available executable corpus;
platform-only and unavailable-corpus skips remain loud.

## Update - 2026-08-11 (round 250): specialize alignment-one merge fragments

After round 249 removed division, the remaining alignment mask still retired
three instructions for nearly every exact-match candidate. A temporary census
showed why a fast path is safe and useful: 2,955 of W10's 3,296 merge sections
and 414,425 of its 418,879 representative fragments (99.0%) have alignment
one. They are overwhelmingly `.debug_str` and `.debug_line_str`.

The per-shard slice loop now has two compile-time variants, selected once per
non-empty section. The alignment-one variant eliminates both the candidate
mask and new-fragment alignment rounding; the uncommon strict variant retains
the exact mixed-alignment rule for constant pools. Keeping the variants in an
outlined helper also avoids inflating the already-large Rayon worker closure.

Against the exact round 249 PGO binary, two independent 101-pair W10 cold runs
with fresh outputs and `BALD_CACHE=0` measured:

| run | round 249 min / p10 / median | specialized min / p10 / median | paired ratio |
|---|---:|---:|---:|
| 1 | 39.26 / 42.46 / 46.12 ms | **38.48 / 41.30 / 44.83 ms** | **0.967** |
| 2 | 39.14 / 41.53 / 45.17 ms | **38.19 / 40.58 / 44.04 ms** | **0.973** |

The 31-sample phase median put merge dedup at 6.24 -> 5.28 ms (-15.4%).
One-worker callgrind measured 568.01M -> 566.48M instructions (-0.269%),
165.22M -> 162.24M data reads (-1.80%), 74.85M -> 74.28M data writes
(-0.76%), and 4.04M -> 3.87M conditional branch mispredictions (-4.10%).
Cache misses remained neutral.

The deterministic instruction gate was favorable on every held-out row:
W1 -0.159%, W5 -0.037%, W6 -0.133%, and W8 -0.110%. W8's longer 101-pair
wall retest also improved to 0.989 paired. W6 measured 1.013 paired despite
doing less machine work, below this host's established actionable wall floor.
W1/W5/W6/W8/W10 outputs were byte-identical to round 249, W10 executed, and
all eight merge-focused integration tests passed. `test-all.sh --full` also
passed the complete release suite, 50/50 ELF differential links, all eight
fuzzers, the 595-cycle byte-identity incremental soak, and the native
execution corpus. The unavailable PE/Mach-O toolchains, musl self-host inputs,
and SQLite inputs produced the intended loud skips.

## Update - 2026-08-11 (round 249): remove division from merge dedup

Round 248's fresh W10 profile showed that symbol resolution was no longer the
critical arm of the resolve window. Its symbol-resolution/GC arm completed in
about 6.4 ms, while the parallel SHF_MERGE prescan took about 9.6 ms; fragment
dedup alone accounted for 6.8 ms in a representative trace. Callgrind then
found an integer division in the exact-match predicate. It ran for nearly
600,000 hash-table candidates despite every valid ELF section alignment being
a power of two.

The predicate now tests the shard-local output offset with `out & (align - 1)`.
That is exactly equivalent for power-of-two alignments and removes the
variable-latency `div` from the production disassembly. Merge admission now
checks the invariant explicitly; a malformed merge section falls back to the
ordinary placement path, which reports the existing non-power-of-two alignment
error instead of reaching the fragment fast path.

Against the exact round 248 PGO binary, two independent 101-pair W10 cold runs
with fresh outputs and `BALD_CACHE=0` measured:

| run | round 248 min / p10 / median | alignment-mask min / p10 / median | paired ratio |
|---|---:|---:|---:|
| 1 | 40.34 / 42.53 / 47.23 ms | **37.98 / 41.42 / 45.88 ms** | **0.971** |
| 2 | 38.65 / 41.85 / 46.75 ms | 39.21 / 42.05 / **45.65 ms** | **0.980** |

The 31-sample phase median put merge dedup at 7.32 -> 6.35 ms (-13.2%).
One-worker callgrind measured 570.27M -> 568.01M instructions (-0.396%) and
108.60M -> 107.89M conditional branches (-0.654%); D1 and last-level misses
were neutral. The relatively larger wall win is consistent with removing a
long-latency division rather than merely one ordinary instruction.

Non-target cold routes remained inside the host's established floor: paired
candidate/control was 0.985 W6, 0.978 W1, 1.010 W5, and 0.991 W7. W8's noisy
31-pair result was retested at 101 pairs and settled at 1.007 with identical
raw medians. All eight merge-focused integration tests passed, and W10's
output was byte-identical to round 248 and executed successfully.
`test-all.sh --full` also passed the complete release suite, 50/50 ELF
differential links, all eight fuzzers, the 595-cycle byte-identity incremental
soak, and the native execution corpus. The unavailable PE/Mach-O toolchains,
musl self-host inputs, and SQLite inputs produced the intended loud skips.

Caching each representative section's byte slice once was also tested on top;
its extra parallel unzip/allocation cost outweighed the saved lookups (+0.2%
paired, +0.6% raw median), so it was reverted.

## Update - 2026-08-11 (round 248): keep archive state in the lazy-name table

Archive extraction maintained two hash tables over the same namespace. The
lazy-name table chose the first archive member defining each name, while a
second `DefState` table tracked whether the live link had no, common, or real
definition. Every extraction-queue pop probed both. The W10 Rust link makes
this serial drain prominent: it pulls 751 members / 96.7 MB and grows the
definition table from a few hundred eager matches to roughly 21,000 entries.

The state byte now occupies the existing tail padding in each 24-byte
lazy-name entry. Eager and extracted definitions max-merge that byte in place,
and a queue pop obtains state plus both candidate-member indices from one
probe. This is the exact required namespace: eager definitions are already
filtered through the lazy table, and every definition discovered mid-drain
came from a lazy member whose symbols built it. The separate allocation,
rehash ladder, and first probe are gone. A Bloom precheck on the combined
drain lookup was also tested; W10 wall time was inconclusive and deterministic
simulation worsened by 0.022% instructions and about 0.20% D1 misses, so the
hit-heavy drain probes the table directly.

Against round 247's snapshotted PGO binary, 101 alternating W10 cold links
with fresh outputs and `BALD_CACHE=0` measured:

| workload | control min / p10 / median | combined-table min / p10 / median | paired ratio |
|---|---:|---:|---:|
| W10 debug Rust | 40.92 / 43.26 / 47.56 ms | **40.31 / 42.83 / 46.57 ms** | **0.974** |

An independent 61-pair run reproduced the direction at 0.985. One-worker
callgrind, whose two control runs repeated within 0.002%, measured 572.13M ->
570.27M instructions (-0.324%), 166.65M -> 164.92M data reads (-1.039%), and
76.17M -> 74.85M data writes (-1.726%); last-level misses were neutral
(-0.036%). A representative extraction trace put the serial drain at 4.04 ->
2.50 ms and the complete extraction phase at 5.38 -> 4.36 ms.

Non-target cold routes remained inside this host's established wall-clock
floor: paired candidate/control was 0.998 W6, 0.991 W8, 0.994 W1, 1.032 W5,
and 1.017 W7. Same-run one-worker deterministic gates were neutral on
W1/W6/W8; W5's +0.021% instruction delta sat at its measured 0.020% floor,
with cache misses and faults neutral. W10 outputs were byte-identical in wall
and callgrind runs. `test-all.sh --full` passed the complete release suite,
50/50 ELF differential links, all eight fuzzers (including 5,113 clean archive
cases), the 595-cycle incremental soak, and the native execution corpus. The
PE/Mach-O, musl self-host, and SQLite stages reported their intended loud
skips because their toolchains or reference inputs are absent on this host.

## Update - 2026-08-11 (round 247): bound the automatic pool on large SMT hosts

Cold W6/W8 links on this 48-core/96-thread host were paying for a worker pool
far beyond the workload's scaling plateau. A 31-run cold sweep, with every
fresh output executed, put the broad optimum at 16-24 workers; adding workers
through 40-56 increased both wall time and machine work. This independently
reproduces round 99's 16-24-worker plateau on a 16-core/32-thread host.

| workload | automatic median | 16 workers | 24 workers | 48 workers |
|---|---:|---:|---:|---:|
| W6 | 49.70 ms | 41.46 ms | **40.61 ms** | 49.37 ms |
| W8 | 48.16 ms | 40.13 ms | **38.23 ms** | 47.88 ms |

The automatically sized large-link pool is therefore capped at 24 workers
when CPU topology reports SMT siblings. Explicit `--threads` and
`RAYON_NUM_THREADS` settings remain authoritative, non-SMT machines remain
uncapped, and the existing small/mid-size and hybrid-CPU routes are unchanged.
The cap is applied only after the established SMT bonus, so it cannot raise a
pool or turn a narrow route into a wide one.

Against round 246's snapshotted PGO binary, 101 alternating cold links with
unique outputs and `BALD_CACHE=0` measured:

| workload | control min / p10 / median | capped min / p10 / median | paired ratio |
|---|---:|---:|---:|
| W6 | 41.67 / 45.21 / 49.23 ms | **36.06 / 38.05 / 40.99 ms** | **0.834** |
| W8 | 40.28 / 42.53 / 45.60 ms | **32.93 / 36.64 / 38.99 ms** | **0.854** |

The result is not merely fewer contending threads at equal CPU cost. Cgrouped
9-round measurements cut total CPU per link from 1206 to 597 ms on W6 and
1204 to 598 ms on W8 at one concurrent link, while makespan fell 58.34 ->
48.55 ms and 55.32 -> 47.44 ms respectively. At two simultaneous links,
CPU/link fell 1146 -> 629 ms (W6) and 1140 -> 616 ms (W8), with makespan also
improving.

Routes below the ceiling remained inside their established wall-clock noise:
the paired candidate/control ratios were 0.993 W1, 0.998 W5, 1.016 W7, 1.000
mid9, 0.985 mid61, 1.019 mid201, and 1.003 W10. A 61-run explicit 48-worker
A/B was likewise neutral (1.007 W6, 1.002 W8), proving the user override still
bypasses the automatic cap. Same-run one-worker deterministic gates were below
their empirical floors for instructions, last-level and D1 misses, branches,
and faults on W1/W5/W6/W8. Final W6, W8, and W10 outputs are byte-identical to
round 246 and execute successfully. All enabled `test-all.sh --full` stages
passed: 50/50 ELF differential links, eight clean fuzzers, the 595-cycle
incremental soak, and the native execution corpus. PE/Mach-O, musl self-host,
and SQLite stages reported their intended loud skips because their toolchains
or reference inputs are absent on this host.

## Update - 2026-08-11 (round 246): carry stable input stats out of the proof

Round 245 removed the large patch commit's tiny writes, but the mapped commit
still re-statted every patched path serially to obtain its new mtime. At 128
edits that left 128 metadata calls after the parallel work had joined. It also
left a race: a path replacement after proof construction could make the cache
record metadata for bytes the linker never read.

The existing parallel stat sweep now retains `(size, mtime, inode, device)`
only for changed candidates. For batches of at least 64, each worker reads
exactly that many bytes from one open descriptor, rejects an extra byte, then
requires the descriptor's post-read identity to equal the sweep observation.
The proven mtime rides in the patch/repair record and is committed directly.
Smaller candidate batches retain their established read and commit paths.

On the 512-object immediate-edit fixture, 31-run alternating internal-timer
A/Bs against round 245's final PGO binary were:

| changed objects | serial re-stat | carried stat | paired speedup |
|---:|---:|---:|---:|
| 64 | 2.927 ms | 2.636 ms | **1.102x** |
| 128 | 3.264 ms | 2.879 ms | **1.132x** |

The 1/9/32-file boundaries were neutral within the established noise gate, as
was the unchanged 512-object null link. Independent whole-process measurements
put 64 edits at 5.6 -> 5.4 ms and 128 at 6.1 -> 5.7 ms. On the 128-file trace,
`statx` falls 849 -> 721 with no new seeks; the remaining `pwrite64` is still
only the advisory hint. A unit regression pins the new race check by replacing
a same-length candidate between the retained observation and descriptor read.
The full workspace suite passes, and the seven-target differential soak
completed 595 more randomized edit cycles with zero byte divergence.

## Update - 2026-08-10 (round 245): map large patch-cache commits

Parallel proof construction exposed the next serial tail: committing a
128-object patch refreshed the cache with 770 individual `pwrite` syscalls.
Those writes are only small field replacements in a cache which was already
mapped and validated during the proof.

Patch plans with at least 64 changed files now refresh those fields through
one writable cache mapping. The output identity remains the commit marker and
is stored last; a bad offset leaves the old identity in place so the next link
falls back safely. The mapping is not flushed: later processes observe coherent
page-cache contents, while a crash can at worst leave stale state which
disables the fast path. Failure to open or map the cache retains the established
`pwrite` implementation.

The route is isolated in a non-inlined function. A crossover sweep found the
mapped setup below the acceptance margin at 32 files, so 1/9/32-file patches
keep the old code and syscall shape exactly. At 64 and 128 edits, 31-run
alternating internal-timer A/Bs against round 244's final PGO binary were:

| changed objects | `pwrite` commit | mapped commit | paired speedup |
|---:|---:|---:|---:|
| 64 | 3.299 ms | 2.888 ms | **1.131x** |
| 128 | 4.247 ms | 3.311 ms | **1.299x** |

Independent linker-only measurements put the complete 64-file patch at
6.0 -> 5.7 ms and the 128-file patch at 7.0 -> 6.2 ms. `strace -f -c` on the
128-file case confirms the intended mechanism: 770 `pwrite64` calls become one
remaining advisory-hint write. The existing 64-file regression exercises the
mapped boundary, byte-compares patch output with a scratch link, verifies a
mixed patch/repair follow-up reaches null, and requires a rejecting proof to
fall back correctly. The full workspace suite passes, and the seven-target
differential soak completed 595 more randomized edit cycles with zero byte
divergence.

## Update - 2026-08-10 (round 244): build bounded patch proofs in parallel

Round 243 admitted multi-object patch plans but still opened, hashed and
fingerprinted every changed object serially. The 128-edit diagnostic made the
miss visible: the complete fast relink used only 1.12 effective CPUs while a
ready worker pool sat beside it.

Bounded candidate sets now build their per-object proofs through an indexed
parallel collect. Collection order remains command-line order, and `Option`'s
parallel collector short-circuits the batch if any proof rejects. The route is
deliberately narrow: at least 32 candidates, at most the measured 128-file
patch ceiling, and at least 64 total input files. That last gate means the
preceding stat sweep already entered Rayon; a small patch link never creates a
pool just for this work. `BALD_PATCH=0` and the over-ceiling early fallback
retain the serial path.

On round 243's 512-object immediate-edit fixture, 31-run alternating A/B
medians from the final PGO binary and its serial parent were:

| changed objects | serial proof | parallel proof | paired speedup |
|---:|---:|---:|---:|
| 64 | 10.095 ms | 9.284 ms | **1.087x** |
| 128 | 12.053 ms | 10.502 ms | **1.145x** |

An initial boundary sweep left 16 edits inside the noise floor, so production
starts at 32 rather than fitting the threshold to a tiny apparent win. At 128
edits, eleven internal-timer samples put median `patch-link` at
5.640 -> 4.295 ms while effective CPU parallelism rose 1.13 -> 1.79.

The focused regression now drives 64 simultaneous edits through the parallel
route, executes the result, and compares it byte-for-byte with a scratch full
link. A second cycle mixes one real edit with 63 content-identical timestamp
repairs, checks the combined patch against another scratch link, then requires
the following invocation to take the null route. A third cycle makes one proof
reject and requires a scratch-identical full fallback. The full workspace suite
passes, and the seven-target differential incremental soak completed another
595 randomized edit cycles with zero byte divergence.

## Update - 2026-08-10 (round 243): bounded multi-object edits stay on the patch route

The fast relinker still carried its original stage-2 limit of eight changed
objects, even though multi-file plans have since been exercised by the
randomized incremental soak. A ninth independently patchable object therefore
discarded a valid combined plan and ran the whole link.

A controlled 512-object link located the real crossover. Every edit changed a
same-size immediate outside relocation windows; each timed sample was primed
with the base objects, then the object swaps happened outside the timed
command. These are 15-run Hyperfine means from the exact final PGO binary,
with `BALD_PATCH=0` as the full-link control:

| changed objects | patch | forced full | speedup |
|---:|---:|---:|---:|
| 9 | 5.1 ms | 11.4 ms | **2.26x** |
| 64 | 7.2 ms | 10.9 ms | **1.51x** |
| 128 | 8.6 ms | 11.3 ms | **1.30x** |

A temporary wider bound put 256 edits at 12.0 ms against 11.2 ms full and
512 at 18.2 ms against 11.7 ms full. Production therefore admits at most 128
patch files. It also preserves the old early fallback after eight proven
edits whenever the stat sweep already found more than 128 candidates. That
matters because otherwise the linker would inspect 128 files only to throw
the work away; a 129-edit candidate/main guard was level within noise
(11.1 +/- 1.0 ms vs 10.5 +/- 1.2 ms, 21 runs). Timestamp-only repairs do not
count toward the early exit, so large content-identical rebuilds retain the
null route.

A focused regression crosses the old nine-file boundary, executes the patched
output, and byte-compares it with a scratch full link. A separate 128-file
preflight likewise produced a patch verdict and scratch-identical output. The
full workspace suite passes (183 ELF integration tests plus the architecture
and crate suites), and the seven-target differential incremental soak completed
595 randomized edit cycles with zero byte divergence.

## Update - 2026-08-10 (round 242): AArch64 edits enter the fast-relink patch route

The post-router audit ranked extending the fast-relink patch path above more
worker-threshold work: its upside is a skipped link, not a fractional phase
gain. The clearest conservative gap was AArch64. Its objects had been excluded
wholesale because relocation transplant and `.eh_frame` allowlists used
x86-64 relocation numbers.

The patch fingerprint now records an architecture tag in each per-object cache
blob and requires an exact match before judging a changed object. Same-size
window restoration is admitted for AArch64: it copies new input bytes, then
restores the previous link's relocation windows verbatim, so it does not need
to understand the relocation encoding. Resize transplants now carry
architecture-independent `Abs(width)` / `Pc(width)` semantics instead of raw
target relocation numbers. AArch64 admits only its six raw integer forms
(`ABS16/32/64`, `PREL16/32/64`), and `.eh_frame` field widths are selected by
architecture. Moved instruction, GOT, and TLS relocations still reject to a
full link. RISC-V remains excluded because relaxation can delete bytes and
violates the fixed-slot proof.

Three focused integration cases pin the boundary, each byte-compared with a
cache-disabled scratch link: a default-flags C leaf resize patches (including
symtab and FDE repair); a same-size edit outside an unchanged `BL` window
patches; moving a `CALL26` instruction relocation takes the full route. The
existing eight-test x86 incremental set remains green after the transplant
refactor.

The randomized differential soak gained a cross-Clang AArch64 static target.
Four seeds produced **480 AArch64 edit cycles: 124 patch, 356 conservative
full, zero byte divergence**. Including the existing x86 targets, that is
2,380 edit cycles in this round, all scratch-identical. The release workspace
suite is green (182 ELF integration tests); the full gate's 50 generated ELF
programs matched GNU ld and all eight 20-second fuzzers were clean. PE and
Mach-O differential tiers, musl self-host, and the external mold/sqlite corpora
were loud-skipped because this host lacks their toolchains/corpora; the in-repo
executable ICF corpus ran successfully. No package install was needed: Clang's
integrated AArch64 target is enough to assemble and byte-compare outputs, so
the absent cross-GCC and QEMU are not blockers.

Hyperfine, 50 runs on a 16 MiB AArch64 output with one same-size object edit:

| route | mean | range |
|---|---:|---:|
| AArch64 patch | 1.8 ms +/- 0.2 | 1.6-2.7 ms |
| forced full (`BALD_NULL=0 BALD_PATCH=0`) | 33.3 ms +/- 3.4 | 27.6-39.9 ms |

The new route is **18.50x +/- 2.89 faster** on that controlled shape. This is
not a claim about AArch64 project prevalence; it establishes that when the
proof admits an edit, routing around the full pipeline has material value.

## Update - 2026-08-10 (round 241): direct GC is slower, after exposing an unwind correctness bug

The routing audit found one plausible non-worker choice: small GC links could
skip the compact relocation-graph precompute and use `gc_sections`' retained
raw-relocation traversal. A temporary selector compared both implementations
inside one exact PGO executable at a fixed eight workers.

Correctness preflight caught the direct path dropping Rust's entire
`.gcc_except_table`: it accepted only PROGBITS `.eh_frame`, while Clang/rustc
emit `SHT_X86_64_UNWIND`. Direct GC armed 1 FDE with no conditional targets
instead of 29,545 FDEs with 5,029 targets. The type assumption is removed and
an `@unwind`/conditional-target integration fixture now passes; all six
workloads subsequently linked, executed, and were byte-identical between
strategies.

The frozen cold gate then rejected direct GC in its first 31-pair session.
Direct/control was 1.012 on the 1,020-relocation generated floor, 1.011 on
Toybox, 1.025 on generated C++, **1.095** on a 32,752-relocation generated
link, 0.983 but with a slower combined resolve+GC window on ripgrep, and
**1.108** on mold. Moving GC out of the fused resolve arm exposed more raw
scan/FDE time than it removed on every workload. The irreversible 3%
restraint failed, so session 2 and warm-cache timing did not run and no cutoff
was fitted.

The selector is removed, the unwind correctness fix remains, and production
keeps compact precomputed/fused GC universally. Full protocol, candidate
identity, phase medians, and artifact hashes are in
`routing/GC-STRATEGY-EXPERIMENT-{PLAN,RESULT}-2026-08-10.md`.

## Update - 2026-08-09 (round 240): Toybox exposes a single-pool sizing miss

The replacement untouched holdout built Toybox 0.8.11 at commit
`122bbe602f50b7fe747751370035f6fd55e674d0`. Its final link has 219 command
inputs but only a 2.1 MB estimate and 1.47 MB of direct object bytes. The
two-stage table correctly declines it, after which the established count rule
selects a single 13-worker pool.

Two 31-run/action sessions measured automatic at 11.418/10.887 ms and the
frozen best single-4 control at 8.823/8.686 ms. Equal-session regression and
regret are 27.38%; the worst session is 29.42%, decisively failing every frozen
performance gate. All 496 outputs executed as `toybox true` and retained one
hash.

This is independent of the late-archive rescue. Toybox is now training
evidence for the older single-pool count formula; no production rule changes
from one repository. The next offline audit must distinguish Toybox from W1
and the synthetic 201-input boundary using only pre-installation features.
Full results are in `routing/TOYBOX-HOLDOUT-RESULT-2026-08-09.md`.

## Update - 2026-08-09 (round 239): BusyBox holdout is uncollectable

The next untouched repository protocol froze BusyBox 1.37.0 at commit
`be7d1b7b1701d225379bc1665487ed0871b592a5` with an unmodified `defconfig`.
Its build fails before linking because `networking/tc.c` expects legacy CBQ
definitions absent from Ubuntu's installed `linux-libc-dev 6.8.0-101.101`
headers. No candidate ran and no timings were observed.

The protocol prohibited disabling an applet or patching the source after
inspection, so this is an uncollectable workload rather than a routing pass or
fail. Full details are in
`routing/BUSYBOX-HOLDOUT-RESULT-2026-08-09.md`.

## Update - 2026-08-09 (round 238): ship bounded archive rescue

The frozen endpoint-sample clause is now implemented in the automatic ELF
router. After the existing byte-large and 300-499-input clauses decline, a
first-32 mean of at least 32 KiB plus an unscaled, distinct first-32/last-32
sum of at least 24 MiB selects precreated `4 -> 12`. It adds at most 32 tail
metadata probes, and only when automatic routing is authoritative; explicit
thread controls, forced routes, and non-ELF links do not pay them.

Two new 31-run/action Git sessions selected `4 -> 12` throughout. Automatic
measured 21.350/21.056 ms against single-24 at 24.088/22.639 ms: 11.4% and
7.0% faster. All 248 outputs executed and retained the established hash. A
fresh 31-run/action Nginx confirmation stayed on single `8 -> 8` (9.140 ms
automatic, 9.199 ms explicit control) while the forced routes remained slower;
all 124 outputs executed with the established hash.

The retrained one-worker instruction gate passes, with W10 the largest
increase at +1.22% against a +1.50% limit. Eleven 61-pair existing-corpus A/Bs
all executed successfully and ranged from 0.932 to 1.012 paired-median
candidate/control. The full release, integration, differential, fuzz,
incremental-soak, self-host, and available corpus checks pass; optional SQLite
and macOS-only scale corpora skip loudly. Full results are in
`routing/ARCHIVE-RESCUE-IMPLEMENTATION-2026-08-09.md`.

## Update - 2026-08-09 (round 237): bounded archive rescue passes its Nginx holdout

The endpoint-sample candidate was frozen before cloning or inspecting Nginx
1.26.2. Its 129-input final link has a 4.8 MB production estimate and a
35,836-byte first-32 mean, but the raw distinct first-32 plus last-32 sum is
only 16.4 MB. The candidate therefore correctly retains the established
single eight-worker pool. A scaled head/tail estimate would have incorrectly
routed this link to 12 workers.

Two 31-run/action shuffled sessions measured the candidate/automatic at
10.835 and 10.344 ms versus 10.754 and 9.942 ms for the same explicit single-8
lifecycle. Equal-session mean regression and regret are 2.40%, and the worst
session is 4.05%, passing the frozen 3%/5% regression and 5%/10% regret gates.
The negative classification matters: forced precreated `4 -> 12` regressed by
13.61% and 25.15% in the two sessions. All 248 outputs executed as `nginx -v`
and were byte-identical within Bald.

This validates the candidate's restraint; its positive rescue evidence is
still Git, now part of the training set. The frozen protocol permits
implementation followed by the full correctness, PGO, and performance gates.
No production policy changed in this round. Full results are in
`routing/ARCHIVE-RESCUE-HOLDOUT-RESULT-2026-08-09.md`.

## Update - 2026-08-09 (round 236): naive order-independent estimates are unsafe

The first follow-up to Git tested the obvious local fix without changing the
linker: replace the first-64-input byte sample with head-32/tail-32, evenly
spaced 64, or all inputs until the 24 MiB decision. The captured-corpus audit
reproduced the production Git/CMake/bat estimates exactly.

Head/tail finds Git's late archives and changes 14.7 MB/single to 29.9 MB/12,
but it also changes bat from 12.8 MB/single to 26.7 MB/12 and W6/W8 from 5.0
MB/single to an inflated 272.5 MB/12. Even a full scan crosses 24 MiB on all
three known fallback shapes. W5, W10, and CMake retain their current actions.

The estimator and eligibility rule are coupled: the prefix's underestimation
currently protects known regressions as well as causing the Git miss. A safe
candidate needs another cheap feature and a new frozen repository. No runtime
policy change was accepted. The reusable audit is
`scripts/route-estimate-audit.py`; full results are in
`routing/ESTIMATOR-AUDIT-2026-08-09.md`.

## Update - 2026-08-09 (round 235): Git exposes an archive-estimation routing miss

The exact round-234 production policy was frozen before cloning or inspecting
Git v2.46.0. Its new C holdout has 143 command inputs and a 14.7 MB early byte
estimate, so the automatic policy retained its established 24-worker single
pool. Expansion then revealed 1,601 selected archive members and 76.7 MB of
input: the first-64-input estimator had sampled only the small builtin objects,
while four large archives sat near the end of the command.

Two sessions used 31 shuffled runs per action, Bald's internal total objective,
fresh outputs, cache/null/fork disabled, and executable/hash verification:

| session | automatic | single 24 | `4 -> 8` | `4 -> 12` | auto regret |
|---|---:|---:|---:|---:|---:|
| 1 | 25.015 ms | 23.996 ms | **22.129 ms** | 22.749 ms | 13.04% |
| 2 | 23.569 ms | 22.684 ms | 21.221 ms | **20.663 ms** | 14.06% |

All 248 outputs executed as `git --version` and shared one SHA-256. The frozen
gate fails on 4.07% mean regression versus its control and 13.55% mean / 14.06%
worst action regret. Automatic and control recorded the same single-pool
lifecycle, so their small unpaired median separation is noise (paired ratios
1.029 and 1.000); the reproduced signal is the 8-to-12-worker routed band.

No production threshold changes in this round. Git is now training evidence.
The next step is an offline head-and-tail/stratified estimator audit over all
existing corpora, then a separately frozen whole-repository holdout before any
new default. Full protocol and artifacts are in
`routing/GIT-HOLDOUT-{PLAN,RESULT}-2026-08-09.md`.

## Update - 2026-08-09 (round 234): skip the unused bootstrap pool on repeated warm relinks

The default two-stage router initially constructed both local pools before its
fast-relink proof. That preserved full-link executor ordering but wasted the
four-worker bootstrap pool whenever the proof returned `Null` or `Patch`.
Simply deferring it for every cache-loaded invocation improved null links while
regressing real changed-object full links about 2.5% internally, so that design
was rejected.

The accepted lifecycle uses one backward-compatible advisory bit in cache
header padding. Full links clear it; successful null and patch links arm it.
The first warm check after a full link therefore retains the established
post-first/bootstrap-check order. Repeated warm links run the stat proof in the
precreated post pool and only construct bootstrap after a `Full` verdict. A
missing/old cache or failed hint write selects the conservative path, and
explicit thread settings and forced experiments are unchanged.

Exact-profile interleaved results against round 233:

| workload | samples | paired candidate/control |
|---|---:|---:|
| W5 repeated null | 401 | **0.874** |
| W10 repeated null | 401 | **0.874** |
| W5 timestamp-churn null | 201 | **0.879** |
| CMake repeated null | 401 | 1.002 |
| W5 changed-object full link, wall | 201 | 0.999 |
| W5 changed-object full link, internal total | 201 | 1.003 |

Every changed-object sample classified as a full link, the two outputs were
byte-identical on every iteration, and their exit codes matched. Cache-off
full-link reruns were neutral (201-pair W5 0.982, W8 1.003); the broader 61-pair
check was W10 0.987, W6 1.000, CMake 0.980, and bat 0.965. The retained profile
SHA-256 is
`c3b52fb57e7a923f12c58d2e27b6ef9ffdf9499dd11c495a6bb78b31f6d4ba2e`;
the measured binary is
`89b032aae3e6991e4d375c9acc103880148dad2eda6dd30a3e3d94f14a923982`.

## Update - 2026-08-08 (round 233): default-on measured workload routing

The two-stage routing work is now active without an opt-in flag, behind a
production-baseline eligibility gate. On an at-least-12-worker host, a normal
ELF link uses a precreated `4 -> 12` route when its pre-expansion estimate is
at least 24 MiB with at least 16 command inputs, and `4 -> 8` for the measured
300-499-input byte-light band. All other shapes retain the existing single
pool. `--threads` and `RAYON_NUM_THREADS` remain authoritative single-pool
overrides; Mach-O and COFF are unchanged.

This safety envelope is necessary because the frozen holdout gate compared
actions *inside* the router, not the router with production. The first broad
default made bat ~6% slower at eight workers and also exposed regressions in
byte-light mold shapes. The 300-input lower edge is the first winning training
point (W5 has 301 command inputs), rather than a threshold tuned to bat's 293.

Final source-matched PGO default-vs-default A/B, 61 alternating samples per
workload, affinity 0-47, cache disabled, unique outputs, every output executed:

| workload | selected path | old median | new median | paired new/old |
|---|---|---:|---:|---:|
| W5 C++ debug | 4 -> 8 | 16.79 ms | 13.09 ms | **0.780** |
| W10 Rust debug | 4 -> 12 | 56.58 ms | 52.24 ms | **0.922** |
| CMake holdout | 4 -> 12 | 38.03 ms | 30.33 ms | **0.789** |
| W1 | single | 14.29 ms | 13.97 ms | 0.965 |
| W6 mold | single | 44.85 ms | 44.34 ms | 0.992 |
| W8 mold + GC | single | 41.90 ms | 42.04 ms | 0.983 |
| bat holdout | single | 67.86 ms | 68.24 ms | 0.988 |

The 9/61/201-input checks were neutral and all 1,220 final timed A/B outputs
executed.
The PGO corpus script now accepts host-specific corpus roots and skips the
optional musl case with a diagnostic when that sysroot is absent. The retained
profile SHA-256 is
`55c9cda54931773dcbc547230a93f720285bf135ae084b287eb766969a4b45df`.

## Update - 2026-08-08 (round 232): price the remaining phase barriers

Round 231 found that changing how Rayon waits in serial gaps cannot pay because
the gaps are short. This round followed the stronger direction: remove or
overlap the barriers themselves. As in rounds 229-231, the decision is about
mechanisms rather than whether the implementation happens to be upstream
Rayon, a close fork, or Bald-owned code.

Five correctness-checked traces per workload split the last pre-layout join
into its two internally parallel arms. Arm A is resolve-mid plus the fused GC
mark/drain and resolve-finish. Arm B is section classification plus the
SHF_MERGE scan/dedup that resolution does not consume. The exposed tail is the
per-run positive difference between the arms, not the sum:

| load | resolve/GC arm | classify/prescan arm | exposed join tail | layout | write |
|---|---:|---:|---:|---:|---:|
| W8 | 2.769 ms | 3.067 ms | 0.241 ms | 3.830 ms | 11.283 ms |
| W10 | 3.798 ms | 5.195 ms | 1.150 ms | 3.694 ms | 12.823 ms |

This is the only credible remaining pre-layout seam. Classification already
starts beside resolve; the merge prescan starts immediately after
classification and is invariant under the later GC sweep. Binning cannot pack
ordinary sections until GC has finalized the discard masks. Layout assignment
must finish before write because it produces every address, relocation target,
output offset and the file size. The final output unmap must remain synchronous
before the caller can execute the new file; round 164 already moved its
avoidable page-table work into parallel DONTNEED.

**A detached nested Rayon task is not a valid way to cross this join.** The
first throwaway version used `rayon::spawn`, a mutex result slot and
`yield_now` while consuming the result. It produced correct outputs in short
traces, then stalled on W8 sample 29. A closer temporary fork of the exact
locked Rayon 1.12.0/rayon-core 1.13.0 added a result-bearing spawn handle, a
movable completion latch, pool wakeups and Rayon's real
`WorkerThread::wait_until` helping loop. That still timed out on W8
iteration 39.

Environment-gated lifecycle stamps made the cycle explicit in a second
reproduction: the prescan job began on worker 4, its nested parallel scan
helped the pool, and worker 4 then entered the outer continuation's handle
join before the prescan job could set its result. All 13 process threads were
then asleep on futexes. In other words, nested helping can steal the dependent
continuation onto the unfinished producer's own stack. No better mutex, latch
or ordinary join handle fixes that dependency cycle. A fork would need
scheduler-aware task suspension/lineage (or a separate worker pool), which is
a substantially different scheduler mechanism for a measured ceiling of only
1.15 ms.

Two structured alternatives avoided that topology and were benchmarked
against the matched non-PGO control. Lower candidate/control paired median is
better; each row is 61 interleaved pairs and every measured output executed:

| structured candidate | W8 | W10 |
|---|---:|---:|
| derive merge inputs directly; classify and prescan as sibling join arms | 1.005 | 0.997 |
| classify a file and immediately scan its merge sections in the same parallel task | 1.008 | 1.018 |

The sibling-arm version survived 100 timeout-checked links on each workload;
the fused version survived 20 on each. Both produced byte-identical W8 and W10
outputs. The first successfully overlapped classification, but its additional
narrow section walk consumed the saved time. The second eliminated that walk
by pipelining per file, but disturbed the global fragment-scan balance and
lost, especially on W10. Neither cleared the plain-build gate, so a PGO
retrain would only fit noise and was not run.

**Mechanism-level conclusion:** there is no profitable coarse phase barrier
left to remove with a small Rayon fork or a local scheduling primitive. The
remaining join tail is real but too small to amortize the bookkeeping needed
to carry work across it, while the later layout-to-write and return barriers
are data/correctness dependencies. Carry none of the prototypes. The next
credible large-link work is to reduce the merge prescan/dedup itself or the
11-13 ms write body, not to rename the pool library or add a detached-task
abstraction.

## Update - 2026-08-08 (round 231): price idle gaps after the one-context change

Round 228's idle experiments predated round 230's one-context topology. That
was a material change to the scheduler model: the pool now receives one
outside job for the full link instead of 12-17 separately injected parallel
phases. This round therefore re-measured where idle work occurs and tested a
close Rayon fork that can distinguish active parallel work from the serial
gaps between it. This is a mechanism verdict, not a keep/replace-library
verdict.

Temporary instrumentation marked indexed iterator roots, direct joins and
executing scope jobs as active, while deliberately excluding the enclosing
full-link scope. Five correctness-checked traces per workload gave these
median shapes:

| load | active intervals | time outside active regions | longest gap | idle yields in gaps |
|---|---:|---:|---:|---:|
| musl | 15 | 23.6% | 189 us | 39.4% |
| W1 | 12 | 8.7% | 161 us | 31.6% |
| W5 | 12 | 5.9% | 168 us | 27.0% |
| W6 | 17 | 4.1% | 261 us | 18.6% |
| W8 | 16 | 3.5% | 301 us | 18.1% |
| W10 | 51 | 4.3% | 284 us | 18.2% |

The counters perturb absolute timings, so the useful facts are the shape and
classification: long links spend only 3.5-4.3% of the measured scope between
active regions, no observed gap exceeded 0.31 ms, but 15-18% of their steal
sweeps and about 18% of their idle yields occur in those gaps because every
otherwise-idle worker participates.

The first counterfactual re-ran simple sleep thresholds against a matched
stock-32 control on the new topology. Lower is better; every link was executed
and checked:

| idle yields before sleeping | musl | W1 | W5 | W6 | W8 | W10 |
|---|---:|---:|---:|---:|---:|---:|
| 0 (31 pairs) | 1.081 | 1.079 | 1.079 | 1.044 | 1.026 | 1.033 |
| 4 (31 pairs) | 1.011 | 1.029 | 1.053 | 1.003 | 1.016 | 1.007 |
| 64 (41 pairs) | 1.020 | 0.998 | 0.973 | 0.997 | 1.004 | 0.998 |

The apparent W5 result at 64 did not survive a 101-pair rerun (1.008).
Immediate parking is still decisively wrong, four yields is never a broad
improvement, and doubling the response window only moves noise and makes the
smallest link worse. Stock Rayon's 32 rounds remain the practical balance.

The stronger experiment was a phase-aware fork. A thread-local nesting guard
around iterator roots, joins and scope jobs maintained a pool-wide count of
active parallel operations. Idle workers kept the normal 32-round search
window while that count was nonzero, but advanced to the sleeping protocol
after either zero or four searches during a serial gap. This preserved
Rayon's indexed bridge, thief-splitting, LIFO deques, nested helping, latches,
panic behavior and wake protocol; only the decision of when to begin sleeping
changed.

| serial-gap searches | musl | W1 | W5 | W6 | W8 | W10 |
|---|---:|---:|---:|---:|---:|---:|
| 0 (41 pairs) | 1.024 | 0.996 | 0.990 | 0.999 | 1.000 | 1.006 |
| 4 (41 pairs) | 1.023 | 1.008 | 0.969 | 0.998 | 1.002 | 1.007 |

Neither variant is a corpus-wide wall win. Fifteen-sample descendant-cgroup
CPU ratios for the zero-search fork were likewise mixed
(musl/W1/W5/W6/W8/W10 = 1.12/0.98/0.99/0.99/1.02/0.97), and the deterministic
one-worker instruction changes on W1/W5/W6/W8 were all within the 0.02% floor.
The fork is not hiding a clear work-volume reduction.

A W6 syscall trace explains the neutral result. The zero-search fork reduced
sched_yield calls from 4,577 to 3,993 (12.8%), but futex calls rose from 92
to 630. The four-search fork made 4,244 yields and 683 futex calls. Parking
does remove idle polling in the intended gaps; those gaps are simply short
enough that repeated park/wake transitions replace the saved work and expose
wake latency to the next parallel region.

**Mechanism-level conclusion:** round 230's enclosing scope was the useful
topology specialization. It did not make a phase-aware idle fork profitable.
Carry neither the fork nor its instrumentation. Rayon's current 32-round
idle response is locally appropriate for Bald's sub-0.31-ms phase gaps; a
lower-power/server mode could make a different CPU/latency trade, but it would
not be a faster default linker. The remaining large-link opportunity is to
overlap or eliminate the barriers themselves, not tune how workers wait
between them.

## Update - 2026-08-08 (round 230): retain the useful mechanisms, remove the repeated pool boundary

Round 229 still framed the result too much as "keep or replace Rayon". Library
identity is not the optimization target: a close fork is completely acceptable
if Bald needs different semantics. The actionable question is which mechanisms
to retain and which control-plane costs to specialize.

The instrumented model suggested two specializations. Both were built against
the exact locked source, including the one that naturally wants a fork.

**A scope-job arena is not useful with Bald's allocator.** A transparent
`rayon-core` fork replaced each boxed `Scope::spawn` job with heterogeneous
storage in a scope-owned bump arena, first mutex-protected and then sharded
lock-free by worker. It preserved the existing deques, stealing, scope latch,
borrowed lifetimes and panic propagation. The premise was wrong for this
binary: Rayon's `Box` already goes through Bald's magazine allocator, so a
small job allocation/free is a thread-local size-class pop/push rather than
glibc. The lock-free fork was flat-to-worse in 61-pair wall tests (W8 1.004,
W10 1.007 candidate/control) and changed one-worker Ir by W8 -0.03%, W10
+0.01%. There is no allocation seam worth carrying here.

**One enclosing pool execution context does pay.** The full ELF link, after
the null/patch fast path has declined and the correctly-sized pool exists, now
runs as the body of one outer `rayon::scope`. No task is spawned into that
scope; it is Rayon's public enter-the-pool operation. All nested iterators,
joins and dynamic scopes then enqueue directly from a worker instead of the
main thread injecting a fresh top-level job and waiting at every parallel
phase. Instrumentation changes W6 and W10 from 16 external pool entries to
one. The useful iterator splitting and steal policy are untouched.

After retraining PGO, final paired wall results were W1 -2.7%, W6 -1.9%, W10
-1.2%, musl -0.7% and W8 flat (-0.1%). W5's loaded-box 61-pair row disagreed
with its min/median; a 101-pair rerun resolved at -1.5%. The deterministic
one-worker instruction gate also passes:

| load | candidate vs previous PGO binary |
|---|---:|
| W1 | +0.26% |
| W5 | -0.10% |
| W6 | +0.11% |
| W8 | +0.15% |
| W10 | +0.59% |
| musl | -0.62% |
| W6 null | -0.24% |

The full workspace suite passes (386 tests, one ignored). The result is a
mechanism-level decision, not a library verdict: retain indexed collection,
thief-splitting, LIFO deques, nested helping and the responsive idle window;
specialize Bald's execution topology so those mechanisms live under one
long-lived link task. Stock Rayon already exposes enough to do that. If the
outer scope's once-per-link setup ever becomes measurable, the justified fork
would be tiny — expose `rayon-core`'s private `in_worker` operation directly —
not replace its iterator or scheduling data plane.

## Update - 2026-08-08 (round 229): what Rayon actually does for Bald

Round 228 answered the library-replacement question from the outside. This
round instrumented the exact locked versions (`rayon 1.12.0`, `rayon-core
1.13.0`) and followed every Bald operation through the scheduler. The result
is more specific: several mechanisms look extravagant in isolation, but only
one remains a plausible Bald-specific target, and it is not the iterator
bridge.

### The execution model we actually use

- The main thread is outside the pool. Each top-level `install` puts one
  stack-backed job in Rayon's global injector and waits on a latch. A worker
  takes it; nested Rayon calls made by that worker execute directly. There are
  only 12-17 such outside entries in a full link.
- Every Bald parallel iterator observed was **indexed**. The indexed bridge
  starts with a split budget equal to the worker count, bisects the producer,
  pushes the right half as a stack job, and executes the left half inline.
  Ordered collection is retained because the consumer is split into disjoint
  output ranges. None of the measured links entered Rayon's unindexed bridge.
- The policy is thief-splitting. A subtree actually stolen by another worker
  replenishes its split budget to the worker count, allowing that worker to
  expose more parallelism. `with_min_len` is the only hard grain bound; almost
  all Bald roots use its default of one.
- A steal attempt checks every other worker deque, beginning at a random
  victim, before checking the global injector. After an unsuccessful work
  search an idle worker yields 32 times, announces itself sleepy, and then
  blocks on the pool condition variable.
- `rayon::join` uses stack jobs. `Scope::spawn`, needed by GC reachability and
  archive-parse pipelining, instead boxes a `HeapJob`, pushes it locally (or
  injects it if called externally), and accounts it against the scope latch.

Temporary relaxed-atomic counters measured the following representative
links. Counts are schedule-sensitive, so these are shape measurements rather
than performance baselines:

| load / workers | indexed roots | leaves | <=1-item leaves | steals | victim probes | idle yields | scoped heap jobs |
|---|---:|---:|---:|---:|---:|---:|---:|
| musl / 4 | 27 | 712 | 460 | 145 | 7,104 | 2,199 | 0 |
| W1 / 8 | 25 | 7,957 | 3,163 | 882 | 36,630 | 4,844 | 0 |
| W6 / 12 | 53 | 14,428 | 6,867 | 1,745 | 191,678 | 16,592 | 0 |
| W8 / 12 | 57 | 13,764 | 6,831 | 1,850 | 145,396 | 12,464 | 411 |
| W10 / 12 | 215 | 14,377 | 7,081 | 2,469 | 183,289 | 15,389 | 1,065 |

One split maps almost exactly to one `join`. The largest task trees on W6 are
the 62,376-global layout/dynamic/relocation passes, the 9,391 merge-fragment
passes, and many 760-file passes; each stolen branch can expose a fresh wave
of work. The 191k victim probes are mostly failed searches while the pool has
no immediately stealable task, not 191k delays on the critical path.

### Which apparent inefficiencies survive a counterfactual

**Tiny stolen leaves are load balancing, not gratuitous overhead.** A matched
local Rayon changed only `LengthSplitter`: a stolen range below 16 items kept
its remaining budget instead of replenishing it. It did reduce some singleton
leaves, but 31-pair wall A/Bs read musl 1.013, W1 0.992, W5 0.984, W6 1.036,
W8 1.023 and W10 1.007 (candidate/control paired median; lower is better).
The large irregular links need the fine tail. A global `min_len` or custom
coarse scheduler would trade away useful balance, agreeing with the earlier
archive `with_min_len` sweep whose best direction inverted by workload.

**One-worker splitting is genuinely redundant, but immaterial.** With one
worker W6 created 84 indexed splits for 50 roots and 134 leaves. Starting the
split budget at zero for a one-worker pool removed all 84, but callgrind moved
only 376,121,301 -> 376,042,440 instructions (-0.021%) and wall time had no
reliable win. This is a real Rayon edge inefficiency, below the threshold for
carrying a fork.

**The empty searches are real CPU consumption, but naïve fixes lose wall
time.** Full-deque victim scans explain the high probe/steal ratio; the
yield-then-condvar policy explains the idle calls at every phase boundary.
Round 228 already tested prompt blocking and PAUSE-based waits: both lost
because the apparent waste is also the pool's phase-to-phase response window.
A lower-power/server-oriented mode could make a different trade, but it is not
a faster linker scheduler.

**Top-level injection is low-count but structurally testable.** The measured
12-17 operations per link put a hard bound on their direct instruction cost,
and the PGO-retrained `use_current_thread` experiment showed no large-link
win. Keeping the entire link inside one worker context is a different
experiment because it also removes every intervening inject/wait transition;
round 230 tests it. Replacing the pool still cannot remove Bald's post-fork
thread creation.

**Scoped jobs are the remaining mechanism to price, not a library verdict.**
W8 and W10 create hundreds to about a thousand boxed jobs in two places: GC's
batch-64 asynchronous reachability traversal and archive parse prefill. Both
deliberately need dynamic scoped spawning; flattening either to an indexed
iterator would restore the barriers those designs removed. Round 230 tests the
natural fork specialization rather than leaving it as speculation.

**Mechanism-level conclusion:** retain the indexed bridge and adaptive
scheduler until a measured specialization beats them. Call-site grain bounds,
task storage, pool entry and the phase graph remain independently replaceable;
none requires treating the upstream crate boundary as sacred.

## Update - 2026-08-08 (round 228): replacing Rayon is a measured no

Rayon is visible everywhere in the source (49 `par_iter` sites, 14
`into_par_iter`, seven `par_chunks`, six `par_iter_mut`, nested `join`s and
scoped tasks), so the right question was not whether another pool can run a
closure. A replacement has to preserve ordered indexed collection, nested
fork/join, scoped borrowing, panic propagation, and the one-thread "help while
waiting" guarantee used by the resolve/GC handoff. Crossbeam's deque supplies
the queue primitive, not those semantics; a generic thread pool supplies less.

This round tested the scheduler hypotheses behind a custom pool while leaving
the iterator bodies fixed:

- **Prompt blocking is uniformly worse.** A local Rayon-core build shortened
  the idle window from 32 yields to one. Across 21 interleaved pairs, candidate
  paired medians were musl 1.061, W1 1.085, W5 1.142, W6 1.045, W8 1.040 and
  W10 1.055 (candidate/control; lower is better). Four yields remained worse
  on every row except noisy W10: 1.082/1.063/1.053/1.053/1.037/1.009. The
  active window is phase-to-phase latency, not merely waste.
- **Replacing `sched_yield` with PAUSE moves rather than removes the cost.**
  On W6 it removed 4,928 traced `sched_yield` calls, but the shorter effective
  idle delay made workers enter the blocking protocol repeatedly: futex calls
  rose from 195 to 8,546. Batched PAUSE variants were neutral-to-worse in wall
  time, with W6 minima 4-5% behind in the cleanest windows.
- **Making the installing thread Rayon worker 0 does not pay.** This removes a
  spawned worker and the top-level inject/block handoff. A mandatory PGO
  retrain removed the initial false 5-10% regression, after which the
  deterministic gate read W1 -0.03%, W5 +0.29%, W6 +0.92%, W8 +0.83%, W10
  +0.84%, musl -0.14%, and W6 null -1.35%. Wall time had no consistent win.
  Saving the null-path handoff is not worth adding work to every large link.
- **FIFO/breadth-first scheduling is structurally wrong here.** W1 regressed
  29% and W5 14%; W6 overflowed a worker stack. Bald's nested joins require
  depth-first execution both for locality and to bound live recursion.

The older instruction profile already bounded Rayon's true bridge/core cost
at about 360k instructions (1.3% on that link); large-looking bridge frames
contained bald's inlined loop bodies. Nothing in the now-larger workload has
produced contrary evidence. A bespoke scheduler would therefore introduce the
largest new unsafe concurrency surface in the linker to chase a sub-percent
ceiling, while the measured idle-policy alternatives lose 3-14%.

**Decision: retain Rayon.** Reconsider only with a profile that attributes a
material share (set the bar at 5%) to external scheduling code at a fixed
thread count, or with a process model that can keep a pool alive across links.
The current early-fork design necessarily creates every worker after the fork,
so changing pool libraries cannot erase thread startup.

## Update - 2026-08-08 (round 227): retrain PGO; beat Wild at max-core Rust release

Round 226's apparent remaining loss was not reproducible. Its nine-pair,
16-thread Rust-release row ran under host load 8.96 and reported Wild/Bald
0.834 with an interval that crossed parity. A focused 61-pair rerun of that
exact Bald binary instead put Bald ahead by 1.070x, again with a wide interval.
The honest conclusion was noise, not that Wild owned this row.

The audit then found a real artifact bug. Cargo fingerprints
`-Cprofile-use=<path>`, but not changes to the profile bytes at that path.
Retraining in place could therefore reuse release objects carrying an old LLVM
`ProfileSummary`; depending on which objects rebuilt, ThinLTO either consumed
stale optimization data or failed on conflicting summaries. The PGO build
stamp was an empty timestamp, so neither the scorecard nor the instruction
gate could prove that the binary matched the recorded profile hash.

`build-pgo.sh` now stores the profile's SHA-256 in the stamp and cleans the
release profile exactly when that content hash changes. Repeated builds with
the same profile remain incremental. The scorecard and performance gate reject
a missing or mismatched profile/stamp pair. A clean rebuild from the previously
committed profile confirmed the issue: it produced Bald
`1bc37b56e10b5c7e3264b114019195f0cc8002a32f6e44f3208e4ce21217047b`,
not round 226's recorded `e2aa845f...` artifact.

Retraining the fixed current source on the canonical six-workload corpus made
the profile reproducible and improved deterministic work on every full-link
instruction row versus that clean committed-profile build:

| workload | instruction delta |
|---|---:|
| W1 | -0.89% |
| W5 | -0.30% |
| W6 | -1.09% |
| W8 | -0.63% |
| W10 Rust debug | **-1.77%** |
| musl | **-4.10%** |
| W6 null relink | +0.04% |

The target result is from 61 fresh-output, alternating pairs at 16 threads.
Rust release is held out: its exact invocation is not in the PGO training
corpus, so this is evidence of generalization rather than reporting the
training row.

| linker | median ms | minimum ms | median CPU ms | peak MiB |
|---|---:|---:|---:|---:|
| **Bald** | **15.52** | **13.97** | **119.85** | 153.02 |
| Wild | 18.21 | 16.01 | 156.55 | **132.52** |

Wild/Bald is **1.174x [1.093, 1.266]**: Bald uses about 14.8% less
wall-clock time and 23.4% less total CPU, while Wild retains the lower
peak-RSS result. Bald binary:
`38242a7c228cfff03649f9637c6a1e7b9a0c34bd7899d1f2f3c6967a819a41ef`;
PGO profile:
`d8a121bddec196b76d0a8b4d96f0086d33aaca9748b95d9aa04eeabad7357495`.

## Update - 2026-08-08 (round 226): replace the scoreboard with a falsifiable scorecard

The old `bench-vs-all.sh` was not a competitive benchmark. It reused the same
Bald output with caching enabled, then reported best-of-N: later Bald samples
could be null relinks while Wild still performed full links. It also covered
only a narrow synthetic/static set and accepted selectable object/run counts.
It has been replaced by `scripts/bench-scorecard.py`; the old name is now a
no-argument compatibility alias.

There is one fixed protocol:

- six PGO-trained workloads and seven held-out workloads (C++ release and
  function sections, Rust release, a GC'd DSO, and 1/25/100% extraction from a
  1,200-member archive);
- 15 interleaved paired rounds, unique outputs, `BALD_CACHE=0`, direct exec,
  output execution/call verification, and recursive input fingerprints;
- matched 1/4/all-CPU sweeps on five representative workloads plus a
  one-object edited relink;
- linker/verification/build environments scrub ambient Bald, Wild, Rayon,
  loader, allocator, compiler, and Cargo profile overrides;
- exact commits, binary/PGO hashes, toolchains, CPU affinity, start/end load,
  total descendant CPU, sampled aggregate RSS, output size, and every raw
  sample in `/tmp/bald-scorecard.json`;
- Wild-median/Bald-median ratios, paired bootstrap intervals per row, and
  paired-bootstrap intervals for each equal-workload geomean.

The new DSO row immediately found a real correctness bug: `--shared
--gc-sections` discarded externally visible definitions because a DSO has no
entry-point reachability root, then emitted their dynamic symbols as absolute
zero. Default/protected final definitions are now shared-link GC roots.
The focused regression, the complete release suite (174 ELF integration tests
plus the workspace), and 2,966 DSO-fuzzer cases pass. Against the exact
pre-fix PGO binary, the instruction gate was +0.00% on W6/W8/W10 and at most
+0.17% on any full-link row.

Clean scorecard provenance: Bald `1702e50`,
`e2aa845fdfd4c79851f78ad1f9fdd3801a852d788e2226e5b613178e5a9439e4`;
Wild `a94adbeef5f8280ee86e2c9168b705bf46cd1807`,
`b55040288b35833f49ee39483511319162b34345fbbc7b230ed80973a0736fcd`;
Intel i9-14900K, CPUs 0-15. Host load was high but recorded (8.96 -> 7.00);
the interleaved result therefore reports medians and uncertainty, not minima.

| workload | set | Bald median ms | Wild median ms | Wild/Bald [95% CI] |
|---|---|---:|---:|---:|
| musl | trained | 3.28 | 5.52 | 1.683 [1.623, 1.819] |
| W1 | trained | 7.25 | 15.12 | 2.084 [1.883, 2.132] |
| W5 | trained | 7.00 | 9.57 | 1.366 [1.335, 1.494] |
| W6 no-GC | trained | 27.95 | 33.63 | 1.203 [1.143, 1.231] |
| W8 GC | trained | 28.35 | 33.96 | 1.198 [1.165, 1.224] |
| W10 Rust debug | trained | 31.56 | 39.48 | 1.251 [1.202, 1.286] |
| W7 function sections | held-out | 7.29 | 9.46 | 1.298 [1.275, 1.445] |
| C++ release | held-out | 4.76 | 7.38 | 1.549 [1.389, 1.595] |
| Rust release | held-out | 18.01 | 23.71 | 1.317 [1.259, 1.405] |
| shared DSO | held-out | 4.61 | 6.57 | 1.425 [1.318, 1.484] |
| archive 1% | held-out | 3.05 | 4.51 | 1.475 [1.371, 1.677] |
| archive 25% | held-out | 3.11 | 4.81 | 1.548 [1.435, 1.575] |
| archive 100% | held-out | 3.98 | 5.37 | 1.349 [1.305, 1.452] |

The trained equal-workload geomean is **1.433x [1.405, 1.463]**; the held-out
geomean is **1.420x [1.386, 1.457]**. The edited relink is 1.631x. Scaling
shows the next target clearly: at 16 threads Rust release was 0.834x (interval
crosses parity) and archive-100 was 1.019x. Bald's advantage is decisive at
1-4 threads and in the default-policy aggregate, but max-core efficiency is
not yet a universal win. This is one host; the script explicitly says that a
broad hardware claim requires the identical command on another CPU family.

## Update — 2026-08-08 (round 225): put archive member names in the link arena

The archive parser formed `archive(member)` with a distinct heap-allocated
`String` for every member. Those strings are intentionally retained for the
link, so the general allocator's per-allocation bookkeeping bought no useful
lifetime management.

`join_member_name` now writes both existing UTF-8 components and the two
punctuation bytes directly into one exactly-sized bump-arena allocation. There
is no user option, threshold, or alternate algorithm.

Matched plain builds, one worker, output byte-identical:

| workload | round 224 | round 225 | delta |
|---|---:|---:|---:|
| W6 | 376,157,794 | 376,160,108 | +0.00% |
| W8 | 445,124,610 | 445,119,503 | -0.00% |
| W10 | 548,801,390 | 548,686,100 | -0.02% |
| musl | 4,979,919 | 4,901,617 | **-1.57%** |

The exact round-224 and round-225 source-matched PGO binaries pass the
seven-row gate: W1 -0.20%, W5 -0.05%, W6 -0.11%, W8 +0.00%, W10 +0.49%,
musl **-1.56%**, and W6 null -0.33%. W10's small PGO-layout increase does not
survive native measurement: paired medians are 0.994 on W6, 1.002 on W8 and
0.998 on W10. The ~2 ms musl link is below this host's wall-clock resolution,
so its stable deterministic instruction reduction is the useful result.

W10 remains byte-identical with SHA-256
`d25a2e08c0ddfec06e249ef83133937e5fdce9e562a6bb09031cae9e1aa2a503` and
executes. The full suite is green, and the archive fuzzer is clean over
5,296 malformed inputs. The source-matched profile SHA-256 is
`c427b3587d67a7c64ad9f0286b9cce4ca062b4f74439ecdab60073cdd53547a1`.

## Update — 2026-08-08 (round 224): fuse archive name discovery and hashing

Round 223 stopped hashing extracted globals twice, but still left two passes
over each archive member's string table: `scan_member` found every terminating
NUL while constructing the lazy summary, then resolution revisited every name
to build the two hashes. Round 224 builds parser-native `GsymMeta` at the first
visit, while the string table is hot, and carries it through `MemberUnit` and
`LoadedFile`. Resolution now only indexes and retains those rows; the full
parser continues to consume the same metadata when the member is extracted.

This is one fixed algorithm, not another gate or tuning option. It also keeps
the row alignment established in round 223, so weak undefineds remain explicit
extraction no-ops and every ELF global has exactly one metadata row.

Matched plain builds, one worker, output byte-identical:

| workload | round 223 | round 224 | delta |
|---|---:|---:|---:|
| W1 | 36,480,405 | 36,468,528 | -0.03% |
| W6 | 376,377,024 | 376,157,794 | -0.06% |
| W8 | 445,255,024 | 445,124,610 | -0.03% |
| W10 | 549,654,727 | 548,801,390 | -0.16% |
| musl | 5,098,578 | 4,979,919 | **-2.33%** |

The exact round-223 and round-224 source-matched PGO binaries pass the
seven-row same-run gate on every real workload: W1 -0.68%, W5 -0.56%, W6
**-1.57%**, W8 -1.36%, W10 -0.91%, musl **-1.59%**, and W6 null +0.00%.
Production-default paired medians are 1.005 on W6, 0.994 on W8, 0.999 on W10,
and 0.970 on musl; the two small-link signals are below this host's timing
noise, while the archive-heavy wall-time result agrees with the instruction
reduction.

W10 remains byte-identical with SHA-256
`d25a2e08c0ddfec06e249ef83133937e5fdce9e562a6bb09031cae9e1aa2a503` and
executes. The release suite is green, and the archive fuzzer is clean over
9,353 malformed inputs. The source-matched profile SHA-256 is
`7c0cc8788433754b867c8028432e93c401425327f1019b34201fdc6f9acc628a`.
## Update — 2026-08-08 (round 223): hash extracted-member globals once, not twice

The archive summary pass already found every global name and the extraction
fixpoint already hashed those names in parallel. When a member was selected,
the full object parser nevertheless walked the same string table and hashed
every global again to build `GsymMeta`. W10 extracts 747 members / 96.3 MB, so
that discarded work was a complete second symbol-name pass over nearly the
entire Rust link.

The reason the old lead stalled was subtle: `scan_member` deliberately omitted
weak undefined symbols because they cannot pull an archive member, so its rows
did not line up with the ELF global-symbol table. The fix is to retain an
explicit `WeakUndef` no-op row. The summary is then exactly parallel to the
parser's globals. Resolution now hashes directly into parser-native
`GsymMeta`, uses that compact slice for its lazy table and drain, and retains
the same slice in the existing preparsed slot for the full parser. The parser
accepts it only when the row count exactly matches; otherwise it takes the old
hashing path. Weak undefineds remain extraction no-ops, including in LTO.

This adds no user option or tuning surface. Ordinary eager objects and small
archive materialization keep their original parse path. That last separation
matters: the first implementation routed every object through the new wrapper,
which preserved the W10 win but perturbed PGO/code placement on W1/W6/W8. The
final form confines the new API to extracted members.

Matched plain builds, one worker, output byte-identical:

| workload | round 222 | round 223 | delta |
|---|---:|---:|---:|
| W1 | 36,518,941 | 36,466,851 | -0.14% |
| W6 | 377,275,038 | 376,377,024 | -0.24% |
| W8 | 446,342,688 | 445,255,024 | -0.24% |
| W10 | 559,710,147 | 549,654,727 | **-1.80%** |

A full-corpus source-matched PGO retrain passes the seven-row same-run gate.
PGO layout trades a few more retired instructions on the general rows for the
archive-heavy reduction: W1 +0.11%, W5 +0.41%, W6 +0.76%, W8 +0.60%, W10
**-0.97%**, musl **-1.40%**, W6 null +0.53%. Native production-default pairs
resolve the apparent W6/W8 conflict in the useful direction: candidate/control
paired medians are 0.996 on W6 and 0.990 on W8; W10 is unresolved at 1.007 on
this host while its deterministic work falls 0.97%.

W10 remains byte-identical with SHA-256
`d25a2e08c0ddfec06e249ef83133937e5fdce9e562a6bb09031cae9e1aa2a503` and
executes. The release suite is green, and the archive fuzzer is clean over
16,124 malformed inputs. The source-matched profile SHA-256 is
`fcccd2f5b2cb36add7a61258838e83ba69a15b6148e22a606f5ca87ca3d65620`.

## Update — 2026-08-08 (round 222): `apply_relocations` is not a pile of uncollected 1% wins

Round 124 left this standing as the largest reducible item — 16.9% of the
link, ~51 Ir across 1.69M relocations, "a series of ~1% wins rather than a
structural one. Worth doing, but only with an instrument that can see 1%."
It has sat there since. Profiled it properly (W10: 1,675,532 relocations at
~72 Ir each, 22% of the link once the 17.8M inlined from `layout-types` and
the bounds/Option/ptr overhead are counted), and **the framing was wrong.**
The instrument was never the blocker — Ir always sufficed. The wins are not
uncollected; they are load-bearing.

The loop already carried four rejected attempts with measurements (software
prefetch, carrying section bytes in `Job`, a per-symbol resolution cache,
hoisting the PC32/PLT32 arm). Three more are now closed, and the first is a
soundness trap that looks like an easy win:

1. **Replacing the `sym_idx >= values.len()` guard with an unchecked index**
   — 2 Ir on every relocation, 0.62% of W10, and the comment above it says
   the bound is `obj.symbols.len()` by construction. It is still unsound.
   `parse_impl` validates symbol indices **only** for relocations whose
   target has SHF_ALLOC; non-alloc targets — the DWARF flood, 88% of all
   relocations on a -g C++ link — are deliberately exempt *because*
   `apply_relocations`, gc's `target_of` and the -r rewriter each check per
   relocation. Validating them at parse was measured at ~1M instructions and
   ~65k cache misses and rejected. Removing this guard makes 88% of
   relocations an unchecked index on untrusted input. The reasoning lives in
   `bald-input`, three crates from the loop, so it is now repeated at the
   guard itself.

2. **Folding `R_X86_64_NONE` into the match** to drop its pre-test (also
   0.62%). The match's fallback bails on unknown types, so NONE needs an
   explicit arm — but reaching it runs the symbol bounds check and the
   `DEFERRED_VALUE` test first, so a NONE relocation naming a deferred
   symbol would start failing links that link today. The early `continue` is
   what makes NONE cost nothing but its test.

3. **The merge-fragment bucket geometry**, the one lead that needed data
   rather than reading. `map_offset_prepared`'s forward walk is 1.63% of W10
   and `build_bucket` 1.81%, and narrowing the window trades one against the
   other. Swept 4..8 on matched plain builds rather than fitted:

| shift | w5 | w6 | w8 | w10 |
|---|---:|---:|---:|---:|
| 4 | 47,724,859 | 377,321,713 | 446,377,776 | 571,213,960 |
| 5 | 46,769,048 | **377,208,146** | **446,254,161** | 562,001,359 |
| 6 | 46,292,092 | 377,269,763 | 446,326,200 | **559,688,300** |
| 7 | **46,159,427** | 377,523,239 | 446,572,134 | 562,809,615 |
| 8 | 46,324,130 | 378,071,582 | 447,145,371 | 571,913,751 |

The workloads disagree, which is the point: W10 has a true minimum at 6 with
both neighbours 0.4-0.6% worse, W5 would prefer 7 by 0.29%, and W6/W8
nominally prefer 5 by 0.016% — flat, because the mold self-link has no
debug-string flood to make the walk matter. No global value is optimal
everywhere and 6 is already the right one. Sampling only W5 would have
"improved" it to 7 and cost W10 0.56% — rounds 120 and 133 in a new place.
The table now sits at the constant's declaration so it is not re-fitted.

No code changed this round; the loop and the constant are untouched. What
changed is that the standing "worth doing" is retracted and three more
avenues are closed with their reasons, one of them next to the code it would
have broken.

## Update — 2026-08-08 (round 221): anyhow's success-path cost is real, and PGO already eats it

Prompted by a report that `anyhow` carries surprising performance penalties,
with `thiserror` proposed as the replacement. The first half is true here and
worth recording; the second does not follow.

`--separate-callers=2` put all of anyhow's musl cost in `context.rs`, and 96%
of it in two callers: `scan_member` (12,054 Ir) and `parse_archive`'s closure
(10,736), both per archive member — so this is success-path plumbing, not
error construction. Five of the seven sites take an **Option** receiver, where
`with_context` is doing double duty: converting `Option -> Result` *and*
attaching a message. An Option carries no source error, so nothing is chained
and `let ... else { bail!(...) }` is exactly equivalent:

```rust
    let Some(b) = data.get(off..off + 8) else { bail!("{name}: truncated") };
```

Messages are byte-identical. The other two (`member_name`, `mmap_input_meta`)
take a Result, where `with_context` genuinely preserves the underlying error
as the source; rewriting those would drop the cause from the diagnostic to buy
a rounding error, so they keep anyhow.

**The two instruments disagree, and the disagreement is the finding:**

| | musl |
|---|---:|
| matched plain builds | 5,196,968 -> 5,183,434 (**-0.26%**) |
| PGO gate, shipping | 4,822,887 -> 4,819,784 (**-0.06%**) |

The plain build confirms the mechanism — 13,534 instructions gone, 59% of what
anyhow cost at those sites. But the shipping build keeps only an eighth of it:
**PGO inlines the Context conversion away on its own.** And 0.06% is inside
musl's own layout-noise floor of ±0.37% (round 218), so in the configuration
that ships, this change is not distinguishable from noise. It is committed as
a neutral cleanup that helps non-PGO builds, not as a win. Every other
workload is flat: w1 +0.03%, w5 -0.02%, w6 +0.00%, w8 +0.00%, w10 +0.08%.

**So the `thiserror` migration is priced and declined.** Its ceiling is
anyhow's entire self-cost — 0.47% of musl, 0.02% of W6/W8/W10 — of which PGO
already collects seven eighths, leaving ~0.06% on one workload to chase across
32 files and 35 crates. It would also work against itself: `anyhow::Error` is
a thin pointer, so `Result<&[u8], anyhow::Error>` is 16 bytes, while a
concrete enum carrying the archive name and offset these messages interpolate
measures 40 — every hot Result widening 2.5x on the exact per-member path
being optimised. Worth noting the classic anyhow footgun is already absent:
every site uses the lazy `with_context(|| format!(...))`, never the eager
`context(format!(...))` that formats a String on success.

Release suite green (385 passed, one ignored); archive fuzzer clean over
14,765 runs.

## Update — 2026-08-07 (round 220): size the COMDAT dedup table from the counts parse already has

Auditing what the external dependencies actually cost turned up only one with
a real share — `hashbrown`, at 1.98% of musl, 2.83% of W5, 2.33% of W6 and
3.47% of W10 — and most of that is bald's own hash/eq closures inlined into
its probe loops rather than hashbrown's logic. (The same attribution trap as
the `rayon::...::helper` frames, which live in *bald's* source files: a
dependency's cost is the code under `registry/src/`, not the generic that
inlined yours. Note also that `std`'s `HashMap` vendors its own hashbrown,
another 1.03% of W10 that a per-crate accounting never sees.)

What was reducible was `reserve_rehash` — 0.94% of W6 across both copies.
`--separate-callers=3` put the largest single share in COMDAT phase A, which
built its per-shard signature table with `HashTable::new_in` and grew it from
empty. A C++ link carries tens of thousands of groups (66k on the mold
self-link), so each shard climbed the doubling ladder, and every step rehashes
and reinserts every entry that survived the previous one.

The size was already known. Occurrences routed to a shard bound the distinct
signatures it can hold, and parse records each file's per-shard range in
`comdat_offsets`, so the bound is one subtraction per file — no threshold, no
fitted constant, no sampling. Just `with_capacity_in`.

| workload | round 219 | round 220 | delta |
|---|---:|---:|---:|
| w1 | 36,814,171 | 36,819,286 | +0.01% |
| w5 | 46,005,785 | 46,041,303 | +0.07% |
| w6 | 365,708,735 | 363,732,113 | **-0.54%** |
| w8 | 426,967,165 | 424,994,935 | **-0.46%** |
| w10 | 539,341,430 | 539,430,600 | +0.01% |
| musl | 4,814,416 | 4,814,411 | +0.00% |
| W6 null relink | 1,715,168 | 1,711,195 | -0.23% |

Matched plain builds agree and are the confirmation that matters: W6
379,466,851 -> 377,290,275 (-0.57%), W8 448,544,973 -> 446,345,753 (-0.49%).
The 2.18M instructions removed from W6 match the 2.17M that
`--separate-callers` attributed to this exact site, which is the check that
the mechanism is the one that was measured rather than a coincidence at the
same magnitude. The gain is confined to the COMDAT-heavy links by
construction: W5's 300 TUs carry few groups, and musl none.

Outputs byte-identical: W6 and W8 compare equal between arms and W10 still
hashes `d25a2e08c0ddfec06e249ef83133937e5fdce9e562a6bb09031cae9e1aa2a503`.
Release suite green (385 passed, one ignored).

Deliberately not extended to the other rehash site. `bald_reloc::scan_file`
dedups with `FxHashSet::default()`, and its length is a terrible capacity
hint: the mold self-link offers 159,555 import references for 296 distinct
ones, so `with_capacity(len)` would allocate three orders of magnitude too
much and pay it back in faults. The COMDAT table is worth sizing precisely
because occurrences and distinct entries are the same order there.

## Update — 2026-08-07 (round 219): the `memchr` dependency, down to one call and then none

`memchr` had been squeezed out of every hot path without anyone removing it.
Two call sites remained. The one in `bald-layout-bin` is inside
`#[cfg(not(target_pointer_width = "64"))]` and never compiles here — the
64-bit merge-string path replaced it long ago with a fused scan that finds the
NUL and computes the FxHash in one pass. The only live one was in
`scan_member`, parsing archive member symbol tables, reached through a wrapper
whose comment still claimed symbol-name lookups "run over long mangled Rust
names all over the link". They had not for a long time: object symbol names go
through `c_str_hash2` -> `nul_len`.

It was not free. On musl — the archive regime — the three `memchr` frames cost
161,654 instructions, **3.2% of a 5.01M link**, much of it the crate's
per-call runtime dispatch (`find_avx2` + `find_raw`) rather than the scan.
`nul_len`'s contract is character-for-character the same as
`memchr(0, rest).unwrap_or(rest.len())` — "byte offset of the first NUL,
`rest.len()` if none" — so it is a drop-in, and it reaches libc's
IFUNC-resolved `strlen` once the trailing NUL is proven, falling back to the
bounded SIMD scan for a malformed member whose string table has none. The
32-bit fallback now scans byte-at-a-time, as the 64-bit path's own tail
already does.

`cargo tree -i memchr` showed nothing outside bald pulled it in, so the crate
is gone from `Cargo.lock` entirely.

| workload | round 218 | round 219 | delta |
|---|---:|---:|---:|
| w1 | 36,791,647 | 36,795,234 | +0.00% |
| w5 | 46,063,573 | 45,990,660 | -0.15% |
| w6 | 365,842,974 | 365,698,144 | -0.03% |
| w8 | 426,872,869 | 426,981,249 | +0.02% |
| w10 | 539,912,069 | 539,330,002 | -0.10% |
| musl | 5,009,147 | 4,818,959 | **-3.79%** |
| W6 null relink | 1,715,665 | 1,712,641 | -0.17% |

Matched plain builds agree at -3.34% on musl, and everything that is not the
archive path sits inside the gate's own ~0.15% layout-noise floor. Release
suite green (385 passed, one ignored); the archive fuzzer is clean over 23,380
runs, which is the check that matters for a scanner change on untrusted input.

**The trap this round is worth more than the win: removing a dependency
silently disables PGO.** The first gate run after the change reported a
uniform regression — w1 +8.50%, w6 +9.18%, w8 +9.11%, w10 +7.61% — with no
rustc warning of any kind. None of it was the code. Dropping a crate shifts
the dependency graph, so the symbol hashes the profile keys on move, and the
committed profile matched nothing. The tell was that the candidate's *PGO*
musl (5,193,445) was within 0.01% of its *plain* musl (5,194,098): PGO had
stopped applying, not the change gone wrong. A canonical `pgo-train.sh` +
`pgo-corpus.sh` retrain restored the table above. Any change to the crate
graph — adding a dependency as much as removing one — needs a retrain before
its gate numbers mean anything.

## Update — 2026-08-07 (round 218): the efficiency cores get no worker on Linux either

Round 163 measured thread placement at 23% and did not land it: "pinning to
P-cores makes a solo link consistent and makes bald a worse citizen under
`make -j`". That was a judgement with no instrument behind it. It is now
measured, and it is wrong — under a real build mix, pinning is better on
every axis, including the compilers' own throughput.

`performance_cores()` existed for exactly this and answered only on macOS
(`hw.perflevel0.physicalcpu`). On Linux it returned `None`, so `threads()`
fell through to `logical / logical_per_core()` — and `logical_per_core()`
reads *cpu0's* sibling list, which on a hybrid part is a P-core. That
assumes uniform SMT: 32/2 = 16 on this i9, where the true physical count is
24 (8 P + 16 E). `install_sized` then added its half-core SMT reserve on top,
so a byte-large link ran 24 workers and the reserve meant to buy fast SMT
siblings bought efficiency cores instead — each one a straggler gating the
next join at 0.66 insn/cycle against the P-cores' 1.34.

Linux answers the question in one read. An Intel hybrid part exposes its two
core classes as separate PMUs: `/sys/devices/cpu_core/cpus` is "0-15" here,
`/sys/devices/cpu_atom/cpus` is "16-31". Requiring both is what proves the
machine is heterogeneous rather than mistaking a uniform host for one.

**Sizing alone is not the fix — the mask is.** Three arms, W5, interleaved:

| arm | makespan min | p25 |
|---|---:|---:|
| default (24 workers, P+E) | 24.12 ms | 40.91 |
| 12 workers, no affinity | 24.39 | 40.99 |
| 12 workers, P-cores only | **21.53** | **25.80** |

Twelve unpinned workers are indistinguishable from the 24-worker default:
same count, same fault concurrency, and the scheduler still places some of
them on E-cores. So the change pins the process before the pool is built —
workers and the forked teardown child inherit it — and the *existing*
arithmetic then recomputes itself correctly: `available_parallelism()` reads
the mask (16), `logical_per_core()` is still 2, `threads()` yields 8, and the
SMT reserve makes it 12. The number round 163's own sweep found best, from
policy that was already there and only ever fed the wrong CPU set.

The `make -j` claim needed an instrument that did not exist: every workload in
this corpus is a solo link on an idle box. `scripts/bench-parallel.py` runs N
links at once against K background compile jobs and reports makespan, total
machine CPU, and the compilers' throughput across the link window. Old binary
against new, interleaved, W5, 8 concurrent links, 16 compile jobs, 15 rounds:

| | makespan | CPU total | CPU/link | compiles/s |
|---|---:|---:|---:|---:|
| round 217 | 44.08 ms | 428.5 | 53.6 | 553.0 |
| round 218 | **35.46** | **289.8** | **36.2** | **585.4** |
| | -19.6% | -32.4% | -32.5% | +5.9% |

Solo under the same load: 19.08 -> 16.33 ms (-14%), 58.9 -> 37.0 CPU (-37%).
bald finishes sooner, occupies a third less of the machine, and leaves the
compile jobs *more* throughput, not less — it confines itself to 16 P-core
threads and hands the 16 E-cores back. Round 163's citizenship concern is
refuted on the axis it named. Without the compile load the picture differs
(link-vs-link contention alone favours the unpinned default, 31.55 vs 35.80),
which is precisely why the mix is the thing to measure.

Guards, all verified by `strace`: an explicit `--threads`/`RAYON_NUM_THREADS`
suppresses placement as well as sizing; an existing affinity mask is
intersected, never widened (pinned to 6-20, bald narrows to 6-15; pinned to
E-cores only, it does nothing); `BALD_PCORE=0` disables it; a non-hybrid host
has no `cpu_atom` and falls through untouched. Release suite green, 385
passed and one ignored, unchanged.

Two corrections to this file fell out of the work. **Hardware counters are
available** — the "unavailable in this container" premise behind round 14's
closing advice is false twice over: this is bare metal (`systemd-detect-virt`
= none, PID 1 systemd), and `perf stat` works via
`/usr/lib/linux-tools-6.8.0-137/perf` (the `/usr/bin/perf` shim fails for
this kernel, which is likely how it came to be recorded as impossible). The
first reading with it: a cold W6 link spends **more time in the kernel than
in userspace** (sys 0.45s vs user 0.36s), so ~217 rounds of instruction
dieting have been working the smaller half. And **the PGO gate has a
layout-noise floor of roughly 0.15% on the big workloads and 0.4% on musl**,
measured with a provably no-op source change that it nonetheless scored at
-0.13% on W6; matched plain builds moved 0.005%. Sub-0.4% gate deltas are not
evidence on their own.

## Update — 2026-08-07 (round 217): scatter resolution directly from parse metadata

Resolution phase 1 stable-counting-sorts every global symbol into one of 16
name shards. The parser had already produced the complete durable record this
needs for ordinary symbols: name length, deterministic route, and keyed
identity. Phase 1 nevertheless copied those fields plus the symbol index into
a recycled 24-byte scratch record for every global, read the scratch back to
scatter a retained 16-byte `Occ`, then discarded the wider table.

The count pass and scatter now walk the parse metadata directly. Symbol order
is the metadata index plus `first_global`; the prefix sum still proves every
destination slot is initialized once, and the retained table and shard order
are unchanged. `--wrap` is not a second all-symbol algorithm: only genuinely
renamed undefined references enter a tiny side list carrying their replacement
route and identity, while every ordinary row still comes from parse metadata.
There is no size threshold, tuning knob, or selectable performance mode.

The exact metadata contract mattered. A first defensive prototype used
optional row lookups and per-symbol fallback closures in both passes. That
version regressed W6/W8/W10 by 0.56%/0.41%/2.76% instructions and was removed.
`ObjectFile` construction always supplies one `GsymMeta` per global; checking
that invariant once per file exposes two straight slice walks and reverses the
result decisively. Matched plain one-worker builds report:

| workload | round 216 | round 217 | delta |
|---|---:|---:|---:|
| W5 | 47,012,666 | 46,365,770 | **-1.37%** |
| W6 | 387,096,050 | 379,809,243 | **-1.88%** |
| W8 | 456,120,496 | 448,845,665 | **-1.59%** |
| W10 | 565,706,584 | 561,968,052 | **-0.66%** |

Because the changed phase-1 record correctly stopped matching the old PGO
profile, the shipping build uses a canonical source-matched three-pass corpus
retrain. A mature-history/new-profile blend was also measured and rejected:
it preserved less of the W5/W6/W8 reduction without improving W10. The final
same-run production gate against round 216 is:

| workload | round 216 | round 217 | delta |
|---|---:|---:|---:|
| W1 | 37,158,398 | 36,776,133 | **-1.02%** |
| W5 | 46,725,691 | 46,045,798 | **-1.45%** |
| W6 | 371,448,012 | 365,328,124 | **-1.64%** |
| W8 | 432,543,257 | 426,369,102 | **-1.42%** |
| W10 | 538,538,520 | 539,645,114 | +0.20% |
| musl | 5,039,813 | 5,010,308 | -0.58% |
| W6 null relink | 1,724,966 | 1,733,453 | +0.49% |

Cache simulation confirms that the cut does not trade instructions for
traffic: W6 D1 misses fall 0.79%, last-level misses are flat (+0.019%), and
median page faults are unchanged. A 301-pair production-default A/B after the
retrain put candidate/control at 0.997 on W5, 1.003 on W6 and W8, and 1.001
on W10, all below this host's wall-clock resolution. The deterministic work
and traffic reductions are the acceptance signal.

The focused `--wrap` test and full release suite are green (385 passed, one
ignored). So are 50/50 ELF, 30/30 PE, and 30/30 Mach-O differential programs,
the available executable/ICF corpus, and byte-identical self-hosting. W10's
output remains
`d25a2e08c0ddfec06e249ef83133937e5fdce9e562a6bb09031cae9e1aa2a503`.
The profile is
`81bcd04e9cf9e0c2dd5a86640fc9e0a26b8f06ae8c1793abf26fa9ce6f410cd9`;
the shipping binary is
`9da7797e1000af7e450884011bf8c255f8aefb6861197c4ad441803cd02c5574`.

## Update — 2026-08-07 (round 216): carry validated symbol-name bounds into resolution

Resolution phase 1 obtains every normal global's name through
`sym_name_hashed2_at`, which validates the symbol's string-table offset and
terminator, then records the exact name length in `Occ`. Phase 2 rebuilt that
same immutable slice with ordinary range indexing, paying both bounds checks
again for every non-empty occurrence.

Phase 2 now uses `get_unchecked` for that one reconstruction. The unsafe proof
is local and stronger than an assumption about ELF input: the immediately
preceding phase successfully constructed this exact `(st_name, len)` slice
from the same `ObjectFile`, and neither symbols nor the string table can change
between phases. Wrapped names and empty names retain their existing separate
paths. No input validation, output ordering, representation, option, or gate
changes.

Matched plain builds at one worker remove roughly two instructions per normal
global occurrence:

| workload | round 215 | round 216 | delta |
|---|---:|---:|---:|
| W5 | 47,039,662 | 46,990,623 | -0.10% |
| W6 | 387,751,176 | 387,081,482 | **-0.17%** |
| W8 | 456,753,296 | 456,097,256 | **-0.14%** |
| W10 | 566,015,297 | 565,709,879 | -0.05% |

The unchanged retained profile clears the complete production gate:

| workload | round 215 | round 216 | delta |
|---|---:|---:|---:|
| W1 | 37,095,815 | 37,149,653 | +0.14% |
| W5 | 46,748,546 | 46,703,317 | -0.09% |
| W6 | 371,970,045 | 371,445,704 | **-0.14%** |
| W8 | 432,946,504 | 432,495,420 | **-0.10%** |
| W10 | 538,744,376 | 538,520,836 | -0.04% |
| musl | 5,037,938 | 5,030,709 | -0.14% |
| W6 null relink | 1,731,228 | 1,730,542 | -0.03% |

Native time was below resolution on a heavily loaded interval: 301-pair
candidate/control medians were 1.006 on W5, 1.008 on W6, 1.000 on W8, and
1.001 on W10. The deterministic work reduction is the acceptance signal; all
measured outputs remain byte-identical. The retained profile remains
`7b8d870bf5b2d81220921460d74f800816268cf3616f669c720953b82e70a7f5`;
the shipping PGO binary is
`7a0efb07f59085eb9430afcb3fcd76b73434bbca2af3d82a6b1a1216fcc45a5d`.

Because this change carries a validation proof across an unsafe boundary, it
was checked beyond byte identity: the release suite is green (385 passed, one
ignored), and 50/50 ELF, 30/30 PE, and 30/30 Mach-O differential programs all
agree with their reference linkers.

## Update — 2026-08-07 (round 215): reuse the already-bound object in definition filtering

Round 214 hoisted the per-file destination row out of resolution's inner
occurrence loop. The same loop had a second, smaller invariant hidden in plain
sight: its outer iterator already binds `obj = &files[file_idx]`, but COMDAT
definition filtering indexed `files[file_idx]` again for every definition
before calling `sym_real_shndx`. Using the bound object removes that repeated
Vec index/bounds path and expresses the ownership the loop already has.

This is a one-line source change with no representation, ordering, option, or
gate change. It composes with round 214 on matched plain builds:

| workload | round 214 | round 215 | delta |
|---|---:|---:|---:|
| W5 | 47,071,435 | 47,039,662 | -0.07% |
| W6 | 387,996,449 | 387,751,176 | -0.06% |
| W8 | 457,038,194 | 456,753,296 | -0.06% |
| W10 | 566,100,134 | 566,015,297 | -0.01% |

The retained-profile production gate is lower on every ordinary link:

| workload | round 214 | round 215 | delta |
|---|---:|---:|---:|
| W1 | 37,135,294 | 37,119,918 | -0.04% |
| W5 | 46,770,003 | 46,757,812 | -0.02% |
| W6 | 372,213,426 | 371,944,949 | -0.07% |
| W8 | 433,277,330 | 433,009,754 | -0.06% |
| W10 | 538,840,507 | 538,766,917 | -0.01% |
| musl | 5,055,714 | 5,028,988 | -0.52% |
| W6 null relink | 1,727,644 | 1,733,743 | +0.35% |

A 201-pair native A/B put candidate/control at 0.996 on W6, 0.992 on W8,
and an unresolved 1.002 on W10 by paired median. Output remains
byte-identical. The retained profile remains
`7b8d870bf5b2d81220921460d74f800816268cf3616f669c720953b82e70a7f5`;
the shipping PGO binary is
`bf7a9219205426830fbd290e3a2faf295da2f6543612328b1ce560a577e75da1`.
The release suite is green (385 passed, one ignored).

## Update — 2026-08-07 (round 214): hoist the resolution destination row once per file

Symbol resolution phase 2 is sharded by name, then walks every input file and
that shard's global-symbol occurrences. The destination metadata for those
writes — the file's output pointer, table length, and first-global symbol
index — is a function of the outer file alone. It was nevertheless reloaded
from `FileGlobalsOut` inside the occurrence loop, once per global occurrence.

The lookup now happens once per file, immediately beside the already-hoisted
COMDAT mask. The destination slices and their ownership are unchanged: a
symbol name belongs to exactly one shard, and that shard remains the sole
writer of its `(file, symbol)` slot. This is a loop-invariant-code motion in
the source, with no new representation, mode, threshold, or policy gate.

Matched plain builds at one worker show the expected workload scaling:

| workload | round 213 | round 214 | delta |
|---|---:|---:|---:|
| W5 | 47,090,993 | 47,071,435 | -0.04% |
| W6 | 388,595,480 | 387,996,449 | **-0.15%** |
| W8 | 457,653,346 | 457,038,194 | **-0.13%** |
| W10 | 566,310,321 | 566,100,134 | -0.04% |

The unchanged mature profile keeps and broadens the reduction in the complete
same-run production gate:

| workload | round 213 | round 214 | delta |
|---|---:|---:|---:|
| W1 | 37,150,914 | 37,121,591 | -0.07% |
| W5 | 46,876,575 | 46,796,799 | **-0.17%** |
| W6 | 373,083,285 | 372,247,228 | **-0.22%** |
| W8 | 434,128,325 | 433,264,119 | **-0.19%** |
| W10 | 539,301,578 | 538,831,239 | -0.08% |
| musl | 5,049,101 | 5,057,015 | +0.15% |
| W6 null relink | 1,732,741 | 1,729,610 | -0.18% |

A 201-pair production-default A/B put candidate/control at 0.995 on W6,
0.999 on W8, and 0.995 on W10 by paired median. W5 reported 1.010 on its
roughly 5 ms link, below the host's useful wall-clock resolution and opposite
its deterministic instruction reduction.

Several wider-looking changes were deliberately rejected before this keeper.
Combining the merge-string scanner's two zero masks increased W10 instructions
by 0.56%; making its second 16-byte load conditional saved instructions but
made native W10 and W5 slightly slower. A section-wide AVX2 version was the
important negative: it removed 2.90M plain W10 instructions (-0.51%) and
cleared the PGO instruction gate, yet native paired medians regressed 1.2% on
W10 and 1.7% on W5. Wider lanes and fewer instructions did not repay their
dependency/transition costs on this CPU, so all three scanner variants were
removed. Cursor-row mutation and a zero-sentinel GOT table were likewise
measured and removed.

Outputs remain byte-identical; W10's SHA-256 is
`d25a2e08c0ddfec06e249ef83133937e5fdce9e562a6bb09031cae9e1aa2a503`.
The retained profile remains
`7b8d870bf5b2d81220921460d74f800816268cf3616f669c720953b82e70a7f5`;
the shipping binary is
`099bb204b23626b017d4d8cc9027d61eb6d1f3d9192e7f5f42f4d9edba798575`.
The release test suite is green (385 passed, one ignored), as are 50/50 ELF,
30/30 PE, and 30/30 Mach-O differential programs, the executable corpus, and
byte-identical self-hosting.

## Update — 2026-08-06 (round 213): build per-symbol merge flags without a default pass

The per-file symbol layout builds a boolean table marking section symbols that
refer into rebuilt SHF_MERGE output. It allocated the table filled with
`false`, then the immediately following symbol-order loop assigned every slot
from the symbol type and placement. Unlike a sparse bitmap, no default value
can survive this loop.

The table is now allocated as `MaybeUninit<bool>`, written once per symbol,
and exposed only after the complete sequential walk. That walk naturally
first-touches pages in order, so this is the simple sequential case rather
than a scatter requiring sparse prefaults. The unsafe proof is the direct
`enumerate()` over the allocation's exact `obj.symbols.len()` length. There is
no mode, threshold, or policy gate.

On matched plain builds, one-worker instruction counts improve everywhere
measured:

| workload | round 212 | round 213 | delta |
|---|---:|---:|---:|
| W5 | 47,263,843 | 47,228,440 | -0.07% |
| W6 | 388,972,670 | 388,539,679 | -0.11% |
| W8 | 457,997,017 | 457,560,237 | -0.09% |
| W10 | 566,662,487 | 566,308,911 | -0.06% |

The unchanged mature profile makes the production effect larger and clears
the complete same-run gate:

| workload | round 212 | round 213 | delta |
|---|---:|---:|---:|
| W1 | 37,252,421 | 37,132,648 | **-0.32%** |
| W5 | 46,982,293 | 46,865,232 | **-0.24%** |
| W6 | 374,150,725 | 373,067,382 | **-0.28%** |
| W8 | 435,210,127 | 434,104,346 | **-0.25%** |
| W10 | 540,178,340 | 539,289,970 | **-0.16%** |
| musl | 5,036,973 | 5,048,897 | +0.23% |
| W6 null relink | 1,729,845 | 1,731,293 | +0.08% |

A 201-pair native A/B leaves the large links at the host's resolution (W6
1.001, W8 1.001, W10 1.000 by paired median) and puts W5 at 0.990. Median
minor faults are exactly unchanged—148 on W6, 148 on W8, 139 on W10, and 136
on W5—with zero major faults.

Output remains byte-identical with SHA-256
`d25a2e08c0ddfec06e249ef83133937e5fdce9e562a6bb09031cae9e1aa2a503`.
The retained profile remains
`7b8d870bf5b2d81220921460d74f800816268cf3616f669c720953b82e70a7f5`;
the shipping binary is
`49aa42fb6780ae7df0768d2f15fe2fb202c08feafc8da2a600808f15a2231559`.

The full validation set is green: 173 ELF integration tests; 50/50 ELF, 30/30
PE, and 30/30 Mach-O differential cases; all eight 20-second fuzzers; the
475-cycle incremental soak; byte-identical self-hosting; and the executable
corpus. Platform-specific skips remain loud in the suite census.

## Update — 2026-08-06 (round 212): write the recycled resolution scratch only once

Round 211 removed the full fill of resolution's persistent counting-sort
destination. Its source scratch had an even simpler redundancy: each worker
cleared a recycled `Vec<(u32, u32, u64, u64)>`, resized it with zero tuples,
then immediately overwrote every element while decoding the file's global
symbols. Unlike the shard-scattered destination, those final writes are
already sequential, and the allocation is normally faulted from an earlier
file on the same worker.

The scratch now reserves capacity, writes its `MaybeUninit` spare prefix
directly, and exposes the initialized length only after the symbol loop. The
unsafe proof is exact and local: `n` is `symbols.len() - first_global`, and the
loop visits that half-open range once, writing index `sym_idx - first_global`.
This removes a whole pass over 24 bytes per global occurrence without a mode,
threshold, or policy gate.

On matched plain builds, one-worker instruction counts move as follows:

| workload | round 211 | round 212 | delta |
|---|---:|---:|---:|
| W5 | 47,307,604 | 47,263,843 | -0.09% |
| W6 | 392,013,914 | 388,972,670 | **-0.78%** |
| W8 | 461,038,457 | 457,997,017 | **-0.66%** |
| W10 | 568,015,893 | 566,662,487 | **-0.24%** |

The unchanged mature profile clears the complete same-run production gate:

| workload | round 211 | round 212 | delta |
|---|---:|---:|---:|
| W1 | 37,262,739 | 37,246,741 | -0.04% |
| W5 | 46,969,594 | 46,984,870 | +0.03% |
| W6 | 376,663,603 | 374,189,988 | **-0.65%** |
| W8 | 437,701,742 | 435,198,636 | **-0.57%** |
| W10 | 541,252,206 | 540,180,859 | **-0.19%** |
| musl | 5,044,693 | 5,051,142 | +0.12% |
| W6 null relink | 1,727,789 | 1,728,929 | +0.06% |

A 201-pair native A/B put W6 at 0.997, W8 at 0.994, and W10 at 1.000 by
paired median. Median minor faults are exactly unchanged—148 on W6, 148 on
W8, and 139 on W10—with zero major faults. Sequential final writes therefore
preserve first-touch order while the recycled allocation avoids later faults
altogether.

Output remains byte-identical with SHA-256
`d25a2e08c0ddfec06e249ef83133937e5fdce9e562a6bb09031cae9e1aa2a503`.
The retained profile remains
`7b8d870bf5b2d81220921460d74f800816268cf3616f669c720953b82e70a7f5`;
the shipping binary is
`dcffc1df43fd3af4275b474837f80de1135c27cc68fc33978aba949c2255f0a2`.

The full validation set is green: 173 ELF integration tests; 50/50 ELF, 30/30
PE, and 30/30 Mach-O differential cases; all eight 20-second fuzzers; the
475-cycle incremental soak; byte-identical self-hosting; and the executable
corpus. Platform-specific skips remain loud in the suite census.

## Update — 2026-08-06 (round 211): sparsely prefault the symbol-resolution counting sort

Rounds 209-210 established a replacement for full-prefilling scatter
destinations: allocate `MaybeUninit`, touch one byte per 4 KiB span in order,
then let a proved-complete counting scatter initialize the values. Symbol
resolution had a third and broader instance. For every input file it filled an
`Occ` array with zero values, then stable-counting-sorted every global symbol
into that array in shard order.

The sparse-prefault primitive now lives with the arena allocator in
`bald-input`, and all three users share it. Resolution writes `MaybeUninit<Occ>`
slots and casts only after the scatter. Its proof is the count itself: shard
prefix sums partition `0..n`, and every scratch occurrence increments exactly
one matching cursor. No default value can survive, and there is no mode,
threshold, or user-visible gate.

This reaches workloads with little SHF_MERGE content. On matched plain builds,
one-worker instruction counts move as follows:

| workload | round 210 | round 211 | delta |
|---|---:|---:|---:|
| W5 | 47,293,447 | 47,307,604 | +0.03% |
| W6 | 393,752,445 | 392,013,914 | **-0.44%** |
| W8 | 462,767,502 | 461,038,457 | **-0.37%** |
| W10 | 568,788,099 | 568,015,893 | **-0.14%** |

The unchanged mature profile clears the complete same-run production gate:

| workload | round 210 | round 211 | delta |
|---|---:|---:|---:|
| W1 | 37,256,319 | 37,264,943 | +0.02% |
| W5 | 46,969,741 | 46,969,392 | +0.00% |
| W6 | 378,405,553 | 376,619,750 | **-0.47%** |
| W8 | 439,448,832 | 437,724,963 | **-0.39%** |
| W10 | 542,003,061 | 541,214,075 | **-0.14%** |
| musl | 5,058,520 | 5,057,019 | -0.02% |
| W6 null relink | 1,725,713 | 1,729,838 | +0.23% |

Native timing agrees where this host can resolve it. A 201-pair A/B put W8 at
0.998 and W10 at 0.997 by paired median. W6's first orientation reported
1.011 despite a flat raw median; reversing the binary roles and raising the
sample to 401 put round-210/round-211 at 1.004, or about a 0.4% candidate win.
Median minor faults are exactly unchanged—148 on W6, 148 on W8, and 139 on
W10—with zero major faults. The instruction reduction therefore preserves the
full fill's page-ordering benefit.

Output remains byte-identical with SHA-256
`d25a2e08c0ddfec06e249ef83133937e5fdce9e562a6bb09031cae9e1aa2a503`.
The retained profile remains
`7b8d870bf5b2d81220921460d74f800816268cf3616f669c720953b82e70a7f5`;
the shipping binary is
`5aa73444d1ffe5b95a19ee891d9c01980d8ea12b4f870176b6f808b8f6ab2288`.

The full validation set is green: 173 ELF integration tests; 50/50 ELF, 30/30
PE, and 30/30 Mach-O differential cases; all eight 20-second fuzzers; the
475-cycle incremental soak; byte-identical self-hosting; and the executable
corpus. Platform-specific skips remain loud in the suite census.

## Update — 2026-08-06 (round 210): stop clearing the parallel merge-fragment tables

Round 209 removed the redundant full fill before the first merge-fragment
scatter. A second table one phase later had the same shape: every
whole-section representative allocated a pre-filled `MergeFrag` slice, then
the content shards overwrote its slots at scattered fragment indices. This
fill was already parallelized because its old serial form was expensive, but
parallel redundant work is still redundant work.

Representative tables are now allocated as `MaybeUninit<MergeFrag>` through
the same inlined sparse-prefault primitive as the scan table. The proof at the
unsafe boundary is local: the scan contains every fragment index exactly once,
the shard offsets partition that scan, and each shard is the only writer for
its range. The completed Rayon collect is the barrier before the slices are
cast to initialized `MergeFrag` and rebased. Consolidating both users behind
one helper also leaves one prefault policy rather than two implementations or
any user-visible mode.

On matched plain builds, one-worker W10 falls from 569,805,979 to 568,788,099
instructions (-0.18%). W5 rises slightly from 47,229,814 to 47,293,447
(+0.13%), but the production PGO build reverses that movement and clears the
complete same-run gate:

| workload | round 209 | round 210 | delta |
|---|---:|---:|---:|
| W1 | 37,239,195 | 37,243,753 | +0.01% |
| W5 | 47,049,887 | 46,976,400 | **-0.15%** |
| W6 | 378,373,715 | 378,430,728 | +0.01% |
| W8 | 439,405,697 | 439,458,043 | +0.01% |
| W10 | 543,017,432 | 542,019,751 | **-0.18%** |
| musl | 5,058,947 | 5,055,615 | -0.06% |
| W6 null relink | 1,729,715 | 1,727,270 | -0.14% |

A 201-pair native A/B put W10 candidate/control at 0.987 by raw median and
0.993 by paired median. W5's raw median was 0.983 but its paired median was
1.011, below the resolution of a roughly 6 ms link. Process accounting moved
from 138 to 139 median minor faults on W10 and from 135 to 137 on W5, with zero
major faults throughout; the sparse pass therefore retains the page behavior
that the old full fill was protecting.

Output remains byte-identical with SHA-256
`d25a2e08c0ddfec06e249ef83133937e5fdce9e562a6bb09031cae9e1aa2a503`.
The retained profile remains
`7b8d870bf5b2d81220921460d74f800816268cf3616f669c720953b82e70a7f5`;
the shipping binary is
`2d16874d4da8a05519abc45ee833868053ee2a1cb1b005ddb7cf54bcb1949e77`.

The full validation set is green: 173 ELF integration tests; 50/50 ELF, 30/30
PE, and 30/30 Mach-O differential cases; all eight 20-second fuzzers; the
475-cycle incremental soak; byte-identical self-hosting; and the executable
corpus. Platform-specific skips remain loud in the suite census.

## Update — 2026-08-06 (round 209): prefault the merge scatter without clearing it

Round 118 established an important constraint on the merge-fragment scatter:
letting its shard-ordered writes first-touch virgin pages saved a fill pass in
callgrind but made the real link 4.8% slower and added roughly 5,600 minor
faults. The sequential prefill was therefore necessary for page placement, but
not for its values: every 20-byte `FragScan` record is overwritten exactly once
by the counted scatter.

The destination is now allocated as `MaybeUninit<FragScan>`. One volatile byte
store per 4 KiB allocation span prefaults essentially all of it sequentially;
at most one unaligned trailing page remains for the scatter. The scatter then
initializes every slot and exposes the completed slice. This retains the page
order that recovered round 118 while avoiding the otherwise redundant full
write of roughly 8 MiB on W10. The counting invariant is explicit at the unsafe
boundary: the per-shard counts partition `0..len`, and each cursor advances
once for every input assigned to that shard. There is no user option or policy
gate.

On matched plain builds, one-worker W10 falls from 577,680,683 to 569,805,979
instructions (-1.36%), and W5 falls from 47,458,055 to 47,229,814 (-0.48%).
The unchanged mature profile clears the complete same-run gate:

| workload | round 208 | round 209 | delta |
|---|---:|---:|---:|
| W1 | 37,224,378 | 37,228,823 | +0.01% |
| W5 | 47,073,449 | 47,042,304 | -0.06% |
| W6 | 378,391,079 | 378,354,278 | +0.00% |
| W8 | 439,423,347 | 439,408,710 | +0.00% |
| W10 | 550,899,272 | 542,999,374 | **-1.43%** |
| musl | 5,032,919 | 5,025,828 | -0.14% |
| W6 null relink | 1,729,753 | 1,726,575 | -0.18% |

Native W10 remains below this host's wall-clock resolution: a 101-pair
alternating A/B measured candidate/control at 1.001 by raw median and 1.007 by
paired median; a 201-pair rerun tightened those to 1.0003 and 1.0026. W5 was
likewise flat. Crucially for this change, process accounting measured 137 minor
faults for the full-prefill control and 138 for the sparse-prefault candidate,
with zero major faults for both. The instruction saving therefore does not
reintroduce round 118's fault regression.

Output remains byte-identical with SHA-256
`d25a2e08c0ddfec06e249ef83133937e5fdce9e562a6bb09031cae9e1aa2a503`.
The retained profile remains
`7b8d870bf5b2d81220921460d74f800816268cf3616f669c720953b82e70a7f5`;
the shipping binary is
`9beed1a958d5709738c1c60a95367b13225ba96e4411a3e4c932afe42a70b9d1`.

The full validation set is green: 173 ELF integration tests; 50/50 ELF, 30/30
PE, and 30/30 Mach-O differential cases; all eight 20-second fuzzers; the
475-cycle incremental soak; byte-identical self-hosting; and the executable
corpus. Platform-specific skips remain loud in the suite census.

## Update — 2026-08-06 (round 208): let the dedup dictionaries carry their own partition and hash

Round 207 removed the output-name field from each merge-dedup entry by mixing
the name into its hash, but the entry still retained that complete 64-bit hash
for equality and for hashbrown's possible grow-and-rehash path. The Swiss table
already stores the routing information in its control bytes. The remaining
duplication existed only because one table held fragments for every output
name.

Each content shard now owns one dictionary per canonical output name. The
dictionary itself therefore carries the output partition, and hashbrown's
control bytes carry the routing hash; the random-read entry needs only the
input pointer, length, and assigned output offset. Exact length and byte
comparison remain the equality authority after a tag collision. This shrinks
`DedupEntry` from 24 to 16 bytes, with no user option or new policy gate. The
content shard and the relative insertion order within each output name are
unchanged, so ownership, offsets, and output bytes remain deterministic.

Omitting the full hash makes an unexpected table growth re-read entry bytes to
reconstruct it. An early version sized only W10-scale tables and exposed that
cost on W5: its PGO instruction count rose 1.47%. The final implementation uses
the already-known representative-fragment census to reserve the observed 30%
distinct set independently for every output name and shard. W5 instead falls
0.54% in the shipping gate. The table selection is also hoisted once per input
section rather than repeated for every fragment. Reserving from each shard's
exact count looked stricter but crossed hashbrown bucket-size boundaries and
raised plain W10 by 1.76M instructions, so the smaller even estimate remains.

On matched plain builds, one-worker W10 falls from 577,962,113 to 577,680,683
instructions (-0.049%), and W5 falls from 47,767,348 to 47,458,055 (-0.65%).
The important W10 effect is locality rather than instruction count: a combined
cache simulation reports 96,033 fewer L1 data misses (-0.81%) and 8,728 fewer
last-level data misses (-0.15%). The output remains byte-identical with SHA-256
`d25a2e08c0ddfec06e249ef83133937e5fdce9e562a6bb09031cae9e1aa2a503`.

The unchanged mature profile clears the complete same-run gate:

| workload | round 207 | round 208 | delta |
|---|---:|---:|---:|
| W1 | 37,202,222 | 37,236,557 | +0.09% |
| W5 | 47,355,988 | 47,099,743 | **-0.54%** |
| W6 | 378,461,740 | 378,397,781 | -0.01% |
| W8 | 439,500,170 | 439,421,190 | -0.01% |
| W10 | 550,062,761 | 550,899,566 | +0.15% |
| musl | 5,060,825 | 5,023,214 | -0.74% |
| W6 null relink | 1,724,029 | 1,730,299 | +0.36% |

Two final 201-pair production-default W10 runs with binary roles reversed put
candidate/control at 0.994 and approximately 1.005 by paired median: below the
host's wall-clock resolution, consistent with a locality improvement too small
to time reliably. A fresh whole-corpus profile raised W10 to 555,440,898
instructions; replacing the whole layout-bin profile reached 551,669,986.
Even a 13-record splice did not repeat across the full gate, so all profile
experiments were rejected and the retained profile remains
`7b8d870bf5b2d81220921460d74f800816268cf3616f669c720953b82e70a7f5`.
The shipping binary is
`337f1b5bc5f8a7e21fea82aed5d46dccf47d359f68d6a95abf11994560bcc526`.

The full validation set is green: 173 ELF integration tests; 50/50 ELF, 30/30
PE, and 30/30 Mach-O differential cases; all eight 20-second fuzzers; the
475-cycle incremental soak; byte-identical self-hosting; and the executable
corpus. Platform-specific skips remain loud in the suite census.

## Update — 2026-08-06 (round 207): make the merge output partition part of the hash key

Fragment deduplication is scoped to an output section, but each random-read
hash-table entry stored both the fragment hash and a separate 32-bit output-name
index. Every candidate then compared both fields before its exact byte check.
The name index is now mixed into the table hash once per input section. The
64-bit product uses an odd constant, so distinct `u32` name indices have
distinct salts; equal bytes in different output sections therefore cannot
collapse. Exact byte comparison remains the final equality authority for hash
collisions.

This deletes the name field and its comparison, shrinking `DedupEntry` from 28
to 24 bytes without adding a pass, a scheduling barrier, a runtime mode, or a
new policy gate. The content-hash shard assignment is unchanged, so shard
balance, first-occurrence order, and deterministic output layout are also
unchanged. On matched plain builds, one-worker W10 falls from 579,820,268 to
577,962,113 instructions (-0.320%). Its output remains byte-identical with
SHA-256
`d25a2e08c0ddfec06e249ef83133937e5fdce9e562a6bb09031cae9e1aa2a503`.

The retained round-206 profile improves the production build without a
retrain. The complete same-run gate is:

| workload | round 206 | round 207 | delta |
|---|---:|---:|---:|
| W1 | 37,173,952 | 37,213,842 | +0.10% |
| W5 | 47,510,107 | 47,359,415 | -0.31% |
| W6 | 378,388,415 | 378,464,914 | +0.02% |
| W8 | 439,411,632 | 439,536,340 | +0.02% |
| W10 | 552,402,584 | 550,045,828 | **-0.42%** |
| musl | 5,039,229 | 5,029,272 | -0.19% |
| W6 null relink | 1,724,822 | 1,730,231 | +0.31% |

Two 201-pair production-default W10 runs with the binary roles reversed put
candidate/control at 1.001 and approximately 0.989 by paired median. Wall time
is below this loaded host's reliable resolution, with no evidence of a
regression; the deterministic work reduction is the acceptance signal. The
full release suite passes (385 passed, 1 ignored). The retained profile remains
`7b8d870bf5b2d81220921460d74f800816268cf3616f669c720953b82e70a7f5`; the
shipping binary is
`36f1b1dd253783ee6bdd0402fde88667fc9ad938fa8163ef53940f0368c642a8`.

Two broader variants were measured and rejected. Discovering exact
whole-section aliases after the mandatory scan found 1,662 duplicate sections,
but they contained only 2,740 of W10's 417,148 fragments; its bookkeeping cost
slightly more than the probes it removed. Compressing the routing hash to 32
bits made entries 20 bytes, but reconstructing a well-distributed hash cost
4.79M instructions while saving only about 5.3k simulated L1 read misses. Both
experiments were fully removed.

## Update — 2026-08-06 (round 206): load partial NH words from an in-bounds overlap

Both `c_str_hash2` and `nh_chunk` rebuilt the final 1..7 bytes of an input one
byte at a time. When the complete input is at least eight bytes long, those
bytes can instead come from a single unaligned load of the last eight bytes:
the load ends exactly at the slice boundary, and a shift discards the bytes
which precede the tail. Inputs shorter than eight bytes retain the small
bytewise fallback. This neither reads beyond the input nor adds a policy,
runtime option, or user-visible gate.

The existing exhaustive hash test covers every length through 63 bytes,
multiple backing-buffer alignments, the 8 KiB NH boundary, and agreement
between both hash producers. The linked W10 output remains byte-identical with
SHA-256
`d25a2e08c0ddfec06e249ef83133937e5fdce9e562a6bb09031cae9e1aa2a503`.
On matched plain builds, one-worker W10 falls from 584,725,396 to 579,820,268
instructions (-0.839%).

The mature profile initially hid that local win, so only the source-matched
`c_str_hash2` and `nh_chunk` records were replaced; every other record remains
from round 205. The final same-run PGO gate against round 205 is:

| workload | round 205 | round 206 | delta |
|---|---:|---:|---:|
| W1 | 37,253,744 | 37,162,604 | -0.24% |
| W5 | 47,626,649 | 47,512,217 | -0.24% |
| W6 | 381,297,543 | 378,357,030 | -0.77% |
| W8 | 442,369,193 | 439,398,650 | -0.67% |
| W10 | 554,513,980 | 552,367,612 | -0.38% |
| musl | 5,071,676 | 5,034,408 | -0.73% |
| W6 null relink | 1,733,156 | 1,730,764 | -0.13% |

The full release suite passes (385 passed, 1 ignored). The shipping profile is
`7b8d870bf5b2d81220921460d74f800816268cf3616f669c720953b82e70a7f5`; the
shipping binary is
`97b26f05f290a03cbbb9d04e38db1596865d5d0f340902e94a6db5b2f90f1270`.

## Update — 2026-08-06 (round 205): cache the prepared fragment radix with the merge section

The relocation applier already caches the current merge section's `FragMap`
and output base, and clears its small direct-mapped offset memo when that
section changes. A memo miss still entered `FragMap::map_offset`, however,
which probed the map's `OnceLock` on every call even though the immutable radix
had necessarily been prepared on the first lookup.

The applier now prepares and caches the radix at that same section transition,
then passes it to the mapping body on memo misses. The ordinary `map_offset`
entry point remains for callers without this lifetime knowledge. This is an
internal hot-path invariant, not a new runtime mode or user-visible gate.

On matched plain builds, one-worker W10 falls from 587,586,414 to 584,753,808
instructions (-0.482%). Its output remains byte-identical with SHA-256
`d25a2e08c0ddfec06e249ef83133937e5fdce9e562a6bb09031cae9e1aa2a503`.

This small source change illustrates why profile validation is part of the
optimisation rather than an afterthought. The old profile reversed the plain
win into a 0.66% W10 regression because the changed inline body invalidated
three caller records. Replacing those callers from the general corpus made
W10 1.66% worse; a W10-only relocation record made W10 1.81% better but
overfit badly enough to fail W5 and W6. The shipping profile therefore gives
equal weight to the general and W10 relocation records while retaining the
mature records elsewhere. The exact shipping-path gate reports:

| workload | round 204 Ir | round 205 Ir | change |
|---|---:|---:|---:|
| W1 | 37,289,708 | 37,245,646 | -0.11% |
| W5 | 47,432,081 | 47,634,498 | +0.42% |
| W6 | 381,431,564 | 381,309,062 | -0.03% |
| W8 | 442,355,355 | 442,378,187 | +0.00% |
| W10 | 562,339,181 | 554,537,163 | **-1.38%** |
| musl | 5,079,859 | 5,080,922 | +0.02% |
| W6 null | 1,728,767 | 1,727,509 | -0.07% |

The full release suite is green: 385 passed, one ignored. The balanced profile
SHA-256 is
`c50551dbf6e0c5bb5f5d5e3d655600e90aeffb00785728da12388039321c9c35`;
the shipping binary is
`3d6a00fbef82c662ffdccd74f6b3c32c41e37aa417aa50d494fd5873c337b2d7`.

## Update — 2026-08-06 (round 204): consume keyed symbol hashes as word pairs

Archive and other lazy symbol names use `name_confirm`, whose NH universal
hash is mathematically a sequence of keyed word *pairs*. Its generic chunk
kernel nevertheless consumed one eight-byte word at a time and represented
the midpoint of every pair with `Option<u64>`. W10 retired about 4.7 million
instructions around that helper and loop after the merge work was reduced.

`nh_chunk` now loads each complete 16-byte pair together and performs its one
widening multiply directly. The final 0–15 bytes still use the compact shared
tail. That split matters: a first version also synthesized the tail as direct
pairs, but source-matched PGO made musl 2.93% worse and left W10 neutral.
Restoring the small-name tail both avoids charging C symbols for the long-name
fast path and makes the W10 reduction larger. The keyed hash remains
bit-identical; the existing cross-producer test checks `c_str_hash2` against
`name_confirm` through word, pair and 8 KiB chunk boundaries.

On matched plain builds, one-worker W10 falls from 590,642,364 to 587,586,414
instructions (-0.517%). Its output remains byte-identical with SHA-256
`d25a2e08c0ddfec06e249ef83133937e5fdce9e562a6bb09031cae9e1aa2a503`.

Changing this function invalidated only its old LLVM profile record. A full
fresh profile perturbed unrelated code, so the shipping profile retains the
mature round-203 records and splices in only the source-matched `nh_chunk`
record. The exact shipping-path gate reports:

| workload | round 203 Ir | round 204 Ir | change |
|---|---:|---:|---:|
| W1 | 37,314,508 | 37,309,603 | -0.01% |
| W5 | 47,408,245 | 47,428,202 | +0.04% |
| W6 | 381,606,902 | 381,451,875 | -0.04% |
| W8 | 442,550,856 | 442,359,109 | -0.04% |
| W10 | 564,316,965 | 562,364,284 | **-0.34%** |
| musl | 5,066,736 | 5,101,184 | +0.67% |
| W6 null | 1,726,880 | 1,724,011 | -0.16% |

The full release suite is green: 384 passed, one ignored. The source-matched
profile SHA-256 is
`75247254c3b0395beb521584340491a7c6af2058e1a4550ef9c39f9519071564`;
the shipping binary is
`b324dcfddb18a5e83018734f0a9a215ef43eb4c0b6f3cd1266b4b1a497695424`.

## Update — 2026-08-06 (round 203): validate merge-fragment byte ranges once

Merge dedup receives each fragment as an `(input offset, length)` recorded by
the scan pass, but rebuilt a checked Rust slice for every one of W10's 417,148
fragments. Fresh scans already construct those ranges while walking the exact
input section. The only source that had not established the same invariant was
the persistent warm-cache decoder: it validated the blob extent, shard
partition, and fragment-index permutation, but not each input byte range.

The cache decoder now rejects any fragment whose range exceeds the current
input section, and fresh scans reject merge sections too large for their u32
offset representation. With both producers proving the invariant once, the
dedup probe constructs its fragment slice directly from the input pointer.
This removes repeated slice-end arithmetic and bounds branches from the hot
hash-table loop while making corrupted cache data less trusted, not more.

On matched plain builds, one-worker W10 falls from 595,043,812 to 590,642,364
instructions (-0.740%). The output remains byte-identical with SHA-256
`d25a2e08c0ddfec06e249ef83133937e5fdce9e562a6bb09031cae9e1aa2a503`.
The unchanged retained profile improves the shipping build more broadly:

| workload | round 202 Ir | round 203 Ir | change |
|---|---:|---:|---:|
| W1 | 37,373,830 | 37,312,322 | -0.16% |
| W5 | 47,816,328 | 47,432,902 | **-0.80%** |
| W6 | 381,692,761 | 381,611,920 | -0.02% |
| W8 | 442,589,088 | 442,565,316 | +0.00% |
| W10 | 569,544,532 | 564,336,552 | **-0.91%** |
| musl | 5,096,403 | 5,091,446 | -0.09% |
| W6 null | 1,730,283 | 1,728,640 | -0.09% |

Wall time remains below the noise floor: reversing run order moved the paired
median candidate/control ratio from 1.005 over 101 pairs to 0.996 over 201
pairs. The deterministic instruction result is the acceptance signal. The full
release suite is green: 384 passed, one ignored, including corrupted-cache,
warm-cache and merge-string integration coverage. The retained profile is unchanged at
`f01e0dd7689f3a529d816813f6b16343c1480af865de34e8dd88307358ac07fd`;
the shipping binary is
`63ed3b8fb4167ae75dbbed0d2300b48dd1bb73662e67e2a92ea7da5fe8cf7663`.

## Update — 2026-08-06 (round 202): scan and hash merge strings in one vector pass

W10's largest remaining layout block was `scan_merge_section`: 3,296 merge
sections and 417,148 fragments. String sections took two complete trips over
their bytes. `memchr` first found each NUL, then `FxHasher::write` reread the
same string in 16-byte chunks. The two operations looked unrelated because
the terminator search is a boundary problem while FxHash is a reduction, and
`rustc-hash` keeps its byte-hash helper private.

The scanner now fuses them. Each baseline-SSE2 16-byte load is compared with
zero and split into the two words consumed by the existing hash round. Two
zero-free rounds are independent and execute together; the first block that
contains a NUL is finished with the exact `rustc-hash` suffix rule. This keeps
the same hash, shard, fragment order and output bytes while eliminating the
redundant load pass. Non-x86-64 64-bit targets use the same algorithm with a
portable word-at-a-time zero test, and 32-bit targets keep the prior library
hash path. A unit test checks the fused result against `FxHasher` at every
length from 1 through 1,024, covering all 16/32-byte boundaries and preventing
a future dependency update from silently diverging.

The first scalar fusion was rejected: restarting a word-at-a-time scan for
each short string raised W10 from 615.74M to 618.73M instructions (+0.49%).
Reusing an SSE2 load for both jobs is the breakthrough. On the same plain-build
pair, merge scanning falls from 76.43M to 55.73M instructions (-27.1%) and the
whole W10 link falls from 615,738,036 to 595,043,812 (-3.36%). Both outputs are
byte-identical (`d25a2e08c0ddfec06e249ef83133937e5fdce9e562a6bb09031cae9e1aa2a503`).

The retained-profile gate confirms that the result survives the production
build rather than depending on fresh profile data:

| workload | round 201 Ir | round 202 Ir | change |
|---|---:|---:|---:|
| W1 | 37,379,059 | 37,366,471 | -0.03% |
| W5 | 49,125,715 | 47,812,263 | **-2.67%** |
| W6 | 381,830,148 | 381,658,260 | -0.04% |
| W8 | 442,805,373 | 442,623,949 | -0.04% |
| W10 | 588,539,229 | 569,520,098 | **-3.23%** |
| musl | 5,096,414 | 5,091,144 | -0.10% |
| W6 null | 1,735,989 | 1,726,361 | -0.55% |

Default-thread W10 wall time on a loaded host moved in the expected direction
at min/p10/median (24.85/25.14/26.07 to 24.36/24.89/25.85 ms), but its paired
median was unresolved at 1.003. With one worker the paired median was 0.988;
raw medians were overwhelmed by scheduler noise. The deterministic work
reduction is the acceptance signal. The full release test suite is green
(384 passed, one ignored), including the new exact-hash test.

## Update — 2026-08-06 (round 201): one performance gate, no selectable meanings

`perf-gate.sh` used to have several subtly different contracts. The control
could be positional or come from `BALD_BASELINE`; `BALD`, `BENCH`,
`MOLD_BUILD`, and `BALD_GATE_TMPDIR` could silently change what was being
tested; and missing prerequisites printed `SKIPPED` but returned success. The
`test-all.sh --full` wrapper invoked that ambiguous command even when it had no
control to compare.

There is now one contract. `scripts/perf-gate.sh CONTROL_BINARY` compares that
control with the canonical PGO candidate at `target/release/bald`, on the
source-controlled workload list and tolerance. Missing arguments, tools, or
corpus inputs fail non-zero. W10 is now a required seventh row rather than a
manual companion measurement. `test-all.sh` remains the correctness entry
point; callers that require performance validation invoke the performance gate
explicitly with the pre-change binary.

An attempted cleanup of the `many_merge_frags` policy was also rejected. Even
renaming its public layout field changed Rust crate identities, invalidated hot
downstream PGO records, and raised W1/W6/W10 instruction counts by
1.6%/1.4%/1.0%. Splitting the condition into two independently evaluated
cutoffs additionally changed the dedup control-flow profile. There is no
evidence for two distinct crossover points, so no second policy or public-type
churn was retained.

The final Rust source and PGO binary are byte-for-byte unchanged from round
200 (`9a38f7234ad02af98bf511e8d69857077140922fb59dddd4e68ba0f265bd76cd`).
Running the stricter gate against an exact snapshot validates the new W10 row
and the complete command path:

| workload | control Ir | candidate Ir | change |
|---|---:|---:|---:|
| W1 | 37,383,670 | 37,367,497 | -0.04% |
| W5 | 49,100,268 | 49,104,719 | +0.00% |
| W6 | 381,815,318 | 381,818,901 | +0.00% |
| W8 | 442,748,227 | 442,783,168 | +0.00% |
| W10 | 588,530,578 | 588,525,153 | +0.00% |
| musl | 5,068,067 | 5,073,695 | +0.11% |
| W6 null | 1,728,897 | 1,730,350 | +0.08% |

## Update — 2026-08-06 (round 200): validate cached fragment indices once, not every rebase

Phase 2d rebases every deduplicated fragment's shard-local output offset.
`FragScan::fi` is guaranteed to index the matching `MergeFrag` table: fresh
scans assign it from `enumerate()` over exactly that table length. Bald still
used safe slice indexing for all 417,148 W10 fragments, repeating a bounds
check after the construction proof.

Warm-cache records complicated the obvious optimization. Their fragment
indices came from persistent bytes, and `cached_merge_scan` checked the blob
extent and final shard boundary but not each `fi`. More importantly, the
parallel dedup scatter already used `ptr.add(fi).write(...)`; a corrupt cache
could therefore turn an unchecked index into undefined behavior before the
rebase pass was reached. The decoder now validates monotone shard boundaries
and that `fi` is a complete permutation of `0..len` (a compact bitset rejects
both out-of-range and duplicate indices). With both fresh and cached sources
establishing the invariant, rebase uses one documented unchecked lookup per
fragment. Validation is paid only when decoding a warm cache record; the hot
cold-link rebase no longer repeats it.

Exact one-worker W10 falls from 588,982,107 to 588,538,802 instructions
(-0.075%), with byte-identical output. Cachegrind reports 423,836 fewer
instructions, 415,524 fewer total branches, and 62,443 fewer total branch
mispredictions; last-level reads/writes move by -74/-58. Its simple cache model
attributes 811k additional data reads but only 2.6k additional writes to the
reshaped loop. Two exact-binary 301-pair runs with reversed arms bracket
candidate/control at 1.002 and approximately 0.994, unresolved at this scale;
the safety fix does not claim a wall-clock win. The complete same-run gate is
clean:

| workload | round 199 Ir | round 200 Ir | change |
|---|---:|---:|---:|
| W1 | 37,401,370 | 37,399,511 | +0.00% |
| W5 | 49,164,399 | 49,117,889 | -0.09% |
| W6 | 381,824,955 | 381,840,152 | +0.00% |
| W8 | 442,750,015 | 442,759,259 | +0.00% |
| W10 | 588,982,107 | 588,538,802 | **-0.075%** |
| musl | 5,088,643 | 5,069,947 | -0.36% |
| W6 null | 1,728,373 | 1,731,490 | +0.18% |

A more ambitious sequential rebase was measured and rejected twice. Storing
the shard in `MergeFrag`'s existing tail padding preserved its 16-byte size,
but changing the public type invalidated several downstream PGO records and
cost 4.31M instructions. A private one-byte side table confined the type
change but invalidated `dedup_frags`' hot record and cost 4.38M. Likewise,
folding `sym_real_shndx`'s two comparisons into one invalidated widely inlined
layout callers and cost 5.34M. All three representations were removed.

The output SHA-256 remains
`d25a2e08c0ddfec06e249ef83133937e5fdce9e562a6bb09031cae9e1aa2a503`.
The retained profile is unchanged at
`f01e0dd7689f3a529d816813f6b16343c1480af865de34e8dd88307358ac07fd`;
the round-200 shipping binary is
`9a38f7234ad02af98bf511e8d69857077140922fb59dddd4e68ba0f265bd76cd`.
The full suite is green: 173 ELF integration tests; 50/50 ELF, 30/30 PE and
30/30 Mach-O differential cases; all eight 20-second fuzzers; the 475-cycle
incremental soak; byte-identical self-hosting; and the executable corpus.

## Update — 2026-08-06 (round 199): remove invariant work from merge scan, dedup, and apply

Round 198 shortened the merge-relocation loop enough to expose one remaining
symbol-table load: although a repeated merge symbol inherited its cached
`FragMap` and output base, Bald still reloaded that symbol's `st_value` to
form the input fragment offset. The identity cache now retains `st_value` as
well. This first bounded change is small but exact: one-worker W10 falls from
593,693,677 to 593,331,566 instructions (-0.061%).

The larger win came from following the profile into merge layout rather than
forcing the relocation cache farther. Two invariants were expressed directly:

- `bucket_by_shard`'s counts are accumulated from exactly the slice it then
  scatters. Their prefix sums partition `0..v.len()`, and each shard cursor is
  incremented exactly once per member, so the destination index is already
  proved in range. A documented unchecked pointer write removes the redundant
  release-mode bounds check from all 417,148 fragment scatters.
- Dedup selects its destination fragment table by section, but reloaded the
  table pointer and length inside every fragment iteration. Hoisting that
  lookup above the inner loop removes roughly 417k repeated Vec indexes and,
  through better surrounding code generation, 3.06M W10 instructions.

Together the exact one-worker W10 count is 588,961,661, down 4,732,016
instructions (-0.80%) from round 198, with byte-identical output. Cachegrind
independently reports 4.71M fewer instructions, 3.00M fewer data reads, and
2.22M fewer conditional branches. Last-level misses remain flat (read +204,
write -52); data writes rise by 414k and branch mispredictions by 56.6k, so
this is an instruction/front-end win rather than a locality claim.

The complete same-run regression gate remains within its 1.50% tolerance:

| workload | round 198 Ir | round 199 Ir | change |
|---|---:|---:|---:|
| W1 | 37,361,833 | 37,419,954 | +0.15% |
| W5 | 49,167,187 | 49,161,550 | -0.01% |
| W6 | 380,886,401 | 381,784,859 | +0.23% |
| W8 | 441,858,123 | 442,750,570 | +0.20% |
| W10 | 593,693,677 | 588,961,661 | **-0.80%** |
| musl | 5,081,984 | 5,094,583 | +0.24% |
| W6 null | 1,727,484 | 1,727,026 | -0.02% |

Two 301-pair wall runs with reversed arms bracket candidate/control at 0.998
and approximately 1.003, correctly unresolved on this host. Two attractive
extensions were measured and removed: using the cached symbol identity to
skip the `merge_sym` load increased W10 by 3.42M instructions, while caching
a section-wide 32-bit range proof increased it by 4.08M. Both altered branch
shape/register allocation enough to lose despite doing less source-level work.

The output SHA-256 remains
`d25a2e08c0ddfec06e249ef83133937e5fdce9e562a6bb09031cae9e1aa2a503`.
The retained profile is unchanged at
`f01e0dd7689f3a529d816813f6b16343c1480af865de34e8dd88307358ac07fd`;
the round-199 shipping binary is
`b6c4b612402a5f96527f452ae1cecc01eee345a1a380b5c7580e675d8fd7f9d3`.
The full suite is green: 173 ELF integration tests; 50/50 ELF, 30/30 PE and
30/30 Mach-O differential cases; all eight 20-second fuzzers; the 475-cycle
incremental soak; byte-identical self-hosting; and the executable corpus.

## Update — 2026-08-06 (round 198): repeated merge symbols inherit the cached section

Round 197 removed the generic relocation tail from the dominant merge case,
making the work before the fragment memo newly visible. Bald already cached
the last merge section's `(section index, FragMap, output base)`, but reached
that cache by calling `sym_shndx` for every merge relocation. In the common
run of relocations naming the same section symbol, this repeatedly loaded the
symbol's `st_shndx`, tested the rare `SHN_XINDEX` case, and then compared the
result with the section index it had just used.

The merge-heavy loop now also remembers the symbol index that established
the cached section. Repeating that symbol can inherit the existing FragMap
and base directly: a symbol-table entry cannot change sections within one
object. When the symbol changes, the old complete path still computes its
effective section index and compares it with the cached section, preserving
multiple-symbol aliases and section transitions exactly. No symbol value,
hash table, or extra payload is cached. This is why it differs from the
generic per-symbol resolution cache rejected in the apply-loop ledger: that
cache added a data-dependent branch in front of already-hot dense arrays;
this guard removes a symbol-table load and the following section decision.

With the unchanged round-196 profile, exact one-worker W10 falls from
601,131,895 to 593,716,568 instructions (-1.23%). Cachegrind independently
reports 7.42M fewer instructions, 3.57M fewer data reads, 1.00M fewer data
writes, and 968,490 fewer conditional branches. L1 and last-level miss counts
are effectively flat. The complete same-run gate is correspondingly clean:

| workload | round 197 Ir | round 198 Ir | change |
|---|---:|---:|---:|
| W1 | 37,358,408 | 37,365,404 | +0.01% |
| W5 | 49,154,590 | 49,169,434 | +0.03% |
| W6 | 380,880,222 | 380,878,383 | +0.00% |
| W8 | 441,859,187 | 441,863,356 | +0.00% |
| W10 | 601,131,895 | 593,716,568 | **-1.23%** |
| musl | 5,093,009 | 5,087,897 | -0.10% |
| W6 null | 1,734,571 | 1,727,033 | -0.43% |

Two quiet-host 301-pair runs with reversed arms put W10 candidate/control at
0.998 and approximately 0.997. The output remains byte-identical with
SHA-256
`d25a2e08c0ddfec06e249ef83133937e5fdce9e562a6bb09031cae9e1aa2a503`,
executes, and its DWARF decodes. The retained profile remains
`f01e0dd7689f3a529d816813f6b16343c1480af865de34e8dd88307358ac07fd`;
the shipping binary is
`8c2b171dadd27c7d6a5a466af3cb60181a8df544537c235efa8ca577333d8431`.
The full suite is green: 173 ELF integration tests; 50/50 ELF, 30/30 PE and
30/30 Mach-O differential cases; all eight 20-second fuzzers; the 475-cycle
incremental soak; byte-identical self-hosting; and the executable corpus.

## Update — 2026-08-06 (round 197): terminate the dominant merge relocation before generic dispatch

Round 196 removed almost half of W10's fragment-map walks, then exposed a
second uniformity in the same stream. Of 1,001,171 relocations naming an
`SHF_MERGE` section, 989,373 are `R_X86_64_32`, 11,766 are `R_X86_64_64`,
32 are `R_X86_64_PC32`, and none use another type. The dominant case is
therefore 98.82% of the merge stream, but after mapping its fragment Bald
still rejoined the generic relocation tail: it computed the place address,
ran the widened width check, and entered the relocation `match` before doing
an absolute four-byte write.

The merge-heavy const-generic loop now finishes `R_X86_64_32` immediately
after mapping. It retains the same bounds and range errors and writes the
same value, while the const generic removes the arm completely from ordinary
links and AArch64. This is a useful form of specialization because it cuts
an entire control-flow suffix for nearly a million iterations rather than
trying to make any one instruction in that suffix cheaper.

The round also makes the 32-entry merge memo's empty state cheaper. Round 196
used a `u32` validity mask; every lookup formed a shifted bit, tested it, and
updated it on a miss. The table now has separately cleared keys and
uninitialized values. A key stores `input_offset + 1`, reserving zero for an
empty slot, and the zero-key case is explicitly rejected before any value is
read. Values are written before their nonzero keys are published. Clearing
32 keys on a merge-section transition writes about 2.4 MB over the complete
W10 link, but removes the mask operations from all 1,001,171 lookups.

The cache geometry was measured rather than guessed. Low-bit direct mapping
hits 44.75%; xor-folded and multiplicative indices reach only 44.99%. A
same-size two-way LRU reaches 49.40%, but its second probe and replacement
bookkeeping cost 6.5M more instructions than the sentinel direct map. FIFO,
four-way and skewed alternatives were worse, so all associative experiments
were removed.

On source-matched plain builds the combined change reduces one-worker W10
from 633,260,776 to 626,236,815 instructions (-1.11%). PGO again required
care: a fresh source-matched three-pass corpus profile produced 603,710,245
instructions, 2.58M more than leaving this new function record unprofiled.
The retained round-196 profile deliberately preserves every unchanged-function
decision while LLVM discards only the changed relocation record. The exact
repository PGO binary reduces W10 from 613,378,690 to 601,150,564 instructions
(-1.99%). The full same-run gate is:

| workload | round 196 Ir | round 197 Ir | change |
|---|---:|---:|---:|
| W1 | 37,296,208 | 37,350,440 | +0.14% |
| W5 | 49,504,905 | 49,167,966 | -0.68% |
| W6 | 379,199,069 | 380,936,607 | +0.45% |
| W8 | 440,249,657 | 441,877,185 | +0.36% |
| W10 | 613,378,690 | 601,150,564 | **-1.99%** |
| musl | 5,095,536 | 5,095,196 | +0.00% |
| W6 null | 1,728,221 | 1,731,240 | +0.17% |

Cachegrind independently reports 12.22M fewer instructions, 1.86M fewer
data reads, 1.43M fewer data writes, 989,432 fewer indirect branches and
161,953 fewer total branch mispredictions; last-level misses are effectively
flat. Two 301-pair wall runs with reversed arms put W10 candidate/control at
0.999 and approximately 0.991 on a loaded host, so the deterministic work
cut is at least directionally visible without overstating the noisy clock.

The W10 output remains byte-identical with SHA-256
`d25a2e08c0ddfec06e249ef83133937e5fdce9e562a6bb09031cae9e1aa2a503`,
executes, and its DWARF decodes. The retained profile is unchanged at
`f01e0dd7689f3a529d816813f6b16343c1480af865de34e8dd88307358ac07fd`;
the shipping binary is
`02b99d425357ef6ae281a383e0c9f8991b67f92d24c378424c0bf8c5a5fe2048`.
The full suite is green: 173 ELF integration tests; 50/50 ELF, 30/30 PE and
30/30 Mach-O differential cases; all eight 20-second fuzzers; the 475-cycle
incremental soak; byte-identical self-hosting; and the executable corpus.

## Update — 2026-08-06 (round 196): memoize the recurring merge-offset working set

Round 195 made each individual fragment lookup cheaper, but W10 still made
1,001,171 of them. A census of the actual relocation streams exposed a
non-obvious reuse shape: fewer than 1% of merge offsets repeat immediately,
yet 58.2% repeat somewhere within the same input merge section. This is why a
conventional last-value cache looks pointless even though substantial reuse
is present. A 32-entry direct map captures about 45% of the executed lookups;
64 entries capture more, but not enough to pay for their larger hot footprint.

The merge-heavy relocation specialization now keeps that 32-entry memo on
each copy job's stack. Its index is the low five bits of the input offset and
each valid entry stores the exact input offset and mapped output offset. The
existing last-section cache tells us exactly when the target merge section
changes, so clearing one `u32` validity mask on that transition removes the
need to tag all 32 entries with a section index. The complete memo is 512
bytes. `MaybeUninit` avoids filling it on entry; a slot is read only after its
validity bit is set. The `MERGE_FIRST` const generic compiles the entire memo
out of ordinary links and AArch64.

That compact representation mattered. Storing the section index in every
entry made the table 768 bytes and cost 4.92M more W10 instructions. A compact
64-entry table removed another 2.85M instructions, but was about 0.1% slower
in 301 production-default pairs, so it was rejected. The retained exact PGO
binary falls from 629,721,591 to 613,326,917 one-worker W10 instructions
(-2.60%), eliminating about 450,000 complete fragment-map walks. Cachegrind
independently reports 8.35M fewer data reads, 3.76M fewer conditional
branches and 145k fewer conditional mispredictions. It adds 2.10M memo writes,
but only 5,988 L1 write misses, and last-level misses are effectively flat.

The matching relocation profile needed the same separation from stable
history as round 194. An equal old/new merge perturbed unrelated code layout
by as much as 1.29%. Giving the round-195 profile 1000:1 weight preserves its
unchanged-function decisions, while the changed relocation function can only
take a matching record from the new three-pass corpus profile. The resulting
same-run gate is neutral outside W10:

| workload | round 195 Ir | round 196 Ir | change |
|---|---:|---:|---:|
| W1 | 37,250,557 | 37,300,290 | +0.13% |
| W5 | 49,565,943 | 49,511,973 | -0.10% |
| W6 | 379,405,502 | 379,212,716 | -0.05% |
| W8 | 440,397,524 | 440,235,137 | -0.03% |
| W10 | 629,721,591 | 613,326,917 | **-2.60%** |
| musl | 5,088,058 | 5,084,425 | -0.07% |
| W6 null | 1,731,102 | 1,731,212 | +0.00% |

Two exact-binary 301-pair runs with reversed arms put W10 at 0.997 and
approximately 0.996 candidate/control. The output remains byte-identical with
SHA-256
`d25a2e08c0ddfec06e249ef83133937e5fdce9e562a6bb09031cae9e1aa2a503`,
executes, and its DWARF decodes. The retained profile SHA-256 is
`f01e0dd7689f3a529d816813f6b16343c1480af865de34e8dd88307358ac07fd`;
the shipping binary is
`cc75ad302686b9d70e24202f38c0223cffae56b9a77581d6fa9779390e4eda0c`.
The full suite is green: 173 ELF integration tests; 50/50 ELF, 30/30 PE and
30/30 Mach-O differential cases; all eight 20-second fuzzers; the 475-cycle
incremental soak; byte-identical self-hosting; and the executable corpus.

## Update — 2026-08-06 (round 195): build lazy fragment radices without writing every slot twice

Round 194's relocation work made `FragMap::map_offset` the next clear W10
target. Its lazy 64-byte radix is built for 2,035 merge sections and contains
309,976 `u32` slots. The builder allocated each index with `vec![0; nb]`, then
immediately walked the same complete slice and overwrote every zero with the
fragment index at that bucket floor. The initial fill had no semantic purpose:
there is no early exit, and no bucket is left unwritten.

The builder now allocates capacity, writes every element through the vector's
`MaybeUninit` spare-capacity slice, and sets the length only after all slots
are initialized. The unsafe operation is narrow and auditable: the loop is
over the exact `[..nb]` spare slice and writes its current slot once on every
iteration. The existing lazy policy is unchanged, so links that never look up
merge offsets still build no radix at all.

One-worker W10 with the exact merged PGO profile falls from 633,087,453 to
629,716,500 instructions (-0.53%). The builder itself falls from 10,775,130
to 9,772,194 instructions (-9.3%). Cachegrind independently reports 1.16M
fewer data writes and 0.96M fewer conditional branches; L1 and last-level
misses are effectively unchanged. The complete same-run gate is:

| workload | round 194 Ir | round 195 Ir | change |
|---|---:|---:|---:|
| W1 | 37,378,053 | 37,256,395 | -0.33% |
| W5 | 49,567,981 | 49,564,288 | -0.01% |
| W6 | 379,149,017 | 379,388,833 | +0.06% |
| W8 | 440,169,458 | 440,406,323 | +0.05% |
| W10 | 633,087,453 | 629,716,500 | **-0.53%** |
| musl | 5,091,370 | 5,093,427 | +0.04% |
| W6 null | 1,730,782 | 1,727,974 | -0.16% |

Two 301-pair production-default runs, with the arms reversed, put W10 at
1.001 candidate/control and then approximately 0.999. The deterministic work
reduction therefore does not yet resolve above wall-clock noise, and is not
claimed as one. A denser 32-byte radix removed more walk instructions but
added cache misses and reproducibly lost about 0.3%-0.4% wall time. Packing
its indices to 16 bits restored the old footprint, but the required per-lookup
representation dispatch made plain W10 3.07M instructions worse. A 16-byte
radix was worse still. All were reverted.

W10 remains byte-identical with SHA-256
`d25a2e08c0ddfec06e249ef83133937e5fdce9e562a6bb09031cae9e1aa2a503`.
The retained profile SHA-256 is
`67b2426776294389a84d16cc95b355136c88d1b530db4b6ce3e519f98d87f961`;
the shipping binary is
`5aee49997c1a13db2af85dbf9cd69bf963e50a0affd9c7b5c325256af6f2d826`.
The full suite is green: 173 ELF integration tests; 50/50 ELF, 30/30 PE and
30/30 Mach-O differential cases; all eight 20-second fuzzers; the 475-cycle
incremental soak; self-hosting; and the executable corpus.

## Update — 2026-08-06 (round 194): skip discarded symbol-value loads on merge-heavy relocations

W10 applies 1,675,532 relocations, and 1,001,171 of them (59.75%) target a
section symbol in an `SHF_MERGE` section. Those relocations cannot use the
ordinary precomputed symbol value: ELF's `S+A` names a fragment, so the apply
loop replaces it with the fragment's deduplicated output address. Bald was
nevertheless loading `values[sym_idx]` and testing it for the deferred-value
sentinel before learning from the adjacent `merge_sym` table that the value
would immediately be discarded.

The loop now has a merge-first x86-64 instantiation for genuinely large merge
jobs. It tests `merge_sym` first and loads `values` only on the minority
non-merge path; ordinary links and AArch64 retain the previous value-first
ordering. The selection is free: round 193 already counted representative
fragments to pre-size the dedup tables, and its 65,536-fragment gate now also
travels through `Bin` and `Layout`. W10 crosses it with 417,148 fragments;
W5 has 29,441 and W6/W8 have 6,028, so their hot loops do not change. This is
shape specialization rather than a workload-name special case.

The distribution is stronger at job granularity than the global percentage
suggests. Of 9,157 output jobs containing merge references, 8,053 contain
only merge relocations; together those jobs account for 1,200,113
relocations. The merge-first loop therefore removes a dependent value-table
load and its sentinel comparison from long, internally uniform runs. On a
source-matched plain build, deterministic one-worker W10 fell from
658,922,302 to 651,247,523 instructions (-1.16%), and `apply_relocations`
itself fell from 83,565,982 to 80,105,965. Cachegrind independently reports
10.71M fewer data references, 1.02M fewer branches, and 25,398 fewer branch
mispredictions, with effectively unchanged last-level misses. The output is
byte-identical.

PGO made this unusually hard to retain. All three architecture/ordering
instantiations inline into one public function, while the training corpus
invokes the ordinary W6/W8 shape three times as often as W10. A fresh profile
therefore laid out the merge-first clone worse even though its internal loop
was busier. Reweighting only that LLVM record, using a W10-only profile,
outlining the loop, a runtime mode branch, and a one-test control-flow rewrite
were all measured and rejected: each improved its local-looking metric while
raising whole-link instructions by 0.5%-4.4%. The retained profile merges the
stable round-193 history with a source-matched corpus profile and is the only
variant that preserved the wall-time win without disturbing the broad gate.

The exact final PGO instruction gate is deliberately reported rather than
hidden behind the stronger plain-build result:

| workload | round 193 Ir | round 194 Ir | change |
|---|---:|---:|---:|
| W1 | 37,579,979 | 37,359,180 | -0.58% |
| W5 | 49,319,181 | 49,554,407 | +0.47% |
| W6 | 379,782,773 | 379,165,367 | -0.16% |
| W8 | 441,276,732 | 440,240,917 | -0.23% |
| W10 | 632,225,174 | 633,092,263 | +0.14% |
| musl | 5,093,542 | 5,083,451 | -0.19% |
| W6 null | 1,730,380 | 1,732,880 | +0.14% |

Despite that essentially flat W10 instruction result, 201 interleaved
production-default pairs put candidate/control at 0.997 paired median; an
independent run with the arms reversed put it at about 0.996. This agrees
with the reduced load/dependency traffic rather than claiming an instruction
count win. W10 outputs have SHA-256
`d25a2e08c0ddfec06e249ef83133937e5fdce9e562a6bb09031cae9e1aa2a503`.
The retained profile SHA-256 is
`a657f885b5751a3cc11d8c4614d3b1ec517188f4a400a2da1e15adfd1f2942d3`;
the shipping binary is
`eb5b307c5ba30cf8d8982c4f62c14167569d85b7bf9d95b8134515599c25d852`.
The full suite is green: 173 ELF integration tests; 50/50 ELF, 30/30 PE and
30/30 Mach-O differential programs; all eight 20-second fuzzers; 475
incremental soak cycles; byte-identical self-host; and all available corpus
checks. Cross-platform-only skips remain loud in the census.

## Update — 2026-08-06 (round 193): pre-size large merge-dedup tables from the observed workload

Round 192 made each merge-dedup shard's SwissTable fingerprint fully random,
then exposed the next source of avoidable work: W10 grew each of its eight
tables repeatedly while inserting 417,148 representative fragments. Only
121,080 fragments survive as distinct values (29.0%), distributed tightly at
14,995-15,361 entries per shard. The grow-and-rehash path retired 12.12M
instructions even though the final capacity class was predictable before the
first insertion.

`dedup_frags` now counts the fragments in representative sections and, for
genuinely large jobs, reserves 30% of that count across the eight shards.
That selects the same bucket class the W10 tables eventually reached, while
retaining exact byte comparison as the collision authority. The 65,536-entry
gate matters: W6/W8 have 6,028 representative fragments and W5 has 29,441, so
ordinary links keep the zero-capacity tables and pay neither speculative
memory nor a new allocation. This also avoids repeating an older failed
experiment which reserved for every fragment and committed about four times
the eventual table footprint.

On the source-matched plain build, W10's whole-link callgrind count fell from
669.89M to 658.97M (-1.63%); `dedup_frags` fell from 63.19M to 52.26M
(-17.3%), and `reserve_rehash` from 12.12M to 1.13M. Cachegrind independently
reports 2.51M fewer data references, 128k fewer L1 data misses, 27.5k fewer
last-level misses, 1.29M fewer branches, and 66.7k fewer mispredictions. A
512-entry direct-mapped duplicate cache found 185,789 repeated fragments but
was correctly rejected: it added 5.49M instructions, 74k L1 misses and 101k
branch mispredictions. Adaptive reservations after the first 1,024 or 4,096
fragments were more general but recovered only about half the deterministic
win because the first growth passes had already happened.

Profile feedback required unusual care. A fresh source-matched three-pass
profile made W10 faster but perturbed unrelated code placement by 0.6%-1.1%.
Reusing round 192's profile was not valid either: LLVM rejected the changed
`dedup_frags` record on its control-flow hash. Merging the old and new
profiles gives unchanged functions six corpus passes of stable history while
selecting the matching new record for the changed function. With that merged
profile, 201 production-default pairs put W10 at 0.984 candidate/control;
301 reversed pairs independently put it at about 0.979. W6/W8 were neutral
within noise. The exact shipping one-worker, cache-off trace is:

| workload | round 192 Ir | round 193 Ir | change |
|---|---:|---:|---:|
| W1 | 37,525,128 | 37,594,187 | +0.18% |
| W5 | 49,407,654 | 49,309,286 | -0.19% |
| W6 | 379,656,650 | 379,785,404 | +0.03% |
| W8 | 440,993,257 | 441,287,722 | +0.06% |
| W10 | 646,032,065 | 632,222,154 | **-2.14%** |
| musl | 5,087,544 | 5,080,491 | -0.13% |
| W6 null | 1,734,080 | 1,732,983 | -0.06% |

In that final W10 pair, `dedup_frags` falls from 67,250,697 to 54,406,919
instructions (-19.1%). Both outputs have SHA-256
`d25a2e08c0ddfec06e249ef83133937e5fdce9e562a6bb09031cae9e1aa2a503`,
execute, and the output DWARF decodes. The retained merged profile SHA-256 is
`5dc2f7cb639f4eb666e3852b6242337bccb4a498192f486afffa31c384230684`;
the shipping binary is
`003fbd8ee97b83d4a6fd0c53c60bcf50060f43ff5de4f2e3f70073ca6f3ad70a`.
The full suite is green: 173 ELF integration tests; 50/50 ELF, 30/30 PE and
30/30 Mach-O differential programs; all eight 20-second fuzzers; 475
incremental soak cycles; byte-identical self-host; and all available corpus
checks. Cross-platform-only skips remain loud in the census.

## Update — 2026-08-06 (round 192): preserve hash-table entropy inside merge shards

Round 191 exposed W10's next critical arm: deduplicating 413,951
`SHF_MERGE` fragments took about 4.4 ms, versus only 4,813 fragments after
whole-section aliases on W6/W8. The fragment hash looked uniformly random and
the eight content shards looked balanced, but the shard selector and the
per-shard hash table were silently consuming the same entropy. Bald selected
a shard with the hash's top three bits; hashbrown's SwissTable also stores the
top seven bits as its SIMD control-byte fingerprint. Every entry in one table
therefore shared three fingerprint bits, leaving only four effective bits and
admitting roughly eight times as many false fingerprint candidates as the
table design expects.

The fix is deliberately smaller than the diagnosis: select the deterministic
shard from three middle hash bits. Practical table capacities consume low
bits for their initial bucket, while the control byte retains all seven high
bits, so both remain fully distributed inside a shard. No hash is weakened,
no extra instruction is added per fragment, and exact byte comparison remains
the collision authority. Fragment order changes deterministically because
the shard partition changes; W6/W8/W10 repeat byte-for-byte from the new
source, execute, and W10's DWARF decodes cleanly.

This interaction was difficult to see in ordinary profiles: the excess work
is attributed to generic hashbrown probing, both component algorithms are
individually sound, and whole-section dedup hides the problem almost entirely
on W6/W8. Re-keying each table hash with an odd multiply first confirmed the
mechanism and improved plain W10, but middle-bit sharding removed the ongoing
multiply as well. Sixteen shards appeared faster in one short parallel run;
a 201-pair audit made it neutral while one-worker instructions regressed, so
both the fixed and adaptive variants were reverted.

On the source-matched plain build, 101 interleaved pairs against round 191
gave 0.981 on W10, 1.001 on W6, and 0.990 on W8. The deterministic W10 trace
reduced `dedup_frags` from 65.71M to 63.19M instructions (-3.83%) and the
whole link from 672.42M to 669.91M (-0.37%). The final shipping build retains
round 191's compatible profile: a new three-pass profile made unrelated code
placement about 0.7% dearer across W6/W8 despite making the target function
faster, so it was measured and rejected. On 301 PGO pairs, W10, W6, and W8
each report a 0.997 candidate/control paired median. The exact shipping W10
trace falls from 647,286,765 to 646,057,360 instructions (-0.19%); its
`dedup_frags` region falls from 68,464,705 to 67,250,697 (-1.77%). The complete
same-run PGO gate is neutral or better on every row:

| workload | round 191 Ir | round 192 Ir | change |
|---|---:|---:|---:|
| W1 | 37,653,970 | 37,538,293 | -0.30% |
| W5 | 49,493,426 | 49,416,767 | -0.15% |
| W6 | 379,688,634 | 379,670,738 | 0.00% |
| W8 | 441,004,575 | 440,954,751 | -0.01% |
| musl | 5,082,397 | 5,068,987 | -0.26% |
| W6 null | 1,733,348 | 1,731,485 | -0.10% |

The retained profile SHA-256 is
`4bf3c828fdd107b991d1b8873781ea971406b413c6be0eaef803c3e978758a8b`;
the shipping binary is
`c583385cc331fdce845f6b2a6cbb7853a3c215d764f47a189432c5263e2b7eb3`.
The full suite is green: 173 ELF integration tests; 50/50 ELF, 30/30 PE and
30/30 Mach-O differential programs; all eight 20-second fuzzers; 475
incremental soak cycles; byte-identical self-host; and all available corpus
checks. Cross-platform-only skips remain loud in the census.

## Update — 2026-08-06 (round 191): fuse static-symbol planning into layout

The writer still opened with a hard barrier before `set_len`/`mmap`: build the
complete output `.symtab` plan, then count its string bytes so the final file
size was known. On W6/W8, `collect_symtab` cost about 0.75-0.93 ms while the
fresh-output open arm cost only 0.04-0.06 ms. A prior attempt to mmap an upper
bound and collect symbols beside copy+relocate lost roughly 4 ms because it
put collection on the main writer join and prevented precise tail prefaulting.

The missing observation was that layout had just streamed every one of those
symbols already. Its global pass assigns each resolved global's final value;
its per-file pass assigns every local value and merge-section flag. Both now
emit the corresponding static-symbol record while the symbol, placement, and
value are hot. Global compaction overlaps the per-file value pass, and a
`SymtabPlan` carries the stable file-then-resolution order into the writer.
Incremental input-to-output symbol origins travel with the same plan. `-s`
skips the extra records and their section-index table entirely.

This is deletion by fusion rather than phase shifting: the old second global
walk, second local walk, and separate writer barrier are gone. Writer startup
now performs only the name-byte size reduction beside `open`, taking about
0.08-0.09 ms in total. W6/W8 and stripped W6 remain byte-identical to round
190, including their static tables and incremental slot ordering.

On 301 interleaved plain-build pairs against round 190, paired ratios are
0.990 (W6), 0.988 (W8), and 0.992 (W5; its unpaired median ratio is 0.978).
After the canonical source-matched three-pass PGO retrain, 101
production-default pairs give 0.994 (W6), 0.989 (W8), 0.993 (W10), 0.998
(W5), 0.981 (W1), and 1.008 (musl, roughly 0.02 ms). The same-run PGO
instruction gate improves every full link:

| workload | round 190 Ir | round 191 Ir | change |
|---|---:|---:|---:|
| W1 | 38,067,869 | 37,666,340 | -1.05% |
| W5 | 49,712,845 | 49,480,736 | -0.46% |
| W6 | 382,922,305 | 379,741,522 | -0.83% |
| W8 | 444,264,515 | 440,991,831 | -0.73% |
| musl | 5,145,595 | 5,079,450 | -1.28% |
| W6 null | 1,731,646 | 1,730,791 | -0.04% |

W6 and W8 retain SHA-256 respectively
`e61581a8a812d3d712873a53ff8601f1f9dbad72d07385dd5910feefede023f7`
and `82bbe9f68f3ce242645011851261695ced5a9b0d4a552dcbe99487d334ca283e`.
The source-matched profile SHA-256 is
`4bf3c828fdd107b991d1b8873781ea971406b413c6be0eaef803c3e978758a8b`;
the shipping binary is
`b1d680df5bd5b49ef2f970f62248155a076f9a5bcfbaabf5776bb24965acbbe4`.
The full suite is green: 173 ELF integration tests; 50/50 ELF, 30/30 PE and
30/30 Mach-O differential programs; all eight 20-second fuzzers; 475
incremental soak cycles; byte-identical self-host; and all available corpus
checks. Cross-platform-only skips remain loud in the census.

## Update — 2026-08-06 (round 190): pre-shard COMDATs while parsing

Round 189 made each COMDAT descriptor small, but resolution still began with a
parallel per-file counting sort: stream every descriptor once to count its
shard, allocate an order array and offsets, then stream the descriptors again
to scatter their indices. Only after that whole parallel phase and its barrier
could the 16 ownership shards start. That work was unavoidable only because
the partition was being built too late.

Parsing now counts each descriptor's shard as it is decoded, then builds the
same stable index partition while the just-written descriptor table is still
cache-hot. Resolution directly streams those prebuilt ranges, removing the
per-file allocation phase and its barrier without changing first-in-link-order
ownership. The old raw `SHT_GROUP` index array also became redundant after
decoding and is no longer copied into the persistent arena. Relocatable links,
the only later users, discover their `SHT_GROUP` sections from the section
headers on their cold path. On W6 that removes about 272 KB of persistent
indices; one representative one-worker run reduced resolve allocation from
18.2 to 17.9 MB and resolve faults from 2,728 to 2,679.

The distinction between *where* and *how much* work happens mattered here.
The plain one-worker instruction gate is almost neutral: W1 +0.18%, W5
+0.01%, W6/W8 +0.09%, musl +0.04%, and W6 null +0.03%. Nevertheless, 301
interleaved plain-build pairs against round 189 improve by 1.2% on W6, 1.9%
on W8, and 2.1% on W5 by paired median. The saved cache misses, page faults,
allocation traffic, and resolve barrier are not represented by retired
instruction count.

After the canonical source-matched three-pass PGO retrain, 101
production-default pairs give candidate/control paired ratios of 0.990 (W6),
0.985 (W8), 0.993 (W10), 1.000 (W5), 1.003 (W1), and 1.009 (musl; roughly
0.02 ms). The final same-run PGO instruction gate remains below the 1.50%
ceiling on every row:

| workload | round 189 Ir | round 190 Ir | change |
|---|---:|---:|---:|
| W1 | 37,608,600 | 38,043,338 | +1.15% |
| W5 | 49,552,566 | 49,708,546 | +0.31% |
| W6 | 380,022,209 | 382,923,625 | +0.76% |
| W8 | 441,088,790 | 444,244,860 | +0.71% |
| musl | 5,082,957 | 5,108,203 | +0.49% |
| W6 null | 1,732,370 | 1,738,686 | +0.36% |

W6 and W8 remain byte-identical to round 189, with SHA-256 respectively
`e61581a8a812d3d712873a53ff8601f1f9dbad72d07385dd5910feefede023f7`
and `82bbe9f68f3ce242645011851261695ced5a9b0d4a552dcbe99487d334ca283e`.
The source-matched profile SHA-256 is
`7974ac28e6146da89bee8e9eed5eab4aa32c0d9b27826750871ca8be69ebf0c6`;
the shipping binary is
`7cfa27e93f9c301e2c51340c6ee5f5d8be09807ce1ed4172f722dd045c672134`.
The full suite is green: 173 ELF integration tests; 50/50 ELF, 30/30 PE and
30/30 Mach-O differential programs; all eight 20-second fuzzers; 475
incremental soak cycles; byte-identical self-host; and all available corpus
checks. Cross-platform-only skips remain loud in the census.

## Update — 2026-08-06 (round 189): pack the COMDAT working set

After round 188 shortened merge prescan, W8's next exposed prologue arm was
COMDAT dedup. Its 67,983 groups spend about 1.4-1.5 ms building per-file shard
permutations, versus roughly 0.35-0.50 ms deciding ownership and 0.35-0.40 ms
filling the 25,843 losing groups' discard masks. The partition pass streamed
48-byte parse records twice even though it only needed four facts: the 4-bit
deterministic route, keyed identity, signature length, and member slice.

`ComdatGroup` now carries exactly those facts in 32 bytes. The full route hash
becomes its already-final shard byte, and the signature fat pointer becomes a
length; the member slice remains intact for loser masks. A shared shard-count
constant keeps parse and resolution coupled at compile time. This retains both
independent name-identity lanes: the deterministic route still selects the
partition and the keyed confirmation plus length still decides equality.
The 67,983-record table falls from 3.26 MB to 2.18 MB, measured arena use falls
1.1 MB, and one representative W6 run saw about 75 fewer resolve-phase faults.

Two more ambitious alternatives were measured and rejected. One global stable
counting sort saved only ~0.15 ms of setup and made ownership 0.3-0.9 ms slower
by losing per-file locality. Letting all 16 shards scan every parse table
removed setup entirely but moved 1.5-2.2 ms into redundant reads. Packing wins
without adding work or changing the proven first-in-link-order algorithm.

On 301 interleaved plain-build pairs against round 188, paired ratios were
0.991 (W6), 0.996 (W8), and 0.989 (W5). The plain one-worker gate was
instruction-neutral (-0.02% W6/W8, +0.00% W5), as expected for a locality and
page-footprint change. W6, W8, and W5 outputs are byte-identical and execute.

After the canonical source-matched three-pass PGO retrain, 101
production-default pairs gave 1.001 (W6), 0.989 (W8), 0.992 (W10), 0.983
(W5), 1.025 (W1), and 0.973 (musl). W1's apparent 0.16 ms regression reversed
to 0.992 over 301 pairs; W6 remained neutral at 1.002. The deterministic PGO
gate improves five of six full-link rows:

| workload | round 188 Ir | round 189 Ir | change |
|---|---:|---:|---:|
| W1 | 37,778,240 | 37,586,668 | -0.50% |
| W5 | 49,644,504 | 49,582,981 | -0.12% |
| W6 | 383,021,437 | 380,096,498 | -0.76% |
| W8 | 443,721,509 | 441,123,538 | -0.58% |
| musl | 5,115,178 | 5,110,369 | -0.09% |
| W6 null | 1,736,633 | 1,737,870 | +0.07% |

W6 and W8 remain byte-identical to round 188, with SHA-256 respectively
`e61581a8a812d3d712873a53ff8601f1f9dbad72d07385dd5910feefede023f7`
and `82bbe9f68f3ce242645011851261695ced5a9b0d4a552dcbe99487d334ca283e`.
The source-matched profile SHA-256 is
`74c0ab472a1253a3472332cae87177d61b60e37edf9c743c38e92b9079c230b8`;
the shipping binary is
`b7e91e55163932ecc5235c98da052931a8379b8a8154afe6e2a850fae0f78862`.
The full suite is green: 173 ELF integration tests; 50/50 ELF, 30/30 PE and
30/30 Mach-O differential programs; all eight 20-second fuzzers; 475
incremental soak cycles; byte-identical self-host; and all available corpus
checks. Cross-platform-only skips remain loud in the census.

## Update — 2026-08-06 (round 188): deduplicate exact merge sections before parsing fragments

The W8 merge prescan looked irreducible because it had to parse, hash, shard,
and fragment-deduplicate 9,391 `SHF_MERGE` sections. Looking one level above
the fragment algorithm exposed the missing invariant: 8,778 of those sections
(93.5%) are exact whole-section duplicates, while their combined contents are
only 0.7 MiB. Bald now hashes that small corpus once, scans and deduplicates
only the first exact occurrence, and lets every later occurrence share the
representative's finished `FragMap`.

The hash is only a routing hint. An alias requires the same canonical output
name, string/non-string fragment grammar, entry size, and byte-for-byte
contents, so collisions cannot affect correctness. Representatives alone own
and emit fragments; aliases share their immutable offset map for relocations
but are excluded from the merge writer and debug-compression assembler. First
occurrence wins in input order, preserving deterministic output order.

The apparently obvious version was not generally fast. Hashing every merge
section added a second 19.9 MiB content pass to W10, where only 1,662 of 3,296
sections repeat, and regressed it 2.8%; W5 regressed 2.2%. Even a 128-byte
per-section cap retained enough lookup/setup work to lose on those shapes.
The final algorithm therefore runs only with at least 2,048 merge sections
and at most 1 MiB of total merge contents. Smaller or byte-heavy links jump
straight into the old scanner without even computing a byte total or building
the representative table. The gate is a workload-shape guardrail, not a
correctness dependency.

On the source-matched plain build, 301 interleaved pairs against round 187
gave paired ratios of 0.987 on W6 and 0.984 on W8; W5 was 1.010 (about 0.05
ms). The deterministic one-worker instruction comparison separates the real
effect from that sub-millisecond wall noise:

| workload | round 187 Ir | round 188 Ir | change |
|---|---:|---:|---:|
| W1 | 37,091,354 | 37,395,448 | +0.81% |
| W5 | 50,142,790 | 50,417,435 | +0.54% |
| W6 | 414,552,525 | 401,220,349 | **-3.21%** |
| W8 | 483,577,444 | 470,250,669 | **-2.75%** |
| musl | 5,573,053 | 5,580,747 | +0.13% |
| W6 null | 1,735,245 | 1,739,676 | +0.25% |

After the canonical source-matched three-pass PGO retrain, 101 cache-off,
production-default pairs gave paired ratios of 0.980 (W6), 0.980 (W8), 1.006
(W10), 1.005 (W5), 1.006 (W1), and 1.006 (musl). The final PGO instruction
gate improves W6 by 3.84% and W8 by 3.53%; W1 +0.37%, W5 +0.25%, musl +0.82%,
and W6 null -0.20% all remain inside the 1.50% ceiling.

The corresponding 101-run interleaved standings against Wild used unique
outputs, disabled Bald's cache child, production defaults, and executed every
linked program:

| workload | Bald minimum / median | Wild minimum / median | Wild/Bald |
|---|---:|---:|---:|
| W6 | **22.37 / 25.53 ms** | 24.38 / 29.38 ms | 1.09x / 1.15x |
| W8 | **22.27 / 24.21 ms** | 22.89 / 26.22 ms | 1.03x / 1.08x |
| W10 | **25.79 / 34.00 ms** | 28.58 / 40.12 ms | 1.11x / 1.18x |
| W5 | **4.75 / 5.72 ms** | 6.62 / 7.87 ms | 1.39x / 1.38x |
| W1 | **5.43 / 5.93 ms** | 11.47 / 12.92 ms | 2.11x / 2.18x |
| musl | **2.00 / 2.29 ms** | 3.81 / 4.21 ms | 1.91x / 1.84x |

W6 and W8 remain byte-identical to round 187 and execute, with SHA-256
respectively
`e61581a8a812d3d712873a53ff8601f1f9dbad72d07385dd5910feefede023f7`
and `82bbe9f68f3ce242645011851261695ced5a9b0d4a552dcbe99487d334ca283e`.
The source-matched profile SHA-256 is
`6273598f6542904158b1aecebb1faf925aa36e151452606de4bd9b88352f7437`;
the shipping binary is
`e66812dd30e1664f55d8d4b456bedae535a7b97efcd8d5ccd7ea2e320964581c`.
The full suite is green: 173 ELF integration tests; 50/50 ELF, 30/30 PE and
30/30 Mach-O differential programs; all eight 20-second fuzzers; 475
incremental soak cycles; byte-identical self-host; and all available corpus
checks. Cross-platform-only skips remain loud in the census.

## Update — 2026-08-06 (round 187): overlap both halves of the build-ID hash

The output writer already hid most content hashing under metadata assembly,
but its final digest still read every chunk from the content/metadata boundary
through the end of the file. On W8 that is roughly 18 MiB of completed symbol
and string tables serialized after the writer join. The important observation
is that the metadata arm owns that entire tail: once it has assembled the
section headers, no other arm can change any globally aligned chunk wholly
inside its slice. It now hashes those chunks itself while the content arm
hashes its own completed chunks. The single 1 MiB chunk straddling the slice
boundary remains after the join.

Wide hash builds also finalize the ELF and program headers in the content arm
before that arm starts hashing. This makes chunk zero final early as well, so
the serial digest falls from the header plus the whole metadata tail to only
the boundary chunk. Narrow pools retain the old post-join ordering: duplicating
parallel work there cost more than it hid, and an early prototype that hashed
the tail before a small-file fallback exposed exactly that trap.

The digest is unchanged. W6 and W8 remain byte-identical to round 186 and
execute, with SHA-256 respectively
`e61581a8a812d3d712873a53ff8601f1f9dbad72d07385dd5910feefede023f7`
and `82bbe9f68f3ce242645011851261695ced5a9b0d4a552dcbe99487d334ca283e`.
An unaligned-split unit test also reconstructs the same partial sequence and
final digest as a whole-file hash.

On 51 fresh, interleaved W8 phase pairs, the required writer suffix
(`copy+reloc+tail` plus `headers+tail`) fell from a 5.799 ms median to 5.592
ms. The paired median saving was 0.164 ms and the mean saving 0.246 ms; W6 was
neutral to slightly faster at -0.017 ms paired. The final serial
`write.digest` itself fell from about 0.399 ms to 0.057-0.066 ms. A separate
301-pair isolation of finalizing the headers early improved W6 by 0.2% and W8
by 0.4%, with W10 neutral.

After the canonical source-matched three-pass PGO retrain, 101
production-default pairs against round 186 gave paired ratios of 0.990 (W6),
1.003 (W8), 0.997 (W10), 1.002 (W5), 0.997 (W1), and 0.987 (musl). The
one-worker path deliberately does not schedule the parallel digest; its plain
instruction gate is correspondingly neutral (-0.06% to +0.01% across the
large corpus, with musl -0.17%), and the shipping PGO gate remains within its
1.50% limit on every row.

The source-matched profile SHA-256 is
`a0093a63e59081df3d961426e6bc3c02205fc1b925124ecffabaa21e6e7d2dc6`;
the shipping binary is
`4c08f0ddc74d0cdfce31bfbbc7729805166a58480f76e15c0d18173eea99758f`.
The full suite is green: 173 ELF integration tests; 50/50 ELF, 30/30 PE and
30/30 Mach-O differential programs; all eight 20-second fuzzers; 475
incremental soak cycles; byte-identical self-host; and all available corpus
checks. Cross-platform-only skips remain loud in the census.

## Update — 2026-08-06 (round 186): exact-read known small inputs

The input loader had one 4 KiB constant doing two different jobs. On links
that deliberately skip file metadata it is the optimistic read probe: bytes
past EOF save a stat and mmap, but bytes below a larger file's EOF are thrown
away before that file is mapped. Four KiB remains the measured right bound for
that speculation. Large-link mode, however, already obtains each input's size
to suppress memmap2's own `fstat`; it can choose an exact read without wasting
a byte. That path now reads known-size objects through 16 KiB directly into
the arena while the unknown-size probe stays at 4 KiB.

On W8, 294 inputs fit under 4 KiB and 321 fit under 16 KiB. The extra 27
objects total only 328,400 bytes. `strace -f -c` confirms the intended syscall
exchange on a source-matched plain build: `mmap` falls 508 -> 478 and `pread64`
rises 303 -> 331, with the 833 `statx` calls unchanged. The output stays
byte-identical. Sixty-one pinned, interleaved plain-build pairs gave paired
ratios of 0.980 on W6 and 0.988 on W8; W10 was 0.993, W5 0.999, W1 1.000 and
musl 1.012.

The bound was swept rather than assumed. At 32 KiB another 65 W8 objects move
off mmap, but that copies about 1.4 MiB more input into private arena pages.
Under the fault-contended run W8 regressed 1.101 paired while W6 improved;
controls were neutral. Sixteen KiB is retained as the point that removes mmap
traffic without pushing GC's already larger resident set into the next
regime.

After a source-matched full-corpus PGO retrain, 101 production-default pairs
against round 185 gave paired ratios of 0.991 (W6), 0.997 (W8), 0.984 (W10),
0.970 (W5), 1.004 (W1), and 0.985 (musl). The large-link wall gain is modest,
but the deterministic one-worker gate improves every row:

| workload | round 185 Ir | round 186 Ir | change |
|---|---:|---:|---:|
| W1 | 37,594,794 | 37,460,254 | -0.35% |
| W5 | 49,395,581 | 49,107,589 | -0.58% |
| W6 | 398,094,289 | 395,220,545 | -0.72% |
| W8 | 460,465,037 | 456,075,382 | -0.95% |
| musl | 5,124,702 | 5,055,876 | -1.34% |
| W6 null | 1,734,393 | 1,724,601 | -0.56% |

This round also repaired the tools that certify those numbers. Valgrind
reproducibly raised `SIGBUS` while its large shared output mapping lived on
this host's regular `/tmp`; `perf-gate.sh` now prefers `/dev/shm` when at least
1 GiB is free and exposes `BALD_GATE_TMPDIR` as an override. PGO generation
then found the desktop runtime tmpfs completely full and lost several raw
profiles; `pgo-train.sh` applies the same capacity check, supports
`BALD_PGO_TMPDIR`, and removes its exact scratch directory on failure.

W6/W8 remain byte-identical to round 185 (SHA-256 respectively
`e61581a8a812d3d712873a53ff8601f1f9dbad72d07385dd5910feefede023f7`
and `82bbe9f68f3ce242645011851261695ced5a9b0d4a552dcbe99487d334ca283e`).
The source-matched profile SHA-256 is
`418158b68c2810e5e246434cb052c4851ed5f59ab807c53e8fd728a1baa8e1f7`;
the shipping binary is
`ae30beca5551fedf03d144eda52a51bf69c125c2aa01ac691caac7da452e6f0f`.
The full suite is green: 173 ELF integration tests; 50/50 ELF, 30/30 PE and
30/30 Mach-O differential programs; all eight 20-second fuzzers; 475
incremental soak cycles; byte-identical self-host; and all available corpus
checks. Cross-platform-only skips remain loud in the census.

## Update — 2026-08-06 (round 185): use hardware POPCNT for GC edge ranks

GC compacts its global-symbol edge set before graph traversal. It first builds
a rank table over a referenced-symbol bitmap, then rewrites every global edge
by counting the set bits below its original symbol index. W8 performs 335,628
of those edge rewrites. Rust's generic x86-64 target does not include POPCNT,
so each `count_ones` in both loops expanded into a software bit-count sequence.

The rank-and-renumber operation now dispatches once per file. CPUs advertising
POPCNT use one target-feature helper for both loops, keeping CPUID out of the
per-word and per-edge paths; other architectures and older x86-64 CPUs execute
the exact previous portable implementation. The dense-rank representation and
all bounds checks remain unchanged.

After a canonical source-matched three-pass PGO retrain, the shipping same-run
one-worker gate reports:

| workload | round 184 Ir | round 185 Ir | change |
|---|---:|---:|---:|
| W1 | 37,389,690 | 37,576,020 | +0.49% |
| W5 | 49,048,658 | 49,363,601 | +0.64% |
| W6 | 394,120,996 | 398,118,293 | +1.01% |
| W8 | 463,632,296 | 460,435,548 | **-0.68%** |
| musl | 5,060,986 | 5,098,591 | +0.74% |
| W6 null | 1,714,887 | 1,729,978 | +0.87% |

The non-GC workloads expose PGO layout variation rather than work in this new
path: before PGO, W6 is exactly neutral while W8 falls 1.86%. Cachegrind gives
the GC-heavy result a direct source attribution: `bald-gc` instructions fall
36,454,620 -> 34,680,193 (-4.87%), and the whole W8 link falls 0.68%. Its
whole-link last-level misses rise 0.21%, while D1 misses (+0.12%), branch
misses (-0.04%), and page faults (-0.13%) are below the measurement floor.
The host was heavily loaded, so no wall-time percentage is claimed.

Three broader-looking variants were measured and rejected. Specialising the
entire relocation scanner by output kind won 0.45-0.55% before PGO but grew a
roughly 24 KB hot function and regressed the source-matched PGO build by
0.80-1.14%. Returning section names directly by index was neutral (-0.02%). A
sparse representation for rarely set `merge_sym` flags won 0.64-0.76% before
PGO but likewise lost after retraining. The accepted loop is narrower: it
changes only instructions that the GC workload actually executes.

W6 and W8 remain byte-identical to round 184 (SHA-256 respectively
`e61581a8a812d3d712873a53ff8601f1f9dbad72d07385dd5910feefede023f7`
and `82bbe9f68f3ce242645011851261695ced5a9b0d4a552dcbe99487d334ca283e`),
repeat deterministically, and execute. The source-matched profile SHA-256 is
`0f21ffda6280624d639bf6b1f2c1164116cc533850f0852457ee95c8f126070d`.
The full suite is green: 173 ELF integration tests; 50/50 ELF, 30/30 PE and
30/30 Mach-O differential programs; all eight 20-second fuzzers; 475
incremental soak cycles; byte-identical self-host; and the available
transitive-link/ICF corpus checks.

## Update — 2026-08-06 (round 184): hoist the per-file relocation map

The x86-64 relocation scan resolves almost one million W8 symbol references.
For each one it re-indexed `resolution.file_globals` by file, tested the symbol
against both `first_global` and `symbols.len()`, then indexed the resulting
per-file slice with another upper-bound check. The per-file slice itself has
exactly one entry for every symbol from `first_global` onward, so it already
encodes the necessary upper bound.

`scan_file` now hoists that slice once. Its small `mapped_global` accessor does
one local/global split and a checked lookup in the hoisted slice. This remains
safe even for malformed non-allocated sections, whose relocation indices are
deliberately validated only at their eventual consumer. No unsafe indexing or
weaker malformed-input handling is part of the accepted change.

After a canonical three-pass PGO retrain, the shipping same-run one-worker
gate reports:

| workload | round 183 Ir | round 184 Ir | change |
|---|---:|---:|---:|
| W1 | 37,465,626 | 37,402,468 | -0.16% |
| W5 | 49,109,924 | 49,076,355 | -0.06% |
| W6 | 397,295,943 | 394,147,165 | **-0.79%** |
| W8 | 466,741,768 | 463,644,831 | **-0.66%** |
| musl | 5,077,351 | 5,071,608 | -0.11% |
| W6 null | 1,718,031 | 1,716,466 | -0.09% |

Cachegrind attributes the W8 reduction directly to `scan_file`: its aggregate
instructions fall 29,107,913 -> 26,090,430 (-10.37%) and data reads fall
9,198,699 -> 8,414,568 (-8.52%). Whole-link W8 instructions fall 0.67%; the
scan's last-level misses are flat (248,949 -> 248,941), so this is redundant
mapping/check work removed rather than a locality trade. The corresponding
plain-build gate was W6 -0.70% and W8 -0.57%. The end-to-end wall effect is
below this host's floor, so no wall-time percentage is claimed.

Two nearby variants were rejected. Fusing cold section-name-length generation
into the parser's structural section walk sounded like one less dense pass but
added 0.39% W6 and 0.31% W8 instructions: its per-section optional-cache path
cost more than the already-hot second walk. An unchecked global-map accessor
saved only another 0.04% before PGO, but its proof excluded a malformed
non-allocated section classified into an allocated output group. The final
checked-slice form keeps nearly the whole win without that assumption.

W6 and W8 remain byte-identical to round 183 (SHA-256 respectively
`e61581a8a812d3d712873a53ff8601f1f9dbad72d07385dd5910feefede023f7`
and `82bbe9f68f3ce242645011851261695ced5a9b0d4a552dcbe99487d334ca283e`),
repeat deterministically, and execute. The source-matched profile SHA-256 is
`dda6dadf34a5ab1d19fcdda4a0dc8310e8304b3459a7d45061c3d0ce2282d2eb`.
The full suite is green: 173 ELF integration tests (including the focused
malformed-object mutations); 50/50 ELF, 30/30 PE and 30/30 Mach-O differential
programs; all eight 20-second fuzzers; 475 incremental soak cycles;
byte-identical self-host; and the available transitive-link/ICF corpus checks.

## Update — 2026-08-06 (round 183): hash build IDs with parallel AES lanes

The content build ID was the largest single sequential byte stream left in the
write path. Its scalar three-lane FNV-style loop still retired about 12.5M
instructions on W8 even after chunk hashing had been overlapped with metadata
assembly. A build ID needs deterministic, well-distributed change detection,
not password hashing, so the hot loop now maintains eight independent 128-bit
streams. One AES round per stream folds 128 bytes in eight AES-NI instructions;
the independent accumulators expose enough instruction-level parallelism to
hide the round latency. The ordered chunk index, lane identity and file length
are folded into a 192-bit final state, then truncated to the existing 20-byte
GNU note. Machines without AES-NI use a portable scalar AES-round path that
produces exactly the same bytes.

The chunk architecture remains intact, so the finished content middle can
still hash while the output tail is assembled and incremental patching uses
the identical whole-file digest. Focused tests prove AES-NI/scalar equality
across boundary lengths and chunk indices, and prove that independently
spliced chunk ranges finish to the same digest as one whole-file pass.

After a canonical three-pass PGO retrain, the shipping same-run one-worker
gate reports:

| workload | round 182 Ir | round 183 Ir | change |
|---|---:|---:|---:|
| W1 | 37,459,627 | 37,465,580 | +0.01% |
| W5 | 49,128,236 | 49,126,446 | 0.00% |
| W6 | 404,618,840 | 397,290,077 | **-1.81%** |
| W8 | 473,873,725 | 466,729,624 | **-1.50%** |
| musl | 5,089,137 | 5,088,517 | -0.01% |
| W6 null | 1,720,026 | 1,710,843 | -0.53% |

Cachegrind independently shows W6/W8 data reads falling 2.64%/2.26% and
branches falling 0.78%/0.65%; last-level read misses are flat (+0.002% on
both), as expected for a replacement that reads the same output bytes. Nine
cache-off, one-worker hardware W8 runs show instructions falling 581.4M ->
578.3M (-0.53%), while cycles move +0.54% against 1.21% candidate run-to-run
spread and are therefore unresolved. At 12 workers the serial digest remainder
falls from a 0.463 ms median to 0.431 ms (-6.9%). Production whole-link wall
pairs remain inside this host's noise floor, so no wall-time percentage is
claimed.

Copying Wild's BLAKE3 choice was measured first and rejected: despite its
excellent cryptographic throughput, its compression work added 25.6% W6 and
21.2% W8 instructions here. A 32-lane AVX2 xor/multiply design then reached
-2.75%/-2.28% after PGO, but a change confined to one spatial lane had only a
32-bit accidental-collision screen. It was rejected despite winning the
benchmark. Two robust alternatives retained at least 64 bits per lane but
saved less before PGO: paired 32-bit streams reached -1.34%/-1.10%, and native
64-bit AVX2 lanes -0.98%/-0.82%. Eight AES lanes provide a 128-bit state per
spatial lane and were the fastest design that kept that safety margin
(-1.71%/-1.41% before PGO).

Changing the build-ID algorithm intentionally changes those 20 descriptor
bytes. W6 and W8 differ from round 182 at exactly 20 byte positions and
nothing else; both execute and fresh repeated links are byte-identical. Their
new SHA-256 values are respectively
`e61581a8a812d3d712873a53ff8601f1f9dbad72d07385dd5910feefede023f7`
and `82bbe9f68f3ce242645011851261695ced5a9b0d4a552dcbe99487d334ca283e`.
The source-matched profile SHA-256 is
`13bb15aafb3d8989e00ec72a27c094a2d996a1eb4a8d303c596c0ac20f6dca9e`.
The full suite is green: 173 ELF integration tests; 50/50 ELF, 30/30 PE and
30/30 Mach-O differential programs; all eight 20-second fuzzers; 475
incremental soak cycles; byte-identical self-host; and the available
transitive-link/ICF corpus checks.

## Update — 2026-08-06 (round 182): filter repeated import references before exact dedup

The relocation scanner already deduplicated each file's imported-symbol uses
before the serial merge, but it still appended and hashed every call site to
get there. Large C++ objects usually reference a small set of imports many
times. A 128-entry direct-mapped filter now suppresses the common repeats at
the producer with one multiply, compare and store; the existing `HashSet`
pass remains the exact authority. A filter collision only admits an extra
duplicate to that pass, so it cannot drop an import or change first-occurrence
order.

On W8 the filter sees 159,555 import offers and forwards only 22,878, removing
85.7% before vector growth and exact hashing. After the canonical three-pass
PGO corpus (including cold, warm, cache-off and incremental links), the
shipping same-run one-worker gate reports:

| workload | round 181 Ir | round 182 Ir | change |
|---|---:|---:|---:|
| W1 | 37,028,924 | 37,472,154 | +1.19% |
| W5 | 49,306,033 | 49,129,840 | -0.35% |
| W6 | 412,806,901 | 404,604,814 | **-1.98%** |
| W8 | 482,240,042 | 473,871,804 | **-1.73%** |
| musl | 5,102,593 | 5,093,468 | -0.17% |
| W6 null | 1,733,405 | 1,723,085 | -0.59% |

Cache simulation agrees that this is less real work, not just cheaper
instructions: W6/W8 last-level misses fall 0.60%/0.48% and median page faults
fall 2.20%/2.12%. W6's simulated branch misses rise 1.82%; W8 is neutral at
+0.10%. Production wall pairs remained below this loaded host's usable floor
and changed direction with arm order, so no wall-time percentage is claimed.

Two tempting extensions were rejected. Making the filter an exact
open-addressed set so the final `HashSet` could usually be skipped cost 0.41%
on W6 and 0.33% on W8: probing was dearer than allowing rare collisions
through. Reusing the occurrence arena after its last phase reduced logical
arena allocation from 11.2 to 10.0 MB on W8 but did not reduce resident work
(total faults 21,500 -> 21,566), because the arena's already-committed blocks
and tails, rather than its bump total, determine page faults.

W6 and W8 remain byte-identical to round 181 (SHA-256 respectively
`b49642c3270a541b9e95e0eb4ccf6e519cda26f011382a9c1474981144024805`
and `3662e8328628ccb3e59fc68927e5a9da076fa3fc4bc942c58d0c344d42358bd0`),
and both execute. The source-matched profile SHA-256 is
`df3467022d0b9db0a0cd4d1effccfc28c51e0fcb91ac6adcb175e1e9f3d5febc`.
The full suite is green: 173 ELF integration tests; 50/50 ELF, 30/30 PE and
30/30 Mach-O differential programs; all eight 20-second fuzzers; 475
incremental soak cycles; byte-identical self-host; and the available
transitive-link/ICF corpus checks.

## Update — 2026-08-06 (round 181): reject local symbols before measuring their names

Static-symbol collection used to find the NUL terminator of every named local
before asking whether the symbol would be emitted. On W8 that meant roughly
61,900 full name scans even though only about 19,800 locals survive: 32,117
compiler-private `.L*` labels are deliberately omitted, and more belong to
discarded sections. Collection now borrows the unbounded string-table tail for
the empty/`.L` prefix tests and performs the bounded full-name scan only after
the symbol survives its placement checks. Retained names still use the same
validated scanner and output ordering is unchanged.

The plain-build split gate attributed the improvement entirely to this change:
passing known section indices into the section-name cache was neutral and was
reverted. After a source-matched three-pass PGO retrain, the shipping same-run
one-worker gate reports:

| workload | round 180 Ir | round 181 Ir | change |
|---|---:|---:|---:|
| W1 | 37,384,993 | 37,007,788 | **-1.00%** |
| W5 | 49,398,999 | 49,290,603 | -0.21% |
| W6 | 415,245,763 | 412,762,470 | **-0.59%** |
| W8 | 485,272,404 | 482,267,491 | **-0.61%** |
| musl | 5,136,561 | 5,094,377 | **-0.82%** |
| W6 null | 1,735,477 | 1,742,215 | +0.38% |

The wall-clock effect is below this host's reliable floor. A 101-pair run
showed W6 at 0.975 candidate/control, W8 at 0.998 and W10 at 1.017 by the
paired median while the machine load averaged about six; no wall claim is made
from that mixture. The deterministic reduction is the acceptance evidence.

Two larger-looking write alternatives were also rejected. Linux `pwritev`
scatter of input-name slices removed the userspace copy but serialized on the
output inode's page-cache lock, making the write/tail region roughly twice as
slow. Recovering a section-cache index directly from indexed callers changed
W8 instructions by only -0.01%; the compiler had already erased nearly all of
the apparent pointer arithmetic.

W6 and W8 remain byte-identical to round 180 (SHA-256 respectively
`b49642c3270a541b9e95e0eb4ccf6e519cda26f011382a9c1474981144024805`
and `3662e8328628ccb3e59fc68927e5a9da076fa3fc4bc942c58d0c344d42358bd0`),
and W10 executes. The profile SHA-256 is
`dc911fd53fcc1c29ae2ce095f7adf868fe391d518583adb90b5cca4ba3a34ff8`.
The full suite is green: 173 ELF integration tests; 50/50 ELF, 30/30 PE and
30/30 Mach-O differential programs; all eight 20-second fuzzers; 475
incremental soak cycles; byte-identical self-host; and the available
transitive-link/ICF corpus checks.

## Update — 2026-08-06 (round 180): do not read relocation-section names

ELF relocation sections are consumed structurally: `sh_info` identifies the
section they relocate, and their own names never determine placement. Despite
that, parsing eagerly found the NUL terminator of every section name, and the
classification and GC unwind walks fetched each name before rejecting the
section by type. On the mold corpus, 68,460 `SHT_RELA` sections mirror their
targets as names such as `.rela.text.<long mangled name>` — 12.0 MB of string
data that could not affect the link.

The section-name length table now marks intrinsically unplaced types lazy.
The normal classification paths test their structural type before name
lookup; GC and ICF likewise test PROGBITS before their `.eh_frame` probe.
`ObjectFile::section_name` retains a bounded fallback for a diagnostic or
unusual cold caller, so this is deferred work, not a malformed-input
assumption. Every section whose name can affect output still receives its
eager cached length.

On W8, the number of libc `strlen` calls falls from 443,280 to 303,295 and
exclusive `strlen` instructions fall 15.70M -> 11.47M. After a source-matched
three-pass PGO retrain (averaging randomized table layouts and scheduler
counts), the same-run one-worker gate reports:

| workload | round 179 Ir | round 180 Ir | change |
|---|---:|---:|---:|
| W1 | 37,209,071 | 37,392,347 | +0.49% |
| W5 | 50,186,087 | 49,383,132 | **-1.59%** |
| W6 | 419,118,390 | 415,245,565 | **-0.92%** |
| W8 | 486,869,723 | 485,235,600 | **-0.33%** |
| musl | 5,151,039 | 5,133,312 | **-0.34%** |
| W6 null | 1,714,751 | 1,734,202 | +1.13% |

The null path does not parse inputs; its small increase is PGO/code-placement
movement and remains below the 1.50% ceiling. A 101-pair, 12-worker
`--no-fork` W6 run is neutral by the paired statistic (0.997
candidate/control), with the whole-run median at 0.982 and minima equal
(1.001). Production-fork A/B pairs were arm-order unstable under host load,
so no precision is claimed from them.

The 101-run production standings leave Bald ahead of Wild on every large
link, with minima agreeing with the medians:

| workload | Bald median | Wild median | Bald vs Wild |
|---|---:|---:|---:|
| W6 | **24.83 ms** | 27.19 ms | **8.7% faster** |
| W8 | **25.82 ms** | 28.10 ms | **8.1% faster** |
| W10 | **27.44 ms** | 30.23 ms | **9.2% faster** |

W6 and W8 remain byte-identical to round 179 (SHA-256 respectively
`b49642c3270a541b9e95e0eb4ccf6e519cda26f011382a9c1474981144024805`
and `3662e8328628ccb3e59fc68927e5a9da076fa3fc4bc942c58d0c344d42358bd0`).
The source-matched profile SHA-256 is
`5f2a16ae380e94014e627d70dde78d6d0296efd08f6eec6cf062aa8f26faffad`.
The full suite is green: 173 ELF integration tests; 50/50 ELF, 30/30 PE and
30/30 Mach-O differential programs; all eight 20-second fuzzers; 475
incremental soak cycles; byte-identical self-host; and the available
transitive-link/ICF corpus checks.

## Update — 2026-08-05 (round 179): hash each global COMDAT signature once

Object parsing produced two closely related metadata tables in the wrong
order. COMDAT decoding first scanned and hashed every long mangled group
signature; the immediately following global-symbol pass then scanned and
hashed many of the same symbols again. `SHT_GROUP.sh_info` already identifies
the signature's symbol-table row, so the global metadata is now built first
and group decoding indexes it directly whenever that row is global. Local
signatures retain the old validated hash path, and warm-cache signatures still
come zero-copy from the cache mmap.

This removes work rather than moving it between saturated Rayon arms. After a
source-matched PGO retrain, the same-run one-worker gate reports:

| workload | round 178 Ir | round 179 Ir | change |
|---|---:|---:|---:|
| W1 | 36,933,903 | 37,215,652 | +0.76% |
| W5 | 50,029,347 | 50,183,516 | +0.30% |
| W6 | 432,946,281 | 419,120,254 | **-3.19%** |
| W8 | 501,585,177 | 486,863,145 | **-2.93%** |
| musl | 5,125,420 | 5,155,966 | +0.59% |
| W6 null | 1,742,984 | 1,720,841 | **-1.27%** |

In 101 pinned, interleaved, cache-off pairs, W6 improves 0.9% and W8 2.0%;
the workloads that do not benefit from large C++ COMDAT tables stay neutral:

| workload | round 178 median | round 179 median | paired ratio |
|---|---:|---:|---:|
| W1 | 5.59 ms | 5.61 ms | 1.003 |
| W5 | 5.38 ms | 5.41 ms | 0.993 |
| W6 | 24.85 ms | 24.34 ms | **0.985** |
| W8 | 25.25 ms | 24.90 ms | **0.980** |
| W10 | 26.96 ms | 27.39 ms | 1.013 |
| musl | 2.67 ms | 2.67 ms | 0.986 |

A separate 101-run production standings pass leaves Bald ahead of Wild on
every large link:

| workload | Bald median | Wild median | Bald vs Wild |
|---|---:|---:|---:|
| W6 | **24.53 ms** | 27.12 ms | **9.6% faster** |
| W8 | **25.62 ms** | 26.70 ms | **4.0% faster** |
| W10 | **26.77 ms** | 30.39 ms | **11.9% faster** |

Two placement alternatives were rejected before this deletion was found.
Having every ownership shard stream all group tables multiplied shared reads
and regressed W8 7.5% paired. Moving the existing stable partition into object
parsing avoided that traffic but merely shifted work onto an earlier critical
path and regressed W6 4.7% in the probe. Wider 16-byte tail-name copies were
also neutral under PGO and 2.2% slower on W5. The accepted change is smaller
because it follows the actual redundancy across the two parse products.

W6, W8 and W10 are byte-identical to round 178 and execute. W8's SHA-256
remains `3662e8328628ccb3e59fc68927e5a9da076fa3fc4bc942c58d0c344d42358bd0`.
The source-matched profile SHA-256 is
`7237709a303f82aa538630a3952691c17de10428f42d69b28cd9de65b708bbe4`.
The first fuzz pass exposed malformed/local signature assumptions in the new
fast path; the final version bounds-checks the string-table offset and lazily
indexes global metadata, so local signatures never evaluate a global index.
The complete rerun is green: 173 ELF integration tests; 50/50 ELF, 30/30 PE
and 30/30 Mach-O differential programs; all eight 20-second fuzzers; 475
incremental soak cycles; byte-identical self-host; and the available
transitive-link/ICF corpus checks.

## Update — 2026-08-05 (round 178): fuse fresh-output discovery into copying

The write phase used to materialize, count-sort and scatter every copy job
before it could size and map the output. That ordering is necessary when an
existing output inode is reused: old bytes in every inter-job gap must be
zeroed before concurrent synthetic-section writers start. It is unnecessary
for a fresh inode, whose new pages already provide that zero contract.

Fresh outputs now skip pre-mmap job construction. Copy+relocate walks each
file's section and placement arrays densely, constructs one job in a register,
and consumes it immediately. The scan therefore overlaps the independent
dynamic/eh-frame and metadata arms; the counting sort, flat job vector and
setup barrier disappear. Reused outputs retain the original ordered path and
its gap restoration unchanged. On five fresh W8 samples, the startup join's
median fell from **1.81 ms to 0.91 ms**, while the copy+relocate+tail median
stayed effectively flat (5.44 -> 5.35 ms).

After retraining PGO, 101 pinned, interleaved, cache-off pairs against round
177 gave:

| workload | round 177 median | round 178 median | paired ratio |
|---|---:|---:|---:|
| W1 | 10.69 ms | 10.36 ms | 1.007 |
| W5 | 7.23 ms | 7.03 ms | 0.985 |
| musl | 3.47 ms | 3.44 ms | 0.970 |
| W6 | 30.53 ms | 29.36 ms | **0.961** |
| W8 | 29.74 ms | 29.05 ms | **0.970** |
| W10 | 33.04 ms | 31.56 ms | **0.954** |

The paired figures are the useful statistic on this loaded host; W1 is
neutral, the three substantial links improve 3.0-4.6%, and no small workload
regresses. The same-run one-worker gate reports W1 -3.27%, W5 -0.08%, W6
-0.45%, W8 -0.30%, musl +0.66%, and the null link unchanged, so the wall win
does not buy throughput with extra deterministic work.

The final 101-run head-to-head puts Bald ahead of Wild on every large link,
including the W8 GC workload which was the last loss in round 177:

| workload | Bald median | Wild median | Bald vs Wild |
|---|---:|---:|---:|
| W6 | **26.04 ms** | 28.79 ms | **9.6% faster** |
| W8 | **26.64 ms** | 28.12 ms | **5.3% faster** |
| W10 | **27.12 ms** | 30.99 ms | **12.5% faster** |

Two plausible precursors were measured and rejected. Precomputing local-symbol
candidates moved work into the speculative classification arm but added 0.36%
instructions and made W8 1.5% slower. Reusing the packed section-classification
stream for job discovery removed 0.26% instructions and shortened its own
timer, yet made W8 11.3% slower: sparse indices destroyed the dense
section-header/placement access pattern. The accepted design keeps that dense
walk and changes when it runs instead.

Fresh and reused W8 outputs are both byte-identical to the established oracle
(SHA-256 `3662e8328628ccb3e59fc68927e5a9da076fa3fc4bc942c58d0c344d42358bd0`)
and execute. `test-all.sh --full` is green: 50/50 ELF, 30/30 PE and 30/30
Mach-O differential programs; eight 20-second fuzzers; 475 incremental soak
cycles; byte-identical self-host; and the available transitive-link/ICF corpus
checks. The retrained profile SHA-256 is
`27124ef853df572f7fca2f9343c692a2715cf50d905cd7a9de6b4bc79ab2b99e`.

## Update — 2026-08-05 (round 177): dense merge maps and a reusable GC sweep

W8's remaining difference from W6 is section GC: the inputs are identical and
the response file adds only `--gc-sections`. The mark itself was already
overlapped with resolution, but it invalidated the speculative layout and left
several avoidable scans in the post-GC serial tail. Three related changes move
or eliminate them:

- Each SHF_MERGE input's placement now stores a dense fragment-map index in
  its otherwise-unused `offset` field. This removes the `(file, section)` hash
  table, its 9391 insertions on W8, and every later hash probe without adding
  another index table. Whole-map consumers retain a parallel compact key list.
- GC precompute records sweep eligibility as one bit per section while flags
  and names are already hot. The post-mark sweep drains those bits instead of
  re-reading every section header and name; ten alternating runs reduce
  `gc.finish` from roughly 0.35-0.40 ms to 0.05-0.07 ms. An initial 32-bit
  index list gave the saving back during precompute; the bitmap did not.
- Classification records the few `.init_array`/`.fini_array` contributors, so
  priority sorting no longer rediscovers them by scanning 245,000 placements.

After retraining PGO, the same-run one-worker gate reports:

| workload | round 176 | round 177 | delta |
|---|---:|---:|---:|
| W1 | 38,144,408 | 38,168,136 | +0.06% |
| W5 | 49,889,736 | 50,095,584 | +0.41% |
| W6 | 440,184,174 | 434,943,139 | **-1.19%** |
| W8 | 512,764,749 | 503,086,029 | **-1.88%** |
| musl | 5,092,437 | 5,089,728 | -0.05% |
| W6 null link | 1,733,242 | 1,730,594 | -0.15% |

Pinned to CPUs 0-15, 101 interleaved cache-off pairs:

| workload | round 176 median | round 177 median | paired ratio |
|---|---:|---:|---:|
| W6 | 24.89 ms | 24.18 ms | **0.978** |
| W8 | 25.30 ms | 24.24 ms | **0.963** |
| W10 | 27.08 ms | 27.22 ms | 0.999 |

The W8-specific path gains 3.7%, W6 gains 2.2%, and the Rust-debug workload is
neutral. A same-protocol standings run now puts W6 and W10 at effective parity
with Wild, with W8 the only remaining large-link loss:

| workload | Bald median | Wild median | Bald vs Wild |
|---|---:|---:|---:|
| W6 | **23.51 ms** | 23.54 ms | 0.1% faster |
| W8 | 24.09 ms | **23.47 ms** | 2.6% slower |
| W10 | **26.66 ms** | 26.75 ms | 0.3% faster |

W8 remains byte-identical to the established oracle (SHA-256
`3662e8328628ccb3e59fc68927e5a9da076fa3fc4bc942c58d0c344d42358bd0`)
and executes. The full suite is green, 60/60 randomized programs match GNU
ld, and the available transitive-link and ICF corpus checks pass.

## Update — 2026-08-05 (round 176): bounded SMT reserve for substantial links

The default pool deliberately used one worker per physical core on large SMT
hosts: unrestricted logical-CPU pools lose badly to rayon's spin tax. A fresh
worker sweep exposed a second regime inside that result. Under a 16-logical-CPU
P-core affinity, the sustained W6/W8/W10 links consistently prefer 12 workers
to the physical-core baseline of eight, while tiny links still prefer the
baseline. The sizing policy now adds `physical / 2` SMT workers (capped at
eight) only for a link that is either at least 24 MiB or contains at least 512
objects averaging 4 KiB. This includes the relocation-heavy mold links but
excludes W1's 2000 ultra-tiny objects and W5's 301-object debug link.

Pinned to CPUs 0-15, the final PGO binary versus round 175, 101 interleaved
pairs with the output cache disabled:

| workload | round 175 median | round 176 median | paired ratio |
|---|---:|---:|---:|
| W6 | 26.59 ms | 25.36 ms | **0.957** |
| W8 | 27.32 ms | 26.30 ms | **0.963** |
| W10 | 28.92 ms | 27.84 ms | **0.961** |

The one-worker PGO instruction gate is neutral (`-0.43%` to `+0.10%` across
the six rows), confirming that this is parallel throughput rather than a
serial-code trade. On unrestricted affinity, a separate 61-pair non-PGO check
left musl/W1/W5 neutral (`1.020`, `1.005`, `1.006` paired ratios—the musl
difference is about 2 us) while improving W6/W8/W10 by 3.9%, 2.5%, and 2.8%.

The corresponding 101-run head-to-head against Wild:

| workload | Bald median | Wild median | Bald vs Wild |
|---|---:|---:|---:|
| W6 | **25.54 ms** | 26.47 ms | **3.5% faster** |
| W8 | 26.36 ms | **25.65 ms** | 2.8% slower |
| W10 | **28.43 ms** | 29.68 ms | **4.2% faster** |

This round also tested and rejected three plausible structural changes. Fusing
static-symbol emission into the layout symbol walks saved about 1% of
deterministic instructions but regressed W8 wall time by about 1%; grouping
copy jobs by input file added 0.8-1.2% instructions; and replacing the final
unmap with `mprotect` does not permit immediate execution (`ETXTBSY` remains),
while `MADV_DONTNEED` itself costs only about 0.24-0.32 ms. Disabling populated
output mappings lost 1.6% on W6. All were reverted.

W8 remains reproducible across two fresh 12-thread links and byte-identical to
the established oracle (SHA-256
`3662e8328628ccb3e59fc68927e5a9da076fa3fc4bc942c58d0c344d42358bd0`),
and the product executes. The full suite is green, 60/60 randomized programs
matched GNU ld, and the available transitive-link and ICF corpus checks pass.

## Update — 2026-08-05 (round 175): let libc scan proven-terminated ELF names

ELF string tables are required to end in NUL. Once the last byte of the
remaining table proves a terminator exists, `strlen` is therefore bounded by
the Rust slice and safe to call. On x86-64 Bald now uses glibc's
IFUNC-selected assembly scanner for that normal case. Malformed or synthetic
slices without a final NUL retain round 174's bounded AVX2/SSE2 implementation,
so the optimization does not turn a bad string table into an out-of-bounds
read.

The source-matched non-PGO gate reports:

| workload | round 174 | round 175 | delta |
|---|---:|---:|---:|
| W1 | 39,093,307 | 38,704,375 | **-0.99%** |
| W5 | 52,330,079 | 52,115,978 | **-0.40%** |
| W6 | 475,205,690 | 471,651,706 | **-0.74%** |
| W8 | 551,125,985 | 548,510,527 | **-0.47%** |
| musl | 5,612,906 | 5,609,875 | -0.05% |
| W6 null link | 1,727,374 | 1,744,584 | +0.99% |

After retraining on the full corpus, the shipping PGO gate is stronger:

| workload | round 174 | round 175 | delta |
|---|---:|---:|---:|
| W1 | 39,089,162 | 38,288,672 | **-2.04%** |
| W5 | 50,554,644 | 49,814,634 | **-1.46%** |
| W6 | 446,126,876 | 440,031,492 | **-1.36%** |
| W8 | 518,940,238 | 513,379,041 | **-1.07%** |
| musl | 5,098,228 | 5,113,306 | +0.29% |
| W6 null link | 1,728,722 | 1,736,767 | +0.46% |

Every row passes the +1.50% regression ceiling. W8 remains byte-identical to
round 174 and to a second fresh round-175 link (SHA-256
`3662e8328628ccb3e59fc68927e5a9da076fa3fc4bc942c58d0c344d42358bd0`),
and the product executes. The full suite is green (173 ELF integration tests
plus the other platform suites, with 86 skips visible), 60/60 randomized
programs matched GNU ld, and the available transitive-link and ICF corpus
checks pass.

## Update — 2026-08-05 (round 174): select the SIMD string scanner once

Every ELF name lookup first finds the terminating NUL. On x86-64 the scanner
uses AVX2 when available and the baseline SSE2 implementation otherwise, but
`is_x86_feature_detected!` still expanded its cached-state check on every
call. W8 invokes this path about 62,000 times. The scanner now starts at a
cold resolver and patches an atomic function pointer after its first call.
Later calls are one relaxed load and an indirect call, with no repeated
feature-state decision. This retains the x86-64 baseline and leaves other
architectures unchanged.

A source-matched non-PGO gate isolates that dispatch change:

| workload | round 173 | round 174 | delta |
|---|---:|---:|---:|
| W1 | 39,690,632 | 39,087,216 | **-1.52%** |
| W5 | 52,757,108 | 52,319,502 | **-0.82%** |
| W6 | 481,665,998 | 475,153,578 | **-1.35%** |
| W8 | 557,409,764 | 551,120,814 | **-1.12%** |
| musl | 5,577,163 | 5,578,973 | +0.03% |
| W6 null link | 1,727,010 | 1,725,486 | -0.08% |

After retraining on the full corpus, the shipping PGO gate reports:

| workload | round 173 | round 174 | delta |
|---|---:|---:|---:|
| W1 | 39,376,614 | 39,053,074 | **-0.82%** |
| W5 | 50,496,133 | 50,553,613 | +0.11% |
| W6 | 450,583,715 | 446,145,668 | **-0.98%** |
| W8 | 523,294,532 | 518,921,209 | **-0.83%** |
| musl | 5,112,670 | 5,078,923 | **-0.66%** |
| W6 null link | 1,735,051 | 1,730,225 | -0.27% |

Every row passes the +1.50% regression ceiling. W8 remains byte-identical to
round 173 and to a second fresh round-174 link (SHA-256
`3662e8328628ccb3e59fc68927e5a9da076fa3fc4bc942c58d0c344d42358bd0`),
and the product executes. The full suite is green (173 ELF integration tests
plus the other platform suites, with 86 skips visible), 60/60 randomized
programs matched GNU ld, and the available transitive-link and ICF corpus
checks pass.

## Update — 2026-08-05 (round 173): stop storing a route its shard already knows

Round 172 made the deterministic name value a routing decision and the keyed
NH value the table identity, but every resolution entry still retained both
64-bit values. Once a name has selected one of 16 shards, storing the entire
route in that shard is redundant. The main interning entry is now
`(identity, length, global index)`, 16 bytes instead of 24. The lazy-symbol,
definition-state and COMDAT tables use the same compact identity, and the
phase-1 occurrence stream drops from 24 to 16 bytes because its containing
slice already identifies the route.

The keyed identity still covers every byte and incorporates the exact name
length. Its per-pair collision bound remains about 2^-63 for distinct names;
length is also compared directly, and sharded tables independently require
the same deterministic route. The public route was never part of the
adversarial guarantee: round 172 deliberately made route collisions trivial
while keeping the keyed identity unpredictable.

A matched non-PGO comparison showed the direct work and footprint effect
before PGO layout could move it:

| workload | round 172 | round 173 | delta |
|---|---:|---:|---:|
| W1 | 39,705,969 | 39,696,466 | -0.02% |
| W5 | 52,810,471 | 52,768,138 | -0.08% |
| W6 | 483,320,221 | 481,676,629 | **-0.34%** |
| W8 | 559,039,107 | 557,369,344 | **-0.29%** |
| musl | 5,595,000 | 5,567,151 | **-0.49%** |
| W6 null link | 1,727,825 | 1,727,014 | -0.04% |

After a source-matched full-corpus retrain, the shipping PGO gate reports:

| workload | round 172 | round 173 | delta |
|---|---:|---:|---:|
| W1 | 39,166,691 | 39,362,524 | +0.49% |
| W5 | 50,762,170 | 50,495,950 | **-0.52%** |
| W6 | 452,216,259 | 450,565,752 | **-0.36%** |
| W8 | 526,222,735 | 523,288,899 | **-0.55%** |
| musl | 5,133,703 | 5,139,519 | +0.11% |
| W6 null link | 1,735,509 | 1,737,695 | +0.12% |

Every row passes the +1.50% regression ceiling. Extending the compaction to
the persistent `GsymMeta` cache was measured separately and rejected: despite
shrinking that stream from 24 to 16 bytes, a source-matched PGO retrain made
W5 +0.89%, W6 +0.25% and W8 +0.19% versus round 172. Only the profitable
transient-table/occurrence change remains.

W8 is byte-identical to round 172 (SHA-256
`3662e8328628ccb3e59fc68927e5a9da076fa3fc4bc942c58d0c344d42358bd0`),
and W6/W8 execute. The full suite is green (173 ELF integration tests plus
the other platform suites, with 86 skips visible), and 60/60 randomized
programs matched GNU ld.

## Update — 2026-08-05 (round 172): make deterministic symbol routing constant-work

Symbol parsing used to compute two full-name hashes. The keyed NH lane is the
actual identity screen and now also drives every symbol hash-table bucket and
archive Bloom lookup. The public deterministic lane only assigns one of 16
resolution shards, yet it multiplied every eight-byte word of long C++ names
to obtain those four routing bits. It now samples the first, middle and last
words plus length, then avalanches them. Routing is constant-work once the NUL
scan has found the length; the keyed identity lane still reads the complete
name and retains the adversarial collision bound.

This split is important for both correctness and reproducibility. Deliberately
equal route samples merely put different names in the same shard: keyed
identity and length distinguish their table entries. The keyed hash is random
per process, but bucket layout is never iterated, so it cannot choose output
order. A focused unit test constructs two 80-byte names that differ only in an
unsampled word, proves their routes collide, and proves their keyed identities
differ. W8 itself is a much larger stress test: its 122,769 global occurrences
contain 60,907 unique names and 43,176 route collisions, while shard occupancy
remains balanced.

A source-identical non-PGO comparison first isolated the algorithm from PGO
layout movement:

| workload | round 171 | round 172 | delta |
|---|---:|---:|---:|
| W1 | 39,455,203 | 39,710,893 | +0.64% |
| W5 | 53,422,237 | 52,809,878 | **-1.14%** |
| W6 | 494,931,063 | 483,316,280 | **-2.34%** |
| W8 | 570,632,736 | 559,061,526 | **-2.02%** |
| musl | 5,784,847 | 5,618,854 | **-2.86%** |
| W6 null link | 1,739,795 | 1,737,026 | -0.15% |

The old round-171 profile no longer described the changed hash producers and
made W5 appear 1.89% worse. After retraining on the full W1/W5/W6/W8/W10/musl
and incremental corpus, the shipping one-worker callgrind gate reports:

| workload | round 171 | round 172 | delta |
|---|---:|---:|---:|
| W1 | 39,173,968 | 39,164,562 | -0.02% |
| W5 | 50,989,329 | 50,752,606 | **-0.46%** |
| W6 | 460,323,676 | 452,240,232 | **-1.75%** |
| W8 | 532,825,800 | 526,227,129 | **-1.23%** |
| musl | 5,191,574 | 5,133,005 | **-1.12%** |
| W6 null link | 1,731,701 | 1,735,730 | +0.23% |

Every row passes the +1.50% regression ceiling. A hybrid that retained the
old rolling route for names up to 24 bytes was rejected: it lost most of the
large-link gain and turned musl from -2.86% to +0.77% in the plain-build gate.

Changing the deterministic route intentionally changes Bald's global-symbol
ordering relative to round 171, and therefore changes symbol/string/hash
tables and the build ID; old-reference byte identity is not claimed. Two
fresh W8 links with independently randomized keyed layouts were byte-identical
to each other (SHA-256
`3662e8328628ccb3e59fc68927e5a9da076fa3fc4bc942c58d0c344d42358bd0`),
and the W6/W8 products execute. The full suite is green (173 ELF integration
tests plus the other platform suites, with 86 skips visible), and 60/60
randomized programs matched GNU ld across COMDAT, archive extraction,
weak/strong resolution, TLS, GC, shared objects and versioning.

## Update — 2026-08-05 (round 171): overlap dynamic-scan preparation with binning

The dynamic-shape scan mixed two different dependency classes in one arm of
layout's final join. Export construction, preemptibility, IFUNC discovery and
dense global-symbol flags need final symbol resolution but not section
placement. Only the live allocated relocation walk needs the placement table
produced by binning. The former work now runs beside `bin_core`; once both
finish, the placement-dependent scan joins `bin_finish`. Island re-layouts
retain the sequential fallback, which prepares the same state internally.

This is deliberately a scheduling change rather than an instruction-count
claim. A fair non-PGO, same-build comparison against round 170 was flat on the
large links (W5/W6/W8 all +0.00% after rounding), with W1 -0.01%, musl +0.45%
and the W6 null link -0.34%. The shipping PGO build, using the committed
profile against the published round-170 control, reports:

| workload | round 170 | round 171 | delta |
|---|---:|---:|---:|
| W1 | 39,136,131 | 39,159,440 | +0.05% |
| W5 | 50,971,920 | 50,994,876 | +0.04% |
| W6 | 460,204,125 | 460,295,830 | +0.01% |
| W8 | 532,665,966 | 532,801,748 | +0.02% |
| musl | 5,155,591 | 5,170,721 | +0.29% |
| W6 null link | 1,727,782 | 1,730,040 | +0.13% |

Every row is well inside the +1.50% regression gate. Under a highly loaded
host, eight diagnostic 12-worker samples put the exposed `layout.bin` median
at 41.16 ms before the split and 26.62 ms after it; the scan-join samples
narrowed from 7.96--44.17 ms to 4.14--17.39 ms. That is evidence that the old
nested preparation could starve its own relocation scan under contention,
not a clean end-to-end wall-clock claim. W5/W6/W8 remain byte-identical to the
preserved references and execute, and the full suite is green (173 ELF
integration tests plus the other platform suites, with 86 existing
host/toolchain skips reported visibly).

Two larger fusion ideas were measured and rejected rather than inferred away.
A compact eight-byte relocation-shape event stream, produced during GC
precompute and consumed by dynamic scan, preserved W8's bytes but regressed
W8 instructions by 5.33% (W6 +1.49%): constructing and rereading a duplicate
stream cost more than its narrower records saved. Also, 143,101 of W8's
655,068 allocated relocations (21.8%) belong to losing COMDAT groups, but the
GC precompute cache is intentionally pure per input file. Filtering those
relocations by the cross-file COMDAT winner would invalidate that cache or
move the work into an already saturated post-resolution window. A future
attempt needs to reuse existing GC state in place, not add another relocation
representation or compromise cache purity.

## Update — 2026-08-05 (round 170): validate debug relocations once, where they are applied

The x86-64 dynamic-shape scan streamed every relocation in every non-allocated
debug section solely to reject unsupported types early. Those relocations
cannot request a GOT slot, import, dynamic relocation, or PIC diagnostic, and
the output relocation applier necessarily streams and validates them again
when it copies the section. AArch64 already skipped this duplicate discovery
pass. x86-64 now does the same: malformed input still fails, but at the
authoritative consumer instead of during an otherwise irrelevant shape scan.

This matters on debug-heavy links. A non-PGO same-build A/B first isolated the
source change from profile-layout movement: W5 retired 2.43% fewer instructions,
while W6/W8 were flat (-0.05%/-0.04%). After a source-matched PGO retrain, the
shipping gate against round 169 reports:

| workload | round 169 | round 170 | delta |
|---|---:|---:|---:|
| W1 | 38,954,735 | 39,132,004 | +0.45% |
| W5 | 52,271,736 | 50,962,487 | **-2.50%** |
| W6 | 459,476,154 | 460,203,274 | +0.15% |
| W8 | 531,878,654 | 532,678,266 | +0.15% |
| musl | 5,190,309 | 5,161,523 | **-0.55%** |
| W6 null link | 1,734,673 | 1,731,768 | -0.16% |

All rows pass the +1.50% regression gate. A new integration test injects an
unsupported `R_X86_64_SIZE64` relocation into a non-allocated debug section
and verifies that both normal output and `--compress-debug-sections=zlib`
still reject the link. The full test suite is green (173 ELF integration tests
plus the other platform suites, with 86 existing host/toolchain skips reported
visibly). W5/W6/W8 outputs are byte-identical to round 169 and execute. The
host was saturated by unrelated compiler jobs, so no wall-clock claim is made
from this round.

This is also a useful boundary for the larger Wild-style fusion: discovery
should touch only relocations capable of changing output shape. Debug
relocations belong solely to output application; live allocated relocations
are the remaining population that GC and dynamic-shape discovery both read.

## Update — 2026-08-05 (round 169): remove input probes and GC bookkeeping from the critical path

The round-168 notification audit did not uncover a broken gate. Bald, like
Wild, notifies its parent only after the output mapping has been unmapped, so
the returned executable cannot race `ETXTBSY`; the notification itself costs
roughly 0.2 ms. Single-worker callgrind also changed the shape of the problem:
round 168 Bald retired 543.3M instructions on W8 versus Wild's 977.0M. Bald's
remaining wall gap is therefore not evidence that it needs a blanket Wild-like
rewrite. It is a critical-path, scheduling, and memory-system problem despite
Bald already doing much less deterministic user-space work.

This round attacks two pieces of required work. Input expansion now chooses
between its optimistic `pread` probe and a known-length path from the existing
input-size sample. Tiny-object-shaped links retain the stat-free probe. On
large-file-shaped links, one metadata lookup supplies the mmap length and lets
small inputs be read exactly once; failed large-file probe buffers are
abandoned instead of zeroed and reused. W8's traced syscall count falls from
16,025 to 11,421: `pread64` calls fall 1,027 -> 303 and `madvise` calls 280 ->
68. Per-file `MADV_WILLNEED` was removed because concurrent advice serialized
on the kernel mmap lock and lost wall time.

GC now receives each object's alloc-section relocation count directly from
parsing, so edge-stream sizing no longer walks every section. Its precompute
checks `SHF_ALLOC` before section-name lookup and does not initialize the
32-entry edge-dedup filter for sections with no relocations. W8 reserves
655,068 edge slots and uses 399,739; retaining the arena stream is still better
than a growable sparse vector because reserving virgin arena pages does not
fault them in.

After retraining PGO against the new source, the deterministic one-worker gate
against the published round-168 binary reports:

| workload | round 168 | round 169 | delta |
|---|---:|---:|---:|
| W1 | 39,156,809 | 38,956,790 | **-0.51%** |
| W5 | 53,470,649 | 52,282,767 | **-2.22%** |
| W6 | 462,036,787 | 459,482,733 | **-0.55%** |
| W8 | 543,273,392 | 531,890,865 | **-2.09%** |
| musl | 5,162,875 | 5,195,008 | +0.62% |
| W6 null link | 1,733,109 | 1,740,577 | +0.43% |

All rows pass the +1.50% regression gate. A 41-pair cache-off wall A/B on a
loaded host gave candidate/control paired medians of 0.975 on W6 and 0.957 on
W8 (minimum ratios 0.987 and 0.993). Those directions agree with the
deterministic counts, but the host later became heavily saturated, so they are
recorded as supporting evidence rather than a precise wall claim. A clean
default standing run before that saturation still left Bald behind Wild:
roughly 7% by the W6 minima and 12% by W8. This round narrows the gap; it does
not claim parity.

Mapping every input and a singleton-relocation special case were measured and
reverted. The former made W8 about 3% slower because 296 of 707 inputs fit the
small-read path; the latter saved only 0.04% of W8 instructions while
perturbing null-link layout. W6 and W8 outputs are byte-identical to round 168,
execute successfully, and the full test suite is green with the existing
host/toolchain skips reported visibly.

## Update — 2026-08-05 (round 168): sparse work, not sparse storage — packed placeable-section streams

W6 and W8 differ only by W8's explicit `--gc-sections`. Wild enables GC by
default, so those two Wild commands perform the same link and produce the
same bytes. Bald's W8 penalty was therefore a particularly useful target:
after GC updates the discard masks, the first-layout classification tail had
to revisit every input section before scattering placements.

The retained change replaces `PreClass`'s dense two-byte class table with a
packed stream containing only sections classification says can reach the
output. Normal files use one 32-bit record (24-bit section index, eight-bit
class); a u64 fallback preserves support for files with 16M+ sections. The
first 251 per-file output-name indices are encoded directly and later names
take a correct recompute-on-pack overflow path. Merge prescan, post-GC pack,
and placement scatter now consume that same stream, skipping relocation,
symbol, string-table, and other unplaced section headers in all three passes.

Source-matched PGO, deterministic one-thread A/B against round 167:

| workload | instructions | LL misses | D1 misses | branch misses | page faults |
|---|---:|---:|---:|---:|---:|
| W6 | **-0.732%** | +0.006% (noise) | -0.313% | **-7.113%** | **-2.534%** |
| W8 | **-0.768%** | **-0.056%** | -0.299% | **-4.487%** | +0.535% (noise) |
| W5 | **-0.184%** | +0.023% | **-0.519%** | **-3.541%** | +0.043% (noise) |

On the now-quiet host, a 51-pair cache-off wall A/B put W8 at 0.979 by
minimum and 0.989 by paired median. W6's minimum was likewise 0.980, but its
paired median was a noisy 1.029, so no W6 wall claim is made from that run.
Both W6 and W8 outputs were byte-identical to the control and executed; the
full test suite passed (including 172 ELF integration tests and the other
platform suites, with the existing toolchain/host skips reported visibly).

The standing protocol needed a correction. Default Bald links fork a child
which fingerprints the entire input corpus for the warm-relink patch cache;
the old harness immediately started Wild while that child was still using
CPU. That makes the competitor inherit Bald's teardown load. With
`BALD_CACHE=0` (101 interleaved, executable outputs), the honest large-link
floors are:

| workload | Bald min | Wild min | Bald / Wild |
|---|---:|---:|---:|
| W6 | 24.12 ms | 22.63 ms | 1.066x |
| W8 | 25.40 ms | 22.34 ms | 1.137x |

That is a larger remaining gap than round 167 reported, but it is the one to
optimize. It also sharpens the architectural target: Wild makes W6/W8 the
same operation by integrating liveness with its on-demand section loading;
Bald still has a post-resolution GC-to-layout boundary and spends roughly
5--6 ms expanding/parsing inputs versus Wild's measured ~3.2 ms load phase.

A cache-off cgroup sweep (11 interleaved runs, descendants drained between
arms) shows why that 1.137x direct-process number is not a demand for 13.7%
less total work. At 16 workers Bald reached 34.09 ms versus Wild's 34.82 ms
inside that harness while using **279.5 ms total CPU versus Wild's 294.1 ms**.
Bald@4 minimized CPU (149.2 ms) but took 49.85 ms; Bald@8 was 37.39/192.3 ms,
@12 37.11/238.3 ms, and @16 34.09/279.5 ms (wall/CPU). Bald already performs
about 5% less aggregate work than Wild at the parity-width point. The next
large win is therefore critical-path placement and the exact fork/notification
boundary, not a blanket 14% reduction in instruction count.

Three plausible extensions were measured and reverted:

- Compacting the packed stream in place against GC's final mask fused a
  filter with packing, but too few already-placeable sections die: versus the
  retained stream it added 0.428% instructions and 1.507% branch misses.
- Replacing arena-resident merge/special index slices with inline sparse
  vectors added 0.094% instructions and 1.564% branch misses for only 0.032%
  fewer LL misses. Virgin arena pages are not touched merely by reserving the
  dense address range, so the predicted physical-memory win was illusory.
- SIMD substring gates for rare `.gnu.lto_*`/`.zdebug_*` names lost in a fair
  non-PGO A/B: +1.222% instructions, +0.165% LL misses, +2.662% D1 misses.
  Scanning the whole shstrtab costs more than the existing short probes.

## Update — 2026-08-05 (round 167): W10 reaches the parity envelope — smaller merge state and stealable output tails

The next pass stayed on the workload where Wild still had a genuine link-work
advantage and followed the bytes rather than copying Wild's architecture.
Four changes survived reversed-arm tests.

First, the scan-order SHF_MERGE table is now a 12-byte `(hash, length)`
record. Its slice index is already the fragment index and its input offset is
the running length, so storing either was redundant. String sections grow a
temporary `Vec` while scanning, removing the separate NUL-count pass, and
accumulate shard counts in that same pass. The persistent cache table remains
the packed 20-byte record from round 166. W10's pre-write arena fell by a
further 6.7 MB; reversed runs put this increment at roughly 1.2%-1.9%.

Second, each shard's transient distinct-fragment entry fell from a 40-byte
tuple to a packed 28-byte `(hash, input pointer, length, output-section,
offset)` record. Input mappings live for the whole link, so pointer + length
has the same lifetime as the old fat slice. Moving first to an aligned
32-byte record improved W10 1.5%-1.9%; packing away the last four bytes added
another 0.5%-1.0%. Across both steps, one-worker cachegrind removed about
100k D1 read misses, 85k D1 write misses, 15.8k LL read misses and 17.7k LL
write misses. The unaligned loads added some instructions back, but wall time
and cache traffic agreed on the result.

Third, the merge writer no longer makes one indivisible Rayon task out of a
large Rust debug-string input. Inputs above 1,024 fragments are split into
512-fragment nested tasks; ordinary inputs keep the cheap outer task. A 1,024
cut first improved W10 by 0.3%-0.9%, and 512 improved another 1.5%-1.7% in
both arm orders. 256 was measured and reverted: it crossed into scheduler
overhead.

Finally, two filtered builders no longer zero their maximum-capacity arena
tables before overwriting the kept prefix. Copy-job staging and local-symbol
staging allocate `MaybeUninit` slots, initialize each retained entry once,
and expose only the proven prefix. These are small deterministic-work wins,
not wall-clock claims.

The source-matched PGO profile was regenerated after the control-flow changes.
Against the round-166 binary, the final one-worker same-run gate is W1 -1.66%,
W5 -1.72%, W6 -0.71%, W8 -0.66%, musl +0.55%, and W6 null-link +0.61%; every
row is inside the +1.50% regression bound.

### Delivered standing against Wild

The host was loaded, so the result below is the paired median from 201 pairs
in each arm order, expressed as bald / Wild. A ratio that changes sides of
1.0 when the arms reverse is reported as parity, not as a victory.

| workload | bald first | Wild first | standing |
|---|---:|---:|---|
| W6 mold self-link | 0.993x | 1.011x | parity envelope |
| W8 mold self-link + GC | 1.064x | 1.057x | Wild ahead 5.7%-6.4% |
| W10 debug Rust | 1.011x | 1.000x | parity envelope |

W10 is therefore no longer a demonstrated deficit, and neither is W6. W8 is
the remaining target.

Correctness was checked beyond the timing harness: W6/W8/W10 are byte-identical
to the pre-round binary and execute; a cold W10 and a rebuild from 262
validated cache records are byte-identical; 50 ELF, 30 PE and 30 Mach-O
differential cases passed; eight fuzzers ran at least 7,500 smoke cases with no
finding; 475 incremental-soak cycles were byte-identical; self-host was
byte-identical; and the executable corpus plus the full Rust suite passed.
Platform-dependent skips remain listed by `test-all.sh` rather than hidden.

Several plausible follow-ups were built rather than written off. Adaptive
8/16 merge shards were neutral, FoldHash added 4.1% instructions, 256-fragment
write chunks lost, packing the long-lived 24-byte `GsymMeta` stream slowed
W8/W10 despite fewer misses, and a source-matched `panic = "abort"` profile
consistently slowed W10 and W5 despite shrinking the linker binary 7.8%. All
were reverted completely.

## Update — 2026-08-05 (round 166): use Wild as source, not scripture; merge-scan locality improves

Wild's source was inspected phase by phase against a fresh W10 trace. It has
no hidden cross-phase shortcut: it resolves before layout and lays out before
writing, just as bald must. Its layout and write paths are not where bald's
remaining W10 deficit is concentrated; bald's front half, including the
SHF_MERGE string path, is the better target. Wild fully parses archive members
up front, but transplanting that policy into bald made W10 and W6 about 1%
slower and W8 materially worse, so it was reverted rather than treated as a
rule merely because the faster linker does it.

One concrete redundancy did survive. The merge scan retained two 24-byte
records for every fragment: an input-order table and its shard-sorted copy.
The input-order index is already the fragment index, so the input record is
now 16 bytes and reconstructs that index while scattering. The sorted record
is packed to 20 bytes. Compile-time size assertions pin both widths because
the sorted table is also a warm-cache wire format. On W10's 413,951 fragments,
the two live tables fall from 48 to 36 bytes per fragment. The measured arena
at pre-write falls from 57.5 to 52.5 MB; post-write is likewise 65.3 to
60.3 MB.

One-worker W10 cachegrind, PGO control versus candidate:

| event | control | candidate | delta |
|---|---:|---:|---:|
| instructions | 695,215,951 | 695,831,456 | +0.09% |
| D1 read misses | 10,815,416 | 10,673,161 | -1.32% |
| LL read misses | 5,072,610 | 4,984,876 | -1.73% |
| D1 write misses | 3,266,967 | 3,169,378 | -2.99% |
| LL write misses | 1,957,655 | 1,878,905 | -4.02% |
| conditional branches | 148,869,407 | 147,598,020 | -0.85% |
| conditional branch misses | 4,989,857 | 4,937,549 | -1.05% |

The same-run instruction gate passes: W1 +0.81%, W5 +0.79%, W6 +0.32%,
W8 +0.27%, musl -0.29%, and the W6 null link +0.15%. Cold output, output
rebuilt from 262 validated warm-cache records, and the pre-change link are
byte-identical; the result executes. Twenty randomized ELF differential cases
also match GNU ld.

Early wall runs were discarded while a separate six-core job kept the host at
load averages around 6-14. Once it stopped, two P-core-pinned 101-pair audits
with the arms reversed put W10 candidate/control at 0.996 and 0.995: a small,
repeatable 0.4-0.5% win. W6 and W8 did not resolve: the first run said 1.026 /
1.021, while the reversed-arm equivalents were 1.002 / 1.002. Those standings
remain unchanged; a sub-percent W10 improvement is not parity by itself.

Other probes were pursued and reverted: pre-sizing merge hash tables, a sparse
owner table, packing the long-lived dedup result, and Wild-style eager archive
parsing all lost controlled tests. Keeping the output mapping read-only instead
of unmapping it still produces `ETXTBSY` on immediate execution, so the final
unmap remains a correctness boundary.

## Update — 2026-08-05 (round 165): the absolute instruction ledger was invalid — replaced with a pinned same-run A/B gate

Round 164's final red gate was investigated rather than rebaselined. The
failure was mostly the protocol. `perf-gate.sh` inherited the host's rayon
pool width even though idle workers spin under callgrind. Five repeated W6
null links of the same binary ranged from 1.825-1.909M Ir at four workers and
2.333-3.001M at eight — 4.6% and 29% spreads against a claimed 1.5% gate.
At one worker the range was 1.723-1.728M (0.3%). The checked-in numbers also
depended on an external, machine-built corpus and on the compiler/PGO pairing,
so no update to `perf/baselines.txt` could make them portable.

The ledger is gone. The replacement takes an explicit pre-change control
binary, runs control and candidate on the SAME local inputs, hard-pins
`RAYON_NUM_THREADS=1`, checks every link's exit status, and asserts that the
W6 warm measurement actually reports `null-link`. It fails when the candidate
exceeds its control by more than 1.50%; there is no `--update` escape hatch.
Workflow:

```sh
cp target/release/bald /tmp/bald-control
# edit, then:
scripts/build-pgo.sh
scripts/perf-gate.sh /tmp/bald-control
```

`test-all.sh --full` accepts the same control through `BALD_BASELINE`; without
one it skips loudly instead of comparing a new binary to unrelated historical
counts. A source-matched audit did find one real accumulated trade: W1 plain
Ir rose 37.95M -> 40.42M (+6.5%), concentrated in the counting-sort output
bookkeeping, work-stealing GC and parallel `.eh_frame` work that bought
large-link wall time. W6/W8 were +0.1%/+0.5% with the corrected one-worker PGO
protocol. That W1 trade remains visible; deleting a false absolute baseline
does not write it off.

## Update — 2026-08-05 (round 164): two supposedly fixed barriers moved, and PGO learned the Rust workload

Round 163 was right that output addresses and symbol values block an early
start to `write`. It was too broad in concluding that this closed the overlap
space. Two pieces of critical-path work on either side of that boundary were
independent after all, and the checked-in PGO profile was also missing the
workload where bald most needed better code placement.

### Dynamic shape does not depend on unwind reconstruction

`build_dynamic_shape` mutates `OutSecs`; `.eh_frame` reconstruction only reads
the already-final placements. They had been serialized because both lived in
the same function, not because of a data dependency. The layout driver now
runs them with `rayon::join` and attaches the rebuilt `.eh_frame` and
`.eh_frame_hdr` sections deterministically after both finish.

On direct W10 samples the combined region fell from roughly 2.0-2.4 ms to
about 1.05 ms, and the containing layout phase fell by about 1.4 ms under
comparable samples. Outputs remained byte-identical. Moving unwind work even
earlier into `scan_pre` was also tested; it contended with existing parallel
work and slowed the scan, so that version was reverted.

### The final unmap stays synchronous; most of its PTE work need not

The writable mapping must be gone before returning or immediate execution can
fail with `ETXTBSY`. That remains true. On Linux, once all bytes, the digest,
and the ELF header are finished, the mapping's page-table entries can first be
discarded in parallel with `MADV_DONTNEED`. The shared file mapping retains its
page-cache contents, and the ordinary final `munmap` still releases the inode
write count before `write` returns.

Thirty-one-pair direct A/B runs measured the critical-path change:

| workload | old unmap | discard + unmap | paired whole-write ratio |
|---|---:|---:|---:|
| W10 | 1.027 ms | 0.261 ms | 0.914 |
| W6 | 0.876 ms | 0.235 ms | 0.935 |
| W8 | 0.773 ms | 0.215 ms | 0.911 |

Minor faults were unchanged. The optimization is Linux-only, requires an
output of at least 8 MiB and at least eight pool workers, and uses the host
page size rather than assuming 4 KiB.

### Retrain PGO on the code and input shape actually being optimized

The profile was regenerated from the current source and now includes one cold
W10 Rust debug link. Its rlib extraction, GC and SHF_MERGE mix differs from
the existing mold self-links. Two heavy W10 passes regressed W6/W8 by 1-4%,
so the retained profile uses one effective pass; equal-weight base and W10
traces were merged to smooth sampling variance without changing that weight.

The trainer also now gives each process its own `%p-%m.profraw` path. Bald
forks before linking; parent and child previously inherited the same default
filename and could concurrently corrupt the raw profile (`llvm-profdata`
reported "too much profile data"). A complete corpus retrain and merge passed
after the fix.

Deterministic one-thread callgrind on W10 fell from 715,392,251 to 694,875,871
instructions (-2.87%), while the release binary shrank from about 27.7 to
23.8 MB. The final profile was also neutral on W6, W8, W5 and musl in paired
production runs.

### Final standing, not a victory lap

Pinned to CPUs 0-15, 101 interleaved runs per linker:

| workload | bald min / median | wild min / median | bald slower by, min / median |
|---|---:|---:|---:|
| W10 | 27.98 / 31.12 ms | 26.19 / 29.79 ms | 6.8% / 4.5% |
| W6 | 25.94 / 27.47 ms | 24.10 / 25.83 ms | 7.6% / 6.3% |
| W8 | 28.18 / 30.22 ms | 25.07 / 27.50 ms | 12.4% / 9.9% |

The same session's starting W10 standing was 32.82 / 36.33 ms, so the branch
moved materially, but wild still wins all three large reported-time rows.
That is the next target, not something to explain away with teardown policy.

The functional `test-all.sh --full` stages passed: Rust tests, 50 ELF / 30 PE
/ 30 Mach-O differential cases, all eight fuzzers, incremental soak,
byte-identical self-host, and the execute-what-you-link corpus. Its final
instruction gate did not: even an untouched `2dd71bf` worktree failed every
row against the round-76 absolute ledger. The thresholds were not rewritten
to manufacture a green result; round 165 investigates and replaces that
invalid cross-machine protocol.

Rejected along the way: overlapping copy/relocate with the merge writer
(+1.3% phase time, about +1.6% wall), const-specializing shared versus
non-shared relocation loops (+0.47% instructions), `panic = "abort"` (+0.88%
instructions), and a 12-worker default (flat in a 101-pair run). These were
reverted rather than left as speculative complexity.

Later checks rejected four more attractive timer wins. Sixteen SHF_MERGE
shards shortened dedup internally but raised scan cost and was flat/slower end
to end. Hashing stable output chunks alongside merge moved ~0.8 ms off the
write-tail timer but was neutral on W10/W6 and ~1% slower on W8 over 101
pairs. Moving classification into the prologue looked 1-2% better without PGO
but was flat after a source-matched retrain. Replacing dense gidx maps with
vectors was also flat; five controlled samples showed the supposed 2 ms
baseline was a load spike (the real block was already ~0.64-0.81 ms).

## Update — 2026-08-05 (round 163): the architectural levers, closed — pipelining is structurally blocked, and thread PLACEMENT is worth 23%

Round 162 ended with two untried levers, both architectural: cross-phase
pipelining and replacing rayon. Both are now closed, and a third thing turned
up that is worth more than either.

### Cross-phase pipelining is blocked by what linking is

Nothing downstream of layout can start early. `assign_addresses` orders every
output section and walks them; a section's address is a function of everything
placed before it. `write` additionally needs the total size (`set_len`) and
every symbol value, both of which exist only after that walk finishes. So the
layout→write boundary is not a barrier that better engineering removes — it is
the point where a linker stops being decomposable. The phases *before* layout
can overlap and already do, per file.

This is why bald's cross-phase overlap is 4% and wild's is 9.5%. Neither
linker overlaps because neither can.

### Thread count is not a lever; thread PLACEMENT is

An unpinned thread sweep on W10 appeared to show wall time peaking at 12
workers and regressing 25% at 16 — bald's default. It does not reproduce.
Pinned to the P-cores, 12/14/16 are flat (30.52 / 30.76 / 30.96 ms), and a
paired A/B puts the *minima* of default, P-pinned, and P-pinned-12 within
1.8 ms of each other (33.88 / 32.76 / 32.06).

The medians tell a different story:

| | min | median | median ratio |
|---|---|---|---|
| default placement | 33.88 | 62.53 | 1.000 |
| pinned to P-cores | 32.76 | 48.36 | **0.774** |
| pinned, 12 workers | 32.06 | 47.85 | 0.765 |

Affinity does not raise the ceiling — it cuts the tail. This is a hybrid part
(8 P-cores at 5.7 GHz + 16 E-cores). Every phase ends in a rayon barrier, so
any chunk that lands on an E-core is the straggler and the whole phase waits
for it. Unpinned, which mix of cores a run gets is luck, and the spread
(min 33.88, median 62.53) is that luck being drawn 21 times.

wild is hurt *worse* by this than bald: unpinned it degrades 28.10 → 53.34 ms
(1.9x) where bald degrades 33.11 → 42.54 (1.3x). Pinned, both reproduce round
162's numbers to within 3% (bald 32.75 vs 33.11, wild 27.29 vs 28.10), which
retroactively confirms that round 162's comparisons were the pinned ones and
are sound.

Whether bald should set its own affinity is a policy question, not a
performance one: pinning to P-cores makes a solo link consistent and makes
bald a worse citizen under `make -j`, where the linker shares the machine with
compile jobs. Not landed. Recorded so the trade is explicit.

### The frequency artifact — and a retraction

Per-phase scaling at 1 vs 12 threads (pinned) puts bald at 4.49x overall
(135.31 → 30.14 ms), *not* the 3.08x the unpinned sweep showed. The Amdahl
serial fraction is ~15%, not the ~28% the contaminated number implied.

Within layout, `scanpre.bloom_build` looked like it scaled *negatively* —
0.371 ms at one thread against 0.512 ms at twelve. The bitmap is 64 KB (1024
cache lines) and 25k globals put ~50 relaxed atomic ORs on each line, so
cache-line contention was the obvious read. It is wrong. A controlled A/B,
serial fold against parallel fold **at the same thread count**, gives 0.682 ms
serial against 0.469 ms parallel: the parallel build wins by 31%.

The apparent regression was clock. A one-thread run holds single-core turbo;
a twelve-thread run sits at all-core turbo, so *every* per-thread number in a
1-vs-N comparison is inflated by the frequency ratio. 1-vs-N remains a valid
measure of scaling. It is not evidence that a parallel construct loses to its
serial form — only a fixed-thread-count A/B shows that. The knob built to test
this was reverted; the finding is in the code at the bloom build.

### Where the idle core-time actually is (W10, 12 threads, pinned)

| phase | ms | cpus | idle core-ms |
|---|---|---|---|
| write | 10.26 | 9.14 | 2.45 |
| layout | 5.29 | 7.36 | 2.05 |
| resolve | 7.84 | 9.56 | 1.60 |
| startup | 1.01 | 0.01 | 1.01 |
| extract | 2.95 | 7.99 | 0.99 |

Two items inside layout are genuinely serial and both were examined and left
alone. `shape.merge+classify` (0.71 ms, 1.09x) is the dynamic-section build:
one `dynstr` buffer appended in order, verneeds emitted in DSO order for
determinism. Parallelising it means restructuring determinism-critical code
for ~0.5 ms. `startup` is fully serial at x0.01 and *grew* 0.717 → 1.014 ms
between 1 and 12 threads, which is thread-pool construction; overlapping the
pool build with the fast-relink stat sweep would recover ~0.3 ms, which is 1%
on a 30 ms link and sits under this box's 2-4% noise floor.

Suite ALL GREEN after the revert.

## Update — 2026-08-05 (round 162): why wild wins, measured — a pool-sizing bug, and the end of the micro-optimisation seam

One real bug, two small wins, and roughly fifteen negative results. The
negative results are the point of this entry: they close a seam.

### The bug: a 74-input link ran on four workers

`input_bytes_estimate` returned `None` for any link with more than eight
inputs, so the byte tie-break in `pool::install_sized` could never fire and
the count rule decided alone. A Rust link is a few dozen inputs of which the
rlibs are megabytes each, so ripgrep's 74 inputs scored `74 / 16` = **4
workers** for a link that pulls 58 MB out of its archives and emits 27 MB.
Every phase ran at x3-5 cpus where the same binary reaches x10-14 elsewhere.

Fixed by pricing the link in bytes with an early exit (a large link crosses
the threshold in a few stats; a small one runs out of inputs first; the cap
is 64). Confirmed three ways — phase counters x3.07→x8.10 on expand,
x4.89→x11.12 on write; a direct `--threads` experiment; and a paired A/B at
median ratio 0.903. **ripgrep went 1.344 → 1.030 against wild.**

### Also landed

- `lazy_maps` in the extraction fixpoint built sharded and in parallel
  (first-wins is a min over file index, so it commutes). Sub-phase 1.249 →
  0.317 ms; ~3% on archive-heavy links; gated above 16,384 lazy names because
  below that the spawn costs more than the fold.
- `seed_pass` drives off `gsym_meta` and indexes `symbols` only on a Bloom
  hit, dropping a 24-byte-per-global stream. Ir −0.70%, D refs −1.03%, D1
  misses −0.45%, LL flat. Below clock resolution but strictly less work.
- `bench-real.sh` was benchmarking bald **warm against everyone else cold**:
  hyperfine replayed the same link without clearing the output or the
  incremental cache, so bald took its null-link fast path (5.4 ms) while
  wild/mold/lld linked (20-50 ms). It reported "6.10x faster than wild". Now
  cold for everyone via `--prepare`, with the warm path reported separately.

### Why wild wins, decomposed

`--no-fork` separates link work from what the fork defers:

| | link work | reported | fork defers |
|---|---|---|---|
| W6 | bald 26.20 · wild 28.10 → **bald +1.90** | bald 27.23 · wild 23.27 | bald ~1.0 · wild 4.83 |
| W8 | bald 28.27 · wild 28.93 → **bald +0.67** | bald 27.29 · wild 23.46 | bald 0.98 · wild 5.47 |
| W10 | bald 33.11 · wild 28.10 → wild +5.02 | bald 33.06 · wild 24.16 | bald 0.05 · wild 3.94 |

On W6 and W8 bald does the work in equal or less time and loses the reported
number because wild defers ~5 ms of teardown into an orphaned child. bald
arena-allocates and bulk-frees, so it has ~1 ms to defer. wild's own `--time`
puts its Shutdown at 6.59 ms (Drop layout 2.09 + Drop inputs 4.36). Total
machine cost, teardown included: wild uses **1.37-1.43x** bald's CPU on every
large workload.

That deferral is legitimate — linking is usually a build's last step, so the
child runs on an idle machine. But it means "link faster" is not the lever
for W6/W8; bald is already ahead there. Its whole post-output critical path
is ~2.6 ms (digest 0.56, headers+tail 0.57, munmap 1.46), and the munmap is
pinned by ETXTBSY, so deferring everything deferrable still leaves ~1.3 ms
short.

W10 is the one workload where wild genuinely links better: 5.81x scaling
against bald's 4.22x.

### The occupancy finding

Both linkers pinned to the same 8 P-cores, W10:

| | wall | cycles | cores kept busy |
|---|---|---|---|
| bald | 38.18 ms | 527,299,434 | **2.76** |
| wild | 32.99 ms | 800,196,332 | **4.85** |

bald uses 34% fewer cycles and 42% fewer instructions and still loses,
because it keeps 2.76 of 8 cores busy. The ratio explains itself: wild's
instructions/bald's = 1.72x, occupancy ratio = 1.76x. **wild fills the
machine because it has more work, not because it schedules better** — phase
overlap is 9.5% for wild and 4% for bald, i.e. neither overlaps. Its "Merge
strings" step alone is 16.73 ms, a third of its link, where bald's entire
layout phase is 7.90 ms.

bald's low occupancy is the arithmetic consequence of its efficiency, not a
defect. 47% of the cycles it does spend are stalls.

### Closed, with measurements (do not retry without new information)

Prefetching the relocation stream; non-temporal stores in the output copy
(copies ≥8 KB are 7.7% of a 49 MB output); carrying section bytes in `Job`
(reads −63,011, writes +63,790); a per-symbol resolution cache as wild keeps
(loses hardest on the workload with the highest hit rate, because bald's
lookup is already an array index); hoisting the PC32/PLT32 arm (LLVM already
does it — mispredicts 2,925,251 vs 2,925,378); presizing `def_state`;
parallelising the DSO export walk; early build-id hashing (0 of 30 chunks on
W6 are written by copy jobs alone); wild's symbol-count group balancing (the
slowest single item already finishes before the ideal 16-way split); full and
bounded mmap gating; and the constants PROBE, WILLNEED_THRESHOLD,
SPAWN_AFTER_BYTES and the worker count, all swept and all already correct.

### Instrumentation notes

- `perf` is not installed for this kernel but `perf_event_open` works
  (`perf_event_paranoid` is 1). Three traps: opening more events than the PMU
  has counters silently multiplexes them; **generic PMU events do not exist on
  E-cores**, so an unpinned run on this hybrid chip loses counter time on
  every migration (this produced 63% spreads and "instructions decrease with
  more threads"); and `exclude_kernel=0` counts syscalls. Pinned to a P-core
  with kernel excluded the same link measures to **0.0006%** spread.
  `taskset -c 0-15` keeps threads on the P-core set and works multithreaded.
- Cycle counts are **not** frequency-independent for memory-bound code — the
  same work measured 303M and 171M cycles in different thermal states. Only
  compare cycles within a back-to-back session; instruction counts are stable.
- `cachegrind --branch-sim=yes` simulates the predictor deterministically and
  is the right tool for any "this branch mispredicts" hypothesis.
- Wall-clock A/B on this box has a 2-4% noise floor, which is the size of a
  typical win. Every A/B here carries a control workload the change cannot
  affect; when the control does not read ~1.000 the run is discarded. Several
  findings this session reversed on re-measurement without one.

## Update — 2026-07-30 (round 161): back on Linux — the merge costs nothing, the stale PGO profile cost 10%, and the fused SIMD kernel is a wash

Rounds 148-160 were written on a MacBook, where `perf-gate.sh` and the
benchmark corpus do not exist and every Mach-O round skipped them. This is the
first Linux run since, with three jobs: prove the Mach-O work did not regress
ELF, find out why the gate was red, and settle whether SIMD had anything left.

### The Mach-O merge is clean on ELF

Three files outside `crates/bald-macho*` changed in the whole merge —
`bald-args`, `bald-input/src/cache.rs`, `bald/src/main.rs`, 149 lines — none in
an ELF hot path. Suite green (88 visible skips, all macOS/cross-toolchain),
`difftest.py` 100/100 vs GNU ld, the incremental soak 475 cycles over six
target types every one byte-identical to a cold link, self-host byte-identical,
`corpus-check.sh` OK.

Measured, not only tested. Pinned A/B (`RAYON_NUM_THREADS=1`, one box, one
corpus) of `1919b05` — the last pre-Mac commit — against HEAD:

    w1 -5.8%   w5 +0.4%   w6 -0.3%   w8 -0.2%   musl +7.9%

Both outliers are PGO artifacts rather than work: rebuilt WITHOUT the profile,
the same pair is w1 **-0.02%** and musl **+0.39%**. Chasing that produced the
round's only real win.

### The committed PGO profile had gone stale — 10.6% on musl

The profile (`fcb5897`, 2026-07-25) no longer matched HEAD. The pre-Mac binary
still gained -6.8% from it on musl; HEAD gained nothing. Retrained on the same
six-workload corpus, pinned at one thread:

    musl  5,701,265 -> 5,096,781   -10.6%
    w5   56,911,077 -> 54,992,508    -3.4%
    w1   40,297,673 -> 39,528,107    -1.9%

The binary also shrank 23.98 MB -> 21.11 MB. Two of the three then reproduce
the round-76 container baselines to within noise (musl +0.08%, w5 **-1.1%**)
once threads are pinned — a checked-in baseline from another machine turns out
to be nearly reproducible after all, provided the thread count is fixed.

`pgo-train.sh` picked its `llvm-profdata` by globbing the rustup toolchain dir
and taking `head -1`, which here resolved to a 1.89-era Solana toolchain
(LLVM 20) merging profraw emitted by stable (LLVM 21). It now asks
`rustc --print sysroot`. Whether that mismatch caused the drift or merely
coexisted with it is not established — the old profile predates the Solana
toolchain's install.

### SIMD, on a host that is not the one that closed the chapter

Rounds 44-45 record "complete AVX-512 (F/BW/DQ/VL/VBMI)". **This box is an
i9-14900K and has no AVX-512 at all** — Raptor Lake fuses it off; the flags are
avx2, bmi2, gfni, vaes, vpclmulqdq, sha_ni. Their verdict ("no residual SIMD
headroom... unless a future host has single-cycle gathers") was measured on
different hardware, and the `vpermb`/`vpgatherdd` shapes they tried cannot even
run here. That cuts against more headroom, not for it.

**Widening the baseline buys nothing.** The binary is plain x86-64, so
everything outside the two `#[target_feature]` functions is SSE2.
`-Ctarget-cpu=x86-64-v3` + PGO, output byte-identical: **w8 -1.6%, w5 -0.4%**
Ir, and wall clock inside the floor (mins 0.979-1.000, paired medians
contradicting each other 0.940 to 1.027). The compiler finds nothing to
vectorise because the hot code is not shaped for it — the top item is
`parse_impl` at 8.4%, branchy header/symbol parsing. The bulk-byte work is
already vector: bald's own AVX2 nul scan, glibc's AVX2 memcpy/memset, SHA-NI
for SHA-256.

Aggregated by source file, the 1-thread W8 profile puts 16.65% in
`bald-input`, 7.22% in `bald-gc`, 5.18% in `bald-output`, 5.15% in
`bald-layout-bin`, 4.55% in `bald-output-apply`, 4.37% in `bald-reloc` — and
**28.4% in Rust core scaffolding**: `uint_macros` 6.90%, `slice/iter/macros`
4.68%, `ptr/mod` 4.06%, `option` 3.95%, `ptr/non_null` 3.74%, `slice/index`
3.53%, `slice/mod` 1.58%. The single hottest self-cost LINE in the link is
`NonNull::eq`'s `self.as_ptr() == other.as_ptr()` at 3.53% — slice-iterator
loop termination — with `Option`'s `match self` at 2.94% and `wrapping_mul`
at 2.50%. That is the shape of the remaining instruction budget: not a kernel
to vectorise, but indexing, iteration and `Option` spread thin over
everything. Whether removing it would buy time is a separate question — these
are single-cycle, well-predicted operations, so 28% of instructions is
nowhere near 28% of cycles.

Also: **`-Ctarget-cpu=native` dies under valgrind** ("Illegal instruction" on
w8). A wider shipping baseline would silently break perf-gate and every
callgrind measurement in this file.

### The fused nul+hash kernel — the one shape 44/45 never tried, also a wash

`c_str_hash2` read every name twice: `nul_len_avx2` for the terminator, then a
word-at-a-time pass for both hash lanes. The ledger notes a fused *SWAR* scan
lost to that split; an AVX2-fused version was never built. It is now. A
NUL-free 32-byte block is exactly two `(w0,w1)` pairs of the scalar sequence,
so consuming it in the vector loop leaves the word order — and both hash
values — bit-identical; `NH_CHUNK_WORDS` being even and `pending` staying
`None` through the pair loop is what makes that hold.
`fused_hash_matches_separate_lanes` covers it exactly (every length 0..64
crosses the block boundary, `pad=1` forces the runway-exhausted path).

Two attempts, and the gap between them is the finding:

    v1  state passed by &mut to a #[target_feature] helper   w8 +0.59%  w5 +0.69%
    v2  one call, accumulators never leaving registers       w8 -0.24%  w5 +0.07%

Wall clock on the non-PGO pair (n=21, paired) refuses v2 as well — **every min
ratio is >= 1.000** (w5 1.012, w7 1.032, w8 1.003, w6 1.009) with paired
medians mixed (1.006, 0.984, 0.993, 0.986). Reverted; byte-identity held
throughout.

**The lesson is the arithmetic between those two rows.** Fixing the interface
was worth 0.84% and the fusion itself is worth 0.24% — the plumbing cost 3.5x
the thing being optimised. The second pass was reading L1-hot bytes at about a
cycle a load, so there was no memory traffic to recover, only loop control.
This is round 44's "the microbench's scalar baseline was the artifact" in a new
place: **before fusing two passes, establish that the pass being removed costs
something.** The AVX2-fused shape is now falsified alongside the AVX-512 ones.

### `panic = "abort"`: never tried, and this box cannot judge it

Not in the profile and not in this file, unlike `lto = "fat"` and
`codegen-units`. Setting it removes landing pads and unwind tables: the binary
drops **23.98 MB -> 21.88 MB (-8.8%)**, output byte-identical, and Ir falls
consistently on all three sizes of link:

    w8  591,877,990 -> 585,534,995   -1.07%
    w5   56,882,201 ->  56,580,236   -0.53%
    musl  5,688,618 ->   5,647,901   -0.72%

Under `bench-det.py` the change is a clean instruction-count win and nothing
else: on W8 **Ir -1.077%** while LL misses move -0.031%, D1 -0.036% and page
faults -0.006%, all inside their floors. Since the link is substantially
memory- and fault-bound, an instruction win that leaves the memory picture
untouched is worth well under 1% of time. (It also settles the scare in the
trap below: the "8.8% slower" first A/B was noise, positively, not just
doubtfully.)

**Rejected anyway, and not for a measurement reason.** bald can panic — 158
`unwrap`/`expect`/`unreachable!` sites outside inline test modules, and no
`catch_unwind` in its own code, so a panic is fatal under either setting. The
two `catch_unwind` calls in `tests/integration.rs` are inside Rust programs
bald LINKS, asserting a bald-linked binary can unwind; they are not about
bald's own strategy. What breaks is the fuzzers. `fuzz.py:classify()` tests
`rc < 0` BEFORE `rc == 101 or b"panicked" in err`, so an aborting panic
returns `SIGNAL6` and the panic branch is never reached — every panic would be
reported as a signal. That erases the distinction between "a safe check fired
on malformed input" and "the unsafe code is wrong", which for a linker built
on mmap, `read_unaligned` and raw pointer arithmetic is the most valuable
thing the ~76k fuzz runs (0 findings) currently tell us. Not worth <1% of
instructions.

Revisiting it means reordering `classify()` to test the panic message before
the signal branch in `fuzz.py` and `fuzz-semantic.py`, and rewording both
docstrings ("Rust unwind, exit 101"). Three lines, but a deliberate decision
about the fuzzers' diagnostic power — not a side effect of a perf tweak.

### The instrument is now the bottleneck

Ir says W8's write phase is ~14% of instructions; `--stats` says it is ~47% of
CPU (13.6 ms of 33 ms, x13.41 cpus, 16,747 faults). Both are right: the phase
is fault- and memory-bound, so the one deterministic instrument in the kit is
structurally blind to the largest consumer of time. Every candidate that
touches the write path is therefore unmeasurable by Ir, and — per the trap
below — currently unmeasurable by wall clock too.

That, not a shortage of ideas, is what caps this round. The remaining
instruction budget is diffuse (28% scaffolding, no kernel), and the remaining
TIME budget sits in a phase Ir cannot see.

### The fix is not a quiet box — `scripts/bench-det.py`

A quiet box was the wrong ask. Two things replace it.

**First, name the noise.** This is a 14900K: **P-cores 0-15 at 5.7 GHz,
E-cores 16-31 at 4.4 GHz**, different microarchitectures. With the pool at 16
workers on 32 logical CPUs, which core type a worker lands on is the
scheduler's decision and it changes per run. An A/A test — `bench-ab.py` with
the SAME binary in both arms, where every ratio must read 1.000 — puts the
floor at **1.061 (W8 min) and 0.976 (W6 paired)** unpinned, and `taskset -c
0-15` does not rescue it (1.021 / 0.961). Nothing under ~6% is judgeable by
wall clock here, pinned or not.

**Second, judge with instruments that do not care what else is running.**
Simulation under valgrind is load-immune by construction. Same-run
repeatability, measured:

    Ir                     0.003%      page faults    ~1%
    LL misses (DLmr+DLmw)  0.004%      D1 misses      ~2.4%
    branch mispredicts     0.0007-0.44%  wall clock   ~6%

LL misses are the point: W8 takes ~7.3M of them, and at nominal DRAM latency
that is the same order as its entire instruction count in cycles. They are
exactly what the fault- and memory-bound write phase spends, and they resolve
**three orders of magnitude finer than wall clock**. `scripts/bench-det.py`
prints the whole vector for two binaries with a per-metric floor; run it
A-against-A first to calibrate (doing so is what set the branch-miss floor
honestly, after an A/A returned +0.44% against an assumed 0.05%).

What this does NOT cover: contention, wake-ups and thread placement, which are
real and remain wall clock's business at >6% only. Everything below that is
now judged on Ir, LL misses, branch misses and faults — which is enough to
settle changes this round could not otherwise call, `panic = "abort"` being
the first.

### Harness traps found (ledger)

- **W8's paired median is not reproducible to 15% on this box.** Two
  back-to-back `bench-ab.py` runs of the SAME two binaries (n=25 each,
  interleaved, nothing else running) gave paired-median **1.088 then 0.932** —
  a 15% swing, with min and median agreeing with the paired figure *within*
  each run and disagreeing *between* them. Interleaving does not cancel
  whole-run drift. The practical rule this forces: three statistics agreeing
  inside one run is NOT evidence, and no wall-clock claim below ~6% on W6/W8
  should be made from a single A/B run. The A/A floor above is the calibrated
  version of this; `bench-det.py` is the way around it. Round 45's "wash, again" verdicts and
  this round's fusion rejection both rest on Ir, which is why they still
  stand.
- **The gate's red was the baselines, not a regression.** Every workload
  "regressed" 20-790% against `perf/baselines.txt` — and the PRE-Mac binary
  scored worse still on all six, which is the tell. Ir tracks rayon spin: w1
  measures **40.3M at 1 thread, 195.8M at 16, 609.3M at 32**, against a
  committed 37.5M. This confirms round 44's entry on a second host and adds the
  number that makes it actionable: at one pinned thread the container's
  baselines are reproducible here to within ~1% on musl and w5. The gate should
  pin `RAYON_NUM_THREADS=1` rather than inherit the host's pool width.
- **`fs::metadata("/proc/self/exe")` under valgrind stats VALGRIND**, not the
  client. Valgrind intercepts `readlink` of that path but not `stat`, so the
  pre-Mac `exe_identity()` differed between an untraced priming run and the
  traced run, the warm cache was always rejected, and **`w6null` was measuring
  a full link (1.18B Ir) rather than the null path it claims to.** The Mach-O
  fix to `std::env::current_exe()` goes through the intercepted `readlink` and
  repaired it by accident: w6null now measures 1.64M against a 1.69M baseline.
  A fast-path benchmark must assert its verdict, not assume it.
- **`--stats` changes argv, and argv is in the cache key.** Adding it to only
  the measured half of a warm-relink A/B invalidates the cache and silently
  turns the null link being measured into a full one. Cost one wrong diagnosis
  this round.
- **`perf-gate.sh` does not check the exit code of its w1 and w6null links**
  (unlike `measure()`), so a failed link there counts as a measurement.
- `perf_event_paranoid=4` here: no `perf record` without root, so per-function
  attribution comes from callgrind.

## Update — 2026-07-29 (round 160): a corpus that looks like C++, and where parallelism stops paying

Rounds 154-159 tuned against 2000 synthetic C objects with FOUR symbols each.
Real C++ has hundreds of symbols per TU, long mangled names and ~116
relocations per object, and it puts the time somewhere else entirely. A
200-TU C++ corpus (nested namespaces, templates, `-g`) is now the workload
these numbers are quoted against.

It answered a question asked directly — whether SIMD would help parsing — with
a no: **parse is 1.56 ms of 8.69 ms and already runs at x7.20 cpus**. The
serial phases were the target.

**Relocation application parallelises; the section copy does not.** This looks
like a contradiction of round 158 and is not. The copy runs over a FRESH
buffer and is fault-bound, and faults serialise in the kernel. By the time
relocations run, the copy has faulted every page in, so relocation is
arithmetic over resident memory:

    macho-relocate   1.161 ms x1.00 cpus  ->  0.338 ms x8.35 cpus   (-6.5% overall)

**The dylibs phase had two serial halves**, the wanted-set walk over every
symbol and the `.tbd` parses themselves. Both parallelised, the stubs into an
ORDERED collection because a dylib's position is its `LC_LOAD_DYLIB` ordinal:

    dylibs   1.852 ms x1.00 cpus  ->  1.242 ms x2.56 cpus   (-3.7% overall)

**And then the finer phase marks caught a bottleneck this branch had
created.** `LC_UUID` (round 159) added a flat single-threaded SHA-256 over the
whole image; once everything else was parallel it was the largest item in the
link — 2.33 ms at x1.00 — while the code signature hashed the same bytes at
x7.8 moments later. Hashing per 64 KB chunk and combining the chunk digests
keeps the UUID deterministic and costs a fifth of the time:

    macho-commands   2.330 ms x1.00 cpus  ->  0.321 ms x8.02 cpus   (-10.7% overall)

Cumulative on the C++ link: **9.68 ms -> 7.86 ms, -19%**, every step
byte-identical except the UUID's own 48 bytes.

### Where parallelism stops paying

`macho-blobs` — collecting rebases and direct binds, which walks every
relocation of every object — was the next serial phase at 0.66 ms. Making both
collectors per-object-parallel **cost 1.7%** (n=100, paired). The phase's WALL
time did not move at all (0.662 -> 0.640 ms, noise) while its CPU went from
0.66 to 2.4 ms: a per-object `Vec`, a flatten, and rayon task overhead, spread
over work that is roughly 28 ns per relocation to begin with.

That sets a rough floor for this codebase: below about a millisecond of serial
work, per-object fan-out costs more than it saves, however parallel the shape
looks. Reverted.

The remaining serial phases are `macho-layout` (0.48 ms — the section copy,
which round 158 proved is fault-bound), `macho-resolve` (0.40 ms) and
`macho-symtab` (0.24 ms). All three are under the floor this round just
measured, so the next real win on this backend is not more threads.

## Update — 2026-07-29 (round 159): the write pass cannot be moved — macOS says so

Round 158 named the 9.6 ms write pass on a 60 MB output as the last item and
guessed the fix: map the output and write straight into it, as the ELF writer
does. Three approaches were built and measured. All three lost, and the first
lost for a reason worth writing down.

**Mapping the output produces a binary macOS refuses to run.** The
restructure needed to try it is real work — the LINKEDIT blobs had to move
ahead of the content so `file_end` is known before anything is laid down (they
turn out to touch the output not at all, so the move is clean). With that
done, the image is written through a `MmapMut` of the file. The result:

    codesign -vvv h.mmap   ->  valid on disk, exit 0
    ./h.mmap               ->  SIGKILL (137)
    cp h.mmap h.copy && ./h.copy  ->  runs

Byte-correct, signature-valid, and unexecutable. macOS will not validate a
code signature on a vnode that was written through a writable mapping; a copy
gets a clean inode and runs. Every one of the nine execution tests caught it —
the structural tests were all still green, which is round 148's lesson
arriving again from a different direction. **This is why ld64 writes with
`write(2)`**, and it rules the approach out on correctness before speed enters
the argument. It was also slower: 26.1 ms against 21.1.

**Parallel `pwrite` keeps the file exec-able and costs +12.9%** (24.03 ->
27.12 ms, paired). `write(2)` does not taint the vnode, so this route is at
least legal — the page-cache write path simply does not parallelise here.

**Parallelising the section copy costs +8.9%.** Challenged on whether that was
the idea failing or the implementation, both questions were re-run in
isolation — `perf/floors/output-write-floor-macos.c`, which needs no linker
build and settles it in seconds:

| copy 60 MB into a fresh buffer | |
|---|---:|
| serial | 3.65 ms |
| parallel, 10 threads | 6.41 ms |
| pre-fault (3.19) then parallel (1.47) | 4.66 ms |

The copy is **fault-bound, not memcpy-bound**. Into already-faulted memory the
parallel copy really is ~2.3x faster — the idea is sound in the abstract — but
the faults on a fresh buffer serialise in the kernel, and fusing fault and copy
into one serial pass beats separating them. No arrangement of threads wins,
which is the same wall `bald-output` hit from the other side.

The same probe prices the mapping honestly, which round 159's first pass did
not: the mmap route was called slower on the strength of a single `--stats`
run. In isolation it is **+31%** against an anonymous buffer plus `write(2)`.
It loses on speed as well as on correctness; the earlier number happened to be
directionally right for the wrong reason.

The restructure itself — LINKEDIT before content, one allocation at the final
size instead of `vec![total_file]` plus a `resize` — measured **-0.1%**, i.e.
nothing, and was reverted with everything else. Carrying a 149-line move
through a heavily-tuned writer for no measured gain is exactly what round 147
declined at 2%.

What survives is the knowledge, recorded where the next person will look: a
comment on `write_executable` saying it is a serial `write_all` on purpose,
naming all three rejected alternatives and their numbers. **The Mach-O write
path is at its floor on this machine**, for the same reason the input path is
— the kernel, not the linker.

## Update — 2026-07-29 (round 158): SIMD is already spent; the parallel copy is a loss

Asked where SIMD could help on macOS. The answer is: nowhere that is not
already covered, and the measurement to prove it is short.

**SHA-256 already uses the ARM crypto extensions.** `bald-sha256` dispatches
on `is_aarch64_feature_detected!("sha2")`, and on this M4 (`FEAT_SHA256: 1`)
the ignored `throughput` test reports **2844 MiB/s against 457 MiB/s scalar —
6.2x**, engaged. This is the one bulk operation Mach-O forces that ELF does
not: every image needs an ad-hoc signature over its whole content. It is also
already parallel (`into_par_iter` over the page hashes), which is why
`macho-linkedit` runs at x8.5 cpus on a large link.

Everything else in the backend is scattered, branchy work — load-command
walks, symbol tables, relocation application — where vector width has nothing
to grip. The bulk copies are `copy_from_slice`, i.e. libc `memcpy`, which is
already at memory bandwidth. There is no SIMD juice left.

### But a large output tells a different story

The corpora these rounds used produce a 315 KB image. A 60 MB one
(300 TUs x 200 KB of initialised data) redistributes the cost completely:

| phase | 315 KB output | 60 MB output |
|---|---:|---:|
| macho-layout (section copy) | 0.18 ms | **3.63 ms x1.00 cpus** |
| macho-linkedit (incl. signature) | 0.27 ms | 3.64 ms x8.63 cpus |
| macho-write | 0.20 ms | **9.56 ms x0.59 cpus** |

Two serial costs, neither of them SIMD-shaped: a single-core memcpy of the
image, and a second full pass writing the `Vec` to the file.

**Parallelising the section copy was tried and is 8.9% SLOWER** (24.29 ->
26.46 ms, paired, on the 60 MB link). Wall time for the phase went 3.63 ->
6.41 ms while burning 45 ms of CPU instead of 3.6 ms. The cause is the one
`bald-output` already documented for its populate experiments: first-touch
page faults serialise in the kernel, so adding threads to a fault-bound
memcpy buys contention, not throughput. Reverted; byte-identity confirmed
first, so the revert is about speed alone.

That leaves the 9.56 ms write pass as the real remaining item on large links.
The ELF path avoids it by mmapping the output and writing straight into it;
Mach-O cannot today, because `code_sig_off` — and therefore the file's final
size — is not known until the symbol and string tables are built, well after
the content is written. Fixing it means computing the LINKEDIT sizes before
laying bytes down, which is a restructure of the writer rather than a patch,
and is left for a round that can measure it properly.

**A recurring trap, caught for the third time.** The first comparison of the
parallel copy reported DIFFERS at byte 60 029 521. It was not a difference:
the outputs were named `big.out` and `big.new`, and the ad-hoc signature takes
its CodeDirectory identifier from the output **file name**, so `__LINKEDIT`
differs whenever the names do. Same name, different directories — every time.

## Update — 2026-07-29 (round 157): a stub's 10 400 symbols, of which a link wants ~50

Round 156 left `dylibs` as the largest bald-side phase — ~1.2 ms parsing
`libSystem.tbd` on every link. This time the hypothesis was tested before any
code was written: a control stub with a tenth of the symbols parsed in a tenth
of the time, so the cost is **per-symbol**, which rules out the file read and
points at the ~10 400 names being materialised.

Three changes, smallest first:

- The flow-sequence join walked `text.chars()` and pushed one character at a
  time, decoding and re-encoding all 337 KB. The three bytes it cares about
  are ASCII and cannot appear inside a multi-byte sequence, so it scans bytes
  and copies the runs between them.
- The import map cloned every export name. Nothing reads `exports` afterwards
  — only `install_name` — so the names are moved into the map instead.
- `parse_tbd` takes a `keep` predicate and applies it **before allocating**.
  By the time dylibs are parsed every object is known, archive extraction
  included, so the set of names this link could ever ask a dylib for is exact.
  The other ~10 350 symbols are never built. The set borrows the objects'
  mapped bytes and allocates nothing but its table.

`import_ordinal` is only ever queried for names undefined in those objects, so
nothing downstream can observe the filtering, and a `-shared` link still falls
back to flat lookup for anything unknown.

Interleaved, n=100 per side:

| workload | before | after | |
|---|---:|---:|---:|
| archive link (I/O-light) | 5.66 ms | **5.31 ms** | -6.1% |
| 2001 loose files (realistic) | 17.86 ms | **17.46 ms** | -2.2% |

The absolute saving is the same ~0.4 ms in both. The percentages differ only
because the loose-file link is dominated by the per-file I/O of round 156,
which no linker avoids.

**A caveat on the phase number.** `dylibs` still reports ~1.17 ms, which looks
like nothing changed. It is not comparable to round 156's: the wanted-set
construction now sits inside that phase. Its minor-fault count fell from 38 to
8, which is the allocations disappearing. The end-to-end A/B is the number
that means anything — the third time this file has had to say that.

Backend work on a 2000-object link is now **4.32 ms** (from 4.93). What is
left is a flat spread — relocate 0.78, parse 0.74, dylibs 1.17 (mostly the set
build), everything else under 0.3 — with no single item worth the risk of
chasing. The Mach-O backend is done for now; the link is what the kernel
charges to open the files.

## Update — 2026-07-29 (round 156): the 78% was the kernel, and bald is at the floor

Round 155 ended by guessing that `MachoSection`'s two owned `String`s were
the next thing in `parse`. That guess was wrong, and this round is mostly
about how it was shown to be wrong.

**Profiling on macOS.** `samply` (installed with cargo) records short runs via
`--iteration-count`, which is what a 17 ms link needs. Its default wall-clock
samples were useless here — 94% sat in `libsystem_kernel` because idle rayon
workers park there, and weighting by `threadCPUDelta` smeared the same
problem differently. Forcing `--threads=1` removed the parked workers and
still put **70% of samples in one `libsystem_kernel` address**. That is not
idle time on a single-threaded run; it is system time in syscalls.

**The decisive evidence was not the profiler.** Symbolication never resolved
(raw addresses throughout), so the reading was confirmed by an experiment
instead — link the SAME 2000 objects from one archive rather than 2001
separate files, which the archive support from round 151 made possible:

| input shape | link |
|---|---:|
| 2001 separate files | 17.81 ms |
| 1 archive, identical members | **5.55 ms** |

Same objects, all 2000 pulled, same output value. **Per-file overhead is 12.26
ms — 69% of the link.** The `parse` phase drops from 12.1 ms to 0.85 ms when
the bytes come from one file.

**And that 12.26 ms is the floor.** `perf/floors/input-open-read-floor-macos.c`
does nothing but open, pread and close the same 2001 files across 10 threads,
mirroring `mmap_input`'s small-file path: **11.4-12.4 ms** warm. bald is
within noise of what the kernel costs to look at those files at all.

So the "78% of the link is parse" from round 155 was mostly not bald's code,
and there is nothing left to win in that path for a many-small-files link.
ld64 and ld64.lld pay the same toll — they take 50 ms on this corpus, so the
toll is not what separates them.

### What is actually left

With I/O out of the way, the archive link's 4.93 ms breaks down as:

| phase | wall | cpus |
|---|---:|---:|
| dylibs | **1.202 ms** | x1.00 |
| macho-relocate | 0.827 ms | x1.00 |
| parse | 0.852 ms | x4.67 |
| macho-merge | 0.586 ms | x1.00 |
| extract | 0.491 ms | x1.13 |
| macho-linkedit | 0.293 ms | x3.42 |
| macho-resolve | 0.260 ms | x1.00 |
| macho-write | 0.237 ms | x4.61 |
| macho-layout | 0.181 ms | x1.00 |

The largest single item is now `dylibs`: parsing `libSystem.tbd`, a 337 KB /
3828-line text stub, serially on every link. Everything below it is under a
millisecond and single-threaded. That is the next candidate — but it is worth
saying plainly that at this point the Mach-O backend's own work is ~5 ms on a
2000-object link, and the link is dominated by a cost no linker avoids.

## Update — 2026-07-29 (round 155): the copy was mostly not where it looked

Round 154 ended by naming the last big item: `MachoObject` owned a `Vec<u8>`,
so every input was copied, where the ELF path mmaps. Done — and the result is
a useful correction to that prediction.

Inputs are now borrowed `&'static [u8]`. The driver maps them with
`mmap_input`, and archive members are subslices of the archive's own mapping
instead of `to_vec()` copies. `parse(path)` is gone from bald-macho-input:
mapping policy belongs to the driver, which already owns it for every other
input kind.

Paired and interleaved against the previous commit:

| workload | delta |
|---|---:|
| 2000 separate object files | **-0.13 ms (-0.7%)** — noise |
| 800-member archive | **-0.27 ms (-6.5%)** — real |

`mmap_opened` explains the split: files under the probe size are staged into a
thread-local arena via `pread`, so a 2 KB object's bytes are still copied,
just not through the allocator. The corpus that motivated the change was the
one it could not help. The archive path is where a copy actually disappeared,
because every member had gone through `to_vec()`.

**A measurement note, because the first attempt got this wrong.** Comparing
two `--stats` runs taken minutes apart showed 17.4 ms → 15.7 ms and looked
like a 10% win. The paired A/B says -0.7%. Phase timings are for finding
*where* time goes; they are not an A/B harness, and thermal drift on this
machine is larger than the effect being measured. The same mistake produced
round 149's "8% regression" that was really 1.0%.

Kept for the archive case and the lower footprint, not for the object-file
case. Byte-identical on four shapes.

### Where the Mach-O backend stands

    2000-object link:  36.2 ms (round 153)  ->  17.5 ms
    parse:             33.2 ms x1.00 cpus   ->  12.1 ms x8.12 cpus

| objects | bald | ld64.lld | ld (Apple) |
|---:|---:|---:|---:|
| 500 | **7.38 ms** | 25.12 ms (3.40x) | 26.84 ms (3.64x) |
| 2000 | **18.16 ms** | 50.74 ms (2.79x) | 50.94 ms (2.81x) |

Parse is still ~78% of the link, and it is no longer obvious what is in it:
the copy is gone from the archive path, the work is spread over 8 cores, and
what remains has not been attributed. `MachoSection` carrying two owned
`String`s (16k allocations on this corpus, cloned again into `OutSec`) is the
next hypothesis, but it is a hypothesis — profiling it on macOS needs
`sample`/Instruments, not the Linux perf tooling the other rounds used.

## Update — 2026-07-29 (round 154): parallel input loading — the Mach-O link halves

Round 153's instrumentation named the target precisely, so this round is the
short one: do what it said.

`parse` was 33.2 ms of a 36.2 ms 2000-object link at **x1.00 cpus**, and had
two causes rather than one. The work was serial — and every input was read
**twice**, once as raw bytes to classify it (object / dylib / .tbd / archive)
and again inside `macho_input::parse`, which took a path and re-read it. The
second read was invisible until the phase timings made the first one worth
looking at.

Inputs now load in two passes: a serial one resolving each argument to a
concrete path (a `-l` search is a few stats and must keep command-line
order), then a parallel one that reads, classifies and parses, handing the
classifying read's bytes straight to `parse_bytes`. Archive members parse in
parallel too.

    parse   33.194 ms  x1.00 cpus   ->   13.733 ms  x8.77 cpus
    total   36.218 ms               ->   17.427 ms

| objects | bald before | bald after | ld64.lld | ld (Apple) |
|---:|---:|---:|---:|---:|
| 500 | 11.85 ms | **7.56 ms** | 24.27 ms (3.21x) | 26.14 ms (3.46x) |
| 1000 | 21.21 ms | **10.86 ms** | 32.53 ms (2.99x) | 34.25 ms (3.15x) |
| 2000 | 39.98 ms | **18.14 ms** | 49.78 ms (2.74x) | 50.71 ms (2.80x) |

**The decay with scale is gone.** The lead used to shrink 2.23x → 1.62x →
1.25x as the link grew, which was the signature of linear single-threaded
per-object work; it is now 3.46x → 3.15x → 2.80x, near-flat.

Order is load-bearing — first definition wins, section layout follows input
order — so the workers collect into an ordered Vec rather than pushing.
Byte-identical against the serial loader on four shapes: 500 and 2000 plain C
objects, an archive + C++ exception link (which exercises weak coalescing),
and a thread-local link. That check is the whole safety argument for the
change and is worth more than the suite here, because a parallelism bug that
reorders inputs would still produce a working binary.

Parsing is still 79% of the link at 13.7 ms. What remains is the copy:
`fs::read` into an owned `Vec` per object, where the ELF path mmaps.
`MachoObject` owns its bytes, so removing it is a refactor rather than a
tweak — the next thing to do here, and now the only large item left.

## Update — 2026-07-29 (round 153): --stats reaches Mach-O, and names the 92%

Two loose threads closed, and the second one pays for itself immediately.

**One symbol per coalesced weak definition.** Round 152 fixed the references
but left every losing copy in the symbol table, so a vague-linkage name
appeared once per defining TU at different addresses; ld64 emits one, and now
so does bald. The losers' *bytes* are still laid out — dropping those needs
subsection-level dead stripping (`MH_SUBSECTIONS_VIA_SYMBOLS`), which bald
does not do, so it is left alone rather than half-done.

**`--stats` was a silent no-op on this backend.** The Timer is constructed
after the Mach-O dispatch has already returned, so the one path whose serial
stretches most needed naming had no instrumentation at all. Built before the
dispatch now and threaded through as a phase callback.

The first warm 2000-object link it measured:

| phase | wall | cpus |
|---|---:|---:|
| parse | **33.194 ms** | **x1.00** |
| extract | 0.057 ms | x1.01 |
| dylibs | 0.966 ms | x1.00 |
| macho-merge | 0.558 ms | x1.00 |
| macho-resolve | 0.244 ms | x1.00 |
| macho-layout | 0.146 ms | x1.00 |
| macho-relocate | 0.657 ms | x1.00 |
| macho-linkedit | 0.229 ms | x3.57 |
| macho-write | 0.168 ms | x6.67 |

**Parsing is 92% of the link and perfectly serial** on a 10-core machine, and
the only phases that use more than one core are the sub-millisecond ones.

This corrects the emphasis of round 148. That round was right that the
backend is serial — `rayon` appears in one of nine `bald-macho-*` crates —
but it pointed at the writer building one `Vec<u8>`, and the writer is 0.168
ms. The cost is in `macho_input::parse`, which does a serial `fs::read` (a
full copy) per object where the ELF path mmaps in parallel. Layout,
relocation and writing together are under 2 ms and are not worth touching.

That also explains the shape of the Mach-O standings: bald's lead shrinks
from 2.23x at 500 objects to 1.25x at 2000 because per-object parsing is
linear and single-threaded, while ld64 and ld64.lld amortise a large fixed
startup. Parallel parsing is the one change that would move that curve, and
it is now measured rather than assumed.

## Update — 2026-07-29 (round 152): vague linkage — the bug only the combination showed

With archives working, an integration test put four working features in one
link: an archive member, a C++ exception thrown across a TU boundary, an
inherited catch, and a thread-local. Every one passes alone. Together:

    libc++abi: terminating due to uncaught exception of type Err

**Weak definitions were not coalesced.** Every TU that needs a C++ entity
with vague linkage — a typeinfo, a vtable, an inline function — emits its own
weak copy, and all of them must collapse to one. bald *did* pick a winner for
the symbol; it just never used it. `reloc_target` short-circuits any symbol
defined in the referencing object straight to that object's own copy, which
is correct for a strong definition (unique by construction) and wrong for a
weak one. Two TUs sharing a `struct Err` therefore produced two `__ZTI3Err`
objects at different addresses, the thrower and the catcher compared
different typeinfos, and the exception escaped. ld64 emits one for the same
inputs.

References now resolve through the coalesced winner. The duplicate copy's
bytes and symbol-table entry are still written — untidy against ld64's single
entry, and worth addressing on its own, but no longer a correctness problem.

The lesson is about test SHAPE rather than count. Six single-feature runtime
tests all passed while this was broken, because the defect needs one TU to
define a type and another to catch it. Coverage would not have shown it
either: the lines involved were already executed. What found it was linking
something that looked like a real program.

## Update — 2026-07-29 (round 151): static archives on the Mach-O path

Round 150 named this the largest remaining macOS gap, and it was a gap rather
than a bug: `-l<name>` searched only `.dylib` and `.tbd`, and a `.a` passed
directly came back as "not a 64-bit Mach-O object". The ELF path has had lazy
extraction since early on; Mach-O now shares it.

**macOS `ar` writes the BSD variant**, which the shared parser did not read.
Long names are `#1/<len>` in the header with the name occupying the first
`<len>` bytes of the *body*, NUL-padded — and counted in the member size, so
the contents begin after them. The armap is `__.SYMDEF` / `__.SYMDEF SORTED`
carried under that same encoding, so recognising it to skip means peeking at
the body rather than reading the header alone. GNU archives set no `#1/`
prefix and take the original path unchanged.

Touching a parser shared with ELF on a host where the ELF suite cannot run is
the risk here, so the GNU path was verified directly: an aarch64 ELF program
linked against an `llvm-ar --format=gnu` archive, armap skipped, referenced
member pulled, unreferenced member absent.

Extraction is the same fixpoint the ELF side uses — seed with the undefined
externals of the listed objects, pull any member defining one, repeat with
that member's own undefined externals. Mutually-recursive members therefore
resolve in either archive order without `--start-group`, which the test
exercises alongside lazy extraction and a 30-character member name in one
link. A member is consulted only for symbols still undefined after the real
objects, so an archive that also defines something a dylib exports is not
dragged in by that alone.

Byte-identical on the 500-object corpus, matches ld64 on the archive links,
archive fuzzer clean. Suite: 283.

## Update — 2026-07-29 (round 150): thread-locals; and what "more tests" actually found

Asked what else to test, the useful move was to probe features rather than
chase coverage percentages. Four probes, three answers and one more bug.

**Thread-locals aborted at runtime**, while the structural test passed —
correct `__thread_vars` with `S_THREAD_LOCAL_VARIABLES`, correct
`__tlv_bootstrap` bind, correct access sequence. Two independent faults:

  * `MH_HAS_TLV_DESCRIPTORS` was never set. dyld installs the real accessor
    only for images that ADVERTISE descriptors; without it every descriptor
    kept the placeholder and the first access died in `_tlv_bootstrap_error`.
  * With that fixed dyld got far enough to reject the image outright —
    *"malformed thread-local, offset=0x104670010 is larger than total
    size=0x4"*. A `tlv_descriptor` is `{ thunk, key, offset }` and the
    relocation on the third field names the variable's symbol, so applying it
    normally left the linked ADDRESS where dyld wants an offset into the
    thread-local region. It is now region-relative, and nothing in
    `__thread_vars` is rebased any more: the thunk is bound, the offset is
    not a pointer.

Verified against ld64 with three variables (offsets 0, 8, 16 — distinct, not
accidentally zero) and a second thread proving the copies are per-thread.

**x86-64 output runs** — confirmed under Rosetta, and now tested. Every
x86-64 test until now was structural, on a host that could not execute the
result; given the arm64 backend shipped two runtime-only bugs, "it parses"
was never evidence for this one either.

**Links are deterministic** — now asserted, because determinism underwrites
every byte-identity claim made about this backend and nothing else would
notice a hash-ordered table leaking into the output.

**Static archives are not supported on the Mach-O path.** `bald: libh.a: not
a 64-bit Mach-O object`, and `-l<name>` searches only `.dylib` and `.tbd`,
never `.a`. The ELF path has full archive support — lazy extraction driven by
a reachability fixpoint — and the Mach-O path has none of it. This is the
largest remaining functional gap on macOS and is unimplemented rather than
broken.

### A note on chasing coverage numbers

`bald-macho-reloc` sat at 60.3% and looked like the obvious target. It is
partly a measurement artifact: the crate is instantiated in several test
binaries, and per-function output lists every copy — including ones in
binaries that never link Mach-O and are 0% by construction. The merged
per-file figure is the meaningful one. Feature probes found four real
defects in this round and the previous one; the coverage percentage found
none of them. `bald-macho-dyld` did move on its own merit, 93.4% → 98.4%,
because dlopen exercises the export trie and bind opcodes for real.

## Update — 2026-07-29 (round 149): GOT slots for local definitions — C++ exceptions unwind

Round 148 left one bug diagnosed and unfixed: throwing a **class** segfaulted
while throwing an `int` was fine. Fixed, on both architectures.

**The rule bald was missing: a GOT-kind relocation does not require its target
to be imported.** bald built GOT slots only for imports, so against a local
definition it resolved the relocation to the *symbol* rather than to a slot
holding the symbol's address — and the consumer indirects through whatever it
is handed, so it read the symbol's first word instead of its address.

C++ exception handling hits this two ways at once, which is why it took two
attempts to get the scope right:

| relocation | what it wants | C++ use |
|---|---|---|
| `POINTER_TO_GOT` / `X86_64_RELOC_GOT` | the slot's ADDRESS | LSDA type table (`indirect\|pcrel\|sdata4`) |
| `GOT_LOAD_*` | load FROM the slot | vtable references, kept interposable |

`Imports::local_got` holds the slots: after the import slots in `__got`,
filled with the symbol's linked address, one rebase each (they are in-image
pointers, so a slid image needs them fixed up), and `INDIRECT_SYMBOL_LOCAL`
in the indirect symbol table, which has one entry per slot.

**Two wrong scopes, both caught by measurement rather than reasoning.** The
first keyed on `import_ref_kind` including `ImportRef::Call`, which handed
every local `BRANCH26` — an ordinary direct call — a GOT slot, and changed the
output of links that need none. The second narrowed to `POINTER_TO_GOT`
alone; that passed the entire suite and broke only a fixture with
inheritance, because vtable loads use `GOT_LOAD` against a local definition.
The correct scope is `ImportRef::Got`, no more and no less. Both wrong
versions are now pinned by tests.

Verified **byte-identical** on the 500-object C corpus, hello and a dylib:
links with no GOT-kind reference to a local definition are untouched. Against
ld64 on a fixture with vtables, a virtual destructor, catch-by-base, multiple
catch clauses and a pointer type: bald returns the same value, on arm64 and —
under Rosetta — x86-64, which has the identical defect via
`X86_64_RELOC_GOT`.

Cost: **+0.12 ms, +1.0%** on the 500-object link (paired, median of 45) for
one extra relocation pass. It could be folded into the existing import scan;
it is left separate because the import scan is gated on `has_dyld` and the
two concerns read better apart.

A methodology note worth keeping. The first byte-identity check reported
DIFFERS on links that should not have changed, and the difference was one
byte plus the signature region. The cause was the comparison, not the code:
bald's ad-hoc signature takes its CodeDirectory identifier from the output
**file name**, so `out.before` and `out.after` can never be byte-identical.
Same name, different directories.

## Update — 2026-07-29 (round 148): first run on real macOS — two probes that could never pass, and a binary that could never run

Every round before this one was measured on Linux. This one is an Apple M4
(4 P + 6 E cores, 16 GB, macOS 26.1), which is the environment the note at
the bottom of this file has been waiting for: *"a Mach-O benchmark is worth
adding once a comparable macOS toolchain is available here."*

**bald had never been built on macOS.** Five Linux-only seams, all in
perf/plumbing rather than linker logic: `memfd_create` (now an unlinked
temp file off-Linux), `MADV_HUGEPAGE` and `MADV_POPULATE_WRITE` (no Darwin
equivalent — the populate crew is not *started* there rather than spun on a
no-op), `__errno_location` (via `io::Error::last_os_error`), and glibc
`mallopt`. These are the workspace's first `cfg(target_os)` uses.

**The Mach-O and PE test probes were constant-false — on every host, since
they were written.** Both spelled the same mistake:

```
clang -target arm64-apple-macos11 -x c -c - -o /dev/null -   # `-` TWICE
→ clang: error: cannot specify -o when generating multiple output files
```

Two inputs plus `-o` is an error, so `have_tools()` returned false
everywhere and all 16 Mach-O tests skip-passed; `pe.rs` had the identical
defect and its 11 tests with it. Round 73 read the resulting zero coverage
as "this container lacks osxcross/mingw". It was not the container. **27
tests had never executed anywhere.** With the probes fixed, 16/16 Mach-O and
9/11 PE tests run and pass here (the 2 PE failures were a broken test
helper, below; 1 still skips for mingw/wine).

**Executing the output — the oracle Linux never had — found two real bugs
straight away** (three more followed once it became a test suite, below).

| bug | effect | reference linkers |
|---|---|---|
| output written 0644 | every Mach-O binary bald produced was `permission denied` | ld64 and ld64.lld both write 0755 |
| file padded to the next 16K page | 15 897 bytes past the last segment; `codesign -v` → *"main executable failed strict validation"* | both end the file on the signature's last byte, 0 trailing |

Both fixed. A bald-linked binary now runs (`hello`, exit 7, matching ld64)
and `codesign -vvv` reports *valid on disk, satisfies its Designated
Requirement*. The structural tests could not have caught either one: the
CodeDirectory was internally consistent the whole time.

**Six test bugs that were only ever hidden by the skips.** The signature
test read the SuperBlob's blob-index offset at byte 20 instead of 16, so it
used `0xfade0c02` — the CodeDirectory *magic* — as an offset. Two tests
parsed `llvm-objdump --macho -s` as a byte dump when it prints 32-bit
*words*, and matched unpadded addresses against zero-padded ones. `pe.rs`'s
`read_at_rva` tested its accumulated `(va, off, size)` after every line,
but the fields print VirtualSize → VirtualAddress → … → PointerToRawData,
so it matched `.data`'s address holding `.text`'s file offset and read the
wrong section entirely. In all six the linker was already correct.

**Two fixtures were testing the compiler, not the linker.** A single-TU
`__attribute__((ifunc))` puts the alias and its resolver at the same
address, and clang 17 and 22 both fold every reference to the section
symbol — the `STT_GNU_IFUNC` symbol never reaches a relocation, so no
linker can know an IPLT is wanted. On that input `ld.lld` emits exactly what
bald emits: nothing. Split across TUs (which is how glibc is built) bald
produces `.iplt`, `.igot` and `R_AARCH64_IRELATIVE` correctly. Likewise a
`static __thread` that is never written folds to a constant, leaving no
TLSDESC sequence to keep; the fixture now has writers. These passed on
Linux only because an older toolchain happened not to optimise.

**Suite on macOS: 271 passed, 0 failed**, with a census of 173 skips — 172
x86-64-Linux-ELF integration tests (this host cannot assemble or run them;
they now skip *visibly* instead of failing) and 1 needing mingw/wine.

### Then the tests were made to RUN what they link — three more bugs

The two above were found by executing bald's output once, by hand. Turning
that into five tests (`tests/macho.rs`) found three more, none of which any
structural check could see:

**`-install_name @rpath/libfoo.dylib` failed the link outright** with
"cannot open @rpath/libfoo.dylib". Every `@`-prefixed argument was expanded
as a GNU response file *before* option parsing, so the value of
`-install_name` was swallowed. `@rpath` / `@loader_path` /
`@executable_path` are how essentially every shipped macOS dylib names
itself, so bald could not build a normally packaged dylib at all. Fixed with
one token of lookbehind; a response file is only ever a standalone argument,
never an option's value, so nothing real is lost.

**Direct pointer binds dropped their addend.** Mach-O UNSIGNED relocations
carry the addend in the *field*, and `collect_direct_binds` hardcoded
`addend: 0` while dyld overwrites the field wholesale. A typeinfo's first
word is `__ZTVN10__cxxabiv117__class_type_infoE + 16`; bound with addend 0
it pointed at the vtable's start. ld64 emits 16 for the same input.

**C++ exceptions segfault when a CLASS type is thrown** (`throw int` is
fine) — since fixed; see round 149 below. The LSDA type table uses the DWARF
`indirect|pcrel|sdata4` encoding, so its entry must point at a GOT slot
*holding* the typeinfo's address, and the object asks for exactly that with
`ARM64_RELOC_POINTER_TO_GOT` against the locally-defined `__ZTI1B`. bald
creates GOT slots only for **imports** — bald-macho-reloc says so in a
comment, "target is already the GOT slot address for imports" — so for a
defined symbol it resolves the relocation to the symbol itself:

| linker | field | + stored offset | = target |
|---|---|---|---|
| ld64 | 0x1000007a0 | 0x3870 | 0x100004010 — a GOT slot |
| bald | 0x10000059c | 0x3a64 | 0x100004000 — `__ZTI1B` itself |

The personality routine dereferences it, reads the typeinfo's vtable pointer
as if it were the typeinfo, and calls a virtual function on garbage — the
same fault address every run. The fix is a *local* GOT — round 149.

The lesson is the round's thesis restated. Structural verification said the
unwind tables were byte-for-byte equivalent to ld64's — and they are. What
was wrong was a relocation *into* the table that only a running throw could
expose.

### Coverage on macOS: the Mach-O backend, finally measured

`-C instrument-coverage` over the whole suite. Round 73 measured these
crates at **0-2%** — the number a permanently-false probe produces:

| crate | regions | lines |
|---|---:|---:|
| bald-macho-unwind | 100.00% | 100.00% |
| bald-macho-link | 97.92% | 97.96% |
| bald-macho-sign | 97.28% | 100.00% |
| bald-macho-dyld | 93.35% | 94.17% |
| bald-macho-write | 92.83% | 95.07% |
| bald-macho-input | 84.06% | 88.37% |
| **bald-macho-reloc** | **60.32%** | 69.42% |
| **bald-macho-core** | **58.33%** | 53.60% |
| **bald-macho** | **43.33%** | 36.62% |

The link driver, writer, signer and unwind builder are now genuinely
covered. The three weak ones are the standing to-do list: `macho-reloc`
(relocation kinds no fixture emits), `macho-core` and `macho` (format
constants and accessors reached only by paths no test takes).

**Workspace total on macOS is 54.27% regions / 56.39% lines — BELOW the
69.0%/69.8% round 74 measured on Linux**, and that is expected rather than a
regression: the 172 skipped x86-64 ELF tests are exactly the ones that cover
the ELF core. On this host `bald-output-rel` is 0.00% (relocatable `-r`
output is never exercised), `lto.rs` 2.09% (the plugin is Linux-only by
construction), and resolve/reloc/output-apply sit at 33-36% against the
94.5%/93.1% they reach on Linux. **macOS is not a substitute for the Linux
suite; it is the only place the Mach-O half can be tested at all.** Both
hosts are now load-bearing.

### The first Mach-O benchmark

`scripts/bench-macho.py`. arm64 call-chain corpora, every linker's output
**executed** and its exit code checked before any timing is believed
(round 132's rule), each linker exec'd directly (round 114's rule).

| objects | bald | ld64.lld | ld (Apple, ld-1230.1) |
|---:|---:|---:|---:|
| 500 | **11.85 ms** | 24.72 ms (2.09x) | 26.38 ms (2.23x) |
| 1000 | **21.21 ms** | 33.25 ms (1.57x) | 34.41 ms (1.62x) |
| 2000 | **39.98 ms** | 49.49 ms (1.24x) | 50.02 ms (1.25x) |

bald wins every size — and the lead **shrinks with scale**, which is the
opposite of the ELF standings, where the many-object regime is where bald
wins outright. bald is ~linear (1.79x, 1.88x per doubling); ld64.lld and
ld64 are sub-linear (1.35x, 1.49x). They pay a large fixed startup that
amortises; bald pays almost none and then more per object.

The cause is structural, not mysterious: **the Mach-O backend is serial.**
`rayon` appears in exactly one of the nine `bald-macho-*` crates — the
signature hasher. Parse, layout, relocate and write are single-threaded, and
the writer builds the whole image in one `Vec<u8>` and `write_all`s it,
against the ELF path's parallel fused copy+relocate into the output mmap
(`par_iter` across seven crates). On a 10-core M4 the Mach-O path is
leaving most of the machine idle. That is where the next macOS work is.

Two smaller findings: `--stats` is silently a **no-op** on Mach-O (the
`Timer` is constructed after the backend dispatch returns), so the path that
most needs phase instrumentation has none; and the argv fast path reads
`/proc/self/cmdline`, so macOS falls back to `std::env::args` with a leaked
`String` per argument — one allocation per object on a 2000-object link.

The fork early-exit is **within noise here** (+0.26 ms median of 15 at 2000
objects, ~0.7%). It earns its keep on Linux by hiding the unmapping of
gigabytes of inputs; the Mach-O path has little to tear down.

### Why mold and wild are absent from that table

Neither can link Mach-O, so neither can produce a macOS binary:

- **mold** — Homebrew's own caveat states it: *"Support for Mach-O targets
  has been removed."* It still runs here as an ELF cross-linker.
- **wild** — 0.9.0 has Mach-O behind `--features macho`. Rebuilt with it, it
  rejects `-l`/`-L` (so it cannot reach libSystem) and fails a *three*-object
  link with `Relocation -4294967840 outside of bounds`. It also selects the
  output format from the host OS and rejects `--target`/`-m`, so on macOS it
  cannot be pointed at ELF either. Unusable here in both directions.

ld64 (Apple `ld-1230.1`) and `ld64.lld` are therefore the only valid Mach-O
opponents, which is what the table uses.

### ELF cross-links on Apple silicon — and a warm-cache trap

mold does run here, so the ELF path can be compared on an M4 — the first
non-x86-64 host these standings have seen. 500 aarch64-linux objects, every
linker writing a **fresh output** each run:

| linker | best | median | vs bald |
|---|---:|---:|---:|
| bald | **13.86 ms** | 14.94 ms | 1.00x |
| ld.lld | 19.49 ms | 20.23 ms | 1.41x |
| mold | 37.02 ms | 38.37 ms | 2.67x |

Read mold's column with care: it is cross-linking from a host it is not
tuned for, and that is not the configuration its own benchmarks use.

The first version of this measurement was **wrong, and wrong in the
direction that flattered bald** — it reported bald at 2.38 ms, a 16.10x lead
over mold. Relinking identical inputs to the *same output path* is precisely
what bald's fast-relink cache exists to short-circuit, so bald was serving a
warm relink while mold and ld.lld did full links every iteration:

| bald, 500 objects | best |
|---|---:|
| same output, cache on | 2.53 ms ← the invalid number |
| `BALD_CACHE=0` | 6.60 ms |
| fresh output each run (true cold link) | 13.86 ms |

A 5.5x error. The Mach-O table above is unaffected and was re-checked:
`link_macho` returns before `cache::init_for_output`, so that backend has no
cache at all (no `.bald-cache` is written), and same-output vs fresh-output
timings agree within noise (11.50 vs 11.68 ms at 500 objects).

The generalisation for this file: round 132's rule was *verify the link
actually happened*. That is not enough. **Verify that every linker in the
row did the same amount of work** — a cache that makes one of them skip the
job is as invisible, and as fatal, as a link that failed. bald's 2.55 ms
warm relink is a real capability that mold and lld have no equivalent for;
it just is not a number that belongs in the same column as their cold links.

## Update — 2026-07-27 (round 147): the digest fusion, priced before it was built — and not built

Round 146 named the build-id digest as the largest stalled-load site (15.17%
of all load-latency weight) and proposed fusing it into the write pass.
Pricing it first, with `BALD_WRITE_STATS` on W6:

| mark | ms |
|---|---:|
| `write.content.copy` | 4.30-4.36 |
| `write.content.got+merge+iplt` | 4.56-4.76 |
| `write.tail_side` | 4.15-4.36 |
| **`write.digest_pre`** | **0.51-0.59** |
| **`write.digest`** | **0.50-0.60** |
| whole `write` phase | 9.0-9.5 |
| whole link | 26.0-27.7 |

**The entire digest is ~1.1 ms of a 26 ms link.** Fusion targets `digest_pre`
alone — 0.55 ms, or **2%** — and only if the fused version were free.

Not built. 2% is inside this box's noise floor, and the change is not small:
the content region has three writer populations (the ascending disjoint
`jobs`, the merge outputs, and `dyn_eh_side`), so hashing a chunk at
last-writer completion needs per-chunk counters covering all three. Miss one
and the result is either a wrong build-id (the refs catch it) or a race (they
do not). That is the wrong trade for 2%.

### Why 15% of the stall weight is worth 2% of the wall

`digest_pre` is `par_chunks` across the whole pool. It generates an enormous
share of the link's stalled loads — it streams 35+ MB — and costs almost
nothing, because those stalls are spread over twelve workers running
concurrently with the other arm of a join.

**Load-latency weight ranks where stalls happen, not what they cost.** A
serial stall and a twelve-way-parallel stall of the same total weight differ
by 12x in wall time, and `perf mem` cannot tell them apart.

That is the third instrument on this branch to produce a ranking that is not a
cost list, in three different ways:

| instrument | ranks | blind to |
|---|---|---|
| cachegrind misses (r142) | memory **traffic** | the prefetcher; streamed vs chased |
| single-PMU profile (r145) | cycles **on that PMU** | where the work actually ran |
| `perf mem` weight (r146) | **stall latency** | whether the stall is on the critical path |

The rule they all point at: **a profile ranks sites; only a timer or an A/B
prices them.** Every one of these three cost a build or a round to learn, and
each time the ranking looked authoritative because the numbers were real. They
were real. They were also not wall time.

### What the digest measurement does leave

The `--build-id=none` figures in r146 stand — 6-19% of the link's CPU — and
that is genuine, just nearly all *hidden* CPU rather than wall. Together with
r145's warm-relink cache (8-10%), bald spends roughly a fifth of its CPU on
work that no wall-clock benchmark on an idle box can see. That is free on this
machine and is not free during a parallel build, which is where a linker
actually runs.

## Update — 2026-07-27 (round 146): the load-latency profile names the access — it is the build-id

`perf mem record` (ldlat=30, both PMUs — r145's trap avoided), 15 W6 links
with the cache off. This is the instrument r142 said was missing: it records
each slow load's *address*, its latency, and which level served it.

### The shape of the stalls

| where the slow load was served | share of latency | samples |
|---|---:|---:|
| **LFB/MAB hit** | **74.5%** | 4509 |
| RAM hit | 11.3% | 358 |
| L3 hit | 10.5% | 771 |
| L2 hit | 1.6% | 418 |
| L3 miss | 1.1% | 153 |

Three quarters of the stall weight is loads hitting a line **already in
flight** — a miss the prefetcher or an earlier demand had started but not
finished. Only 12% reaches RAM at all.

That closes the question r141 and r142 were circling. bald is not
pointer-chasing; its lines are on the way. It is consuming them faster than
they arrive. No prefetch hint helps a line that is already being fetched
(which is exactly why r142's experiment did nothing), and no locality
rearrangement helps either. The lever is **touch fewer bytes**.

### The access

| site | share of all stalled-load latency |
|---|---:|
| **`bald-output/src/lib.rs:1259` — `digest_mix1`** | **15.17%** |
| `core/ptr/mod.rs:547` (copy, inlined in a rayon closure) | 9.26% |
| `memmove-vec-unaligned-erms.S:660` | 4.81% |
| `nul_len_avx2` (avx2.rs:2102) | 3.34% |
| `bald-elf/src/lib.rs:558` — `Sym::sym_type` | 3.16% |
| `bald-elf/src/lib.rs:585` — `Rela::sym` | 2.14% |

The single largest stalled-load site in a bald link is **the build-id content
hash**, which streams the whole ~48 MB output back through the cores to digest
bytes the linker itself wrote moments earlier.

### Sized

`--build-id=none`, production mode, n=11:

| | CPU | wall (min) | wall (med) |
|---|---:|---:|---:|
| W6 | **0.938x** | 1.023x | 0.993x |
| W10 | **0.813x** | 0.929x | 0.794x |

6-19% of the link's CPU. Wall moves less because the digest is already
overlapped against the metadata tail (r137's `digest_pre`), so it is mostly
*hidden* CPU — the same category as the warm-relink cache in r145, and equally
invisible to a wall-clock A/B.

### The direction, not yet taken

Fuse the digest into the write pass. The bytes are in L1 at the moment they
are copied into the output mapping; hashing them there costs no memory traffic
at all, against a full 48 MB streaming re-read now. The chunk scheme already
keys each partial by its absolute chunk index specifically so partials can be
computed out of order, so the *value* can in principle be preserved — but only
if each writer's byte range lands on the 8-byte word boundaries the lanes are
defined over, which sections do not guarantee. That is a redesign of the
digest's data flow, not a patch, and it must hold the build-id value
bit-identical or deliberately rebaseline `refs/`.

Worth it: it is the largest single named memory cost in the link, and unlike
everything r137 listed, it is not inherent — the linker is re-reading its own
output.

## Update — 2026-07-27 (round 145): opening up layout — a sampling trap, and the cache's hidden CPU

Going after `layout`'s locality (r144's pick, 4.3 ms at x9.30) turned up an
instrument trap first and a cost nobody had priced second.

### The trap: sampling one PMU on a hybrid CPU

`perf record -e cpu_core/cycles/` over 30 W6 links put
`bald_input::cache::fingerprint` at **41.2%** and `cache::probe_hash` at 7.4%.
Read as "half the link is the warm-relink cache" — which is wrong.

`cpu_core` is the P-cores only, and on W6 they carry ~16% of bald's cycles
(186M of 1,123M); the pool spends most of its life on the sixteen E-cores. So
41% of a sixth is ~7%, not 41%. **On a hybrid part, a single-PMU profile is
weighted by whichever cores that work happened to land on.** Record both, or
read every percentage as "of this PMU".

Corrected against the wall clock and cgroup CPU, production mode, n=11:

| | W6 | W10 |
|---|---:|---:|
| CPU, cache off vs on | **0.894x** | **0.919x** |
| wall, median | 1.009x | 0.924x |

### The cost: ~8-10% of total CPU, invisible to every wall instrument

The warm-relink cache is written by the forked teardown child *after the
parent is released*, so it costs the wall clock nothing and no wall-clock A/B
can see it. It is still 8-10% of the CPU every cold link burns — and on the
benchmark corpus it is 100% waste, because the harness deletes the cache
before every run, so each link fingerprints inputs for a relink that never
happens.

That is a deliberate trade and a good one (`w6null` relinks in 1.7M
instructions), not a defect. But it has to be booked:

- It is **in every cross-linker cycle and instruction count on this branch**,
  including r143's. bald's 1,123M cycles against wild's 1,658M are ~1,030M
  against 1,658M once the cache is out — bald does closer to *three fifths* of
  wild's cycles on the link proper, not two thirds.
- On a machine where a build already saturates the cores, hidden CPU is not
  free; it is only free on an idle box. `bench-cpu.py` is the instrument that
  sees it and wall clock never will.

### Layout, opened up (W6)

| block | ms |
|---|---:|
| `layout.bin` | 2.17-2.34 |
| — `bin_finish` \|\| `scan_pre` | 1.76-1.98 \|\| 2.04-2.28 |
| `layout.shape` | 1.96-2.37 |
| — `merge+classify` | 0.71-1.48 |
| — `eh_collect` | 0.67-0.82 |
| — `relcount` | 0.19-0.40 |
| `layout.assign` | 0.69-0.81 |

`bucket_by_shard` (the per-section counting sort into shard order) is the top
layout symbol at 2.3% of P-core cycles with the cache disabled — and note the
r135 caveat applies to the table above: `bin_finish` and `scan_pre` are the
two arms of one join, so neither number is a quantity on its own.

**No locality fix shipped.** Nothing in `bucket_by_shard` is obviously wrong:
its scatter is 16 write streams, which L1 and the TLB both hold comfortably,
and the destination is already pre-filled precisely so its first touches fault
in sequentially (the comment records 4.8% for that). Rounds 141 and 142 were
both cases of proposing a memory fix from a ranking rather than from a
mechanism; the next step here is a load-latency profile
(`mem_load_retired.l2_miss` and friends) that names the *access*, not the
function.

## Update — 2026-07-27 (round 144): occupancy and stalls are the same problem, and the phase map says so

Round 143 read the standing as two mechanisms — bald stalls twice as much
*and* keeps fewer cores busy — and pointed at the per-phase `cpus` column.
Chasing that: they are one mechanism, and the phase map is not where the fix
is.

### The phase map, W6, pool = 16

| phase | ms | cpus | idle core-ms | wall if it hit x16 |
|---|---:|---:|---:|---:|
| startup | 1.02 | **0.02** | 16.3 | -1.02 |
| expand | 5.14 | 11.7 | 22.1 | -1.38 |
| extract | 1.43 | **4.95** | 15.8 | -0.99 |
| resolve | 8.00 | 11.25 | 38.0 | -2.37 |
| layout | 4.30 | 9.30 | 28.8 | -1.80 |
| write | 10.06 | **13.41** | 26.0 | -1.63 |
| **total** | **30.1** | | **~150 of 482** | **-9.2** |

69% occupancy. The idle is spread across every phase, not pooled in one
fixable block — and the right-hand column is an upper bound nobody reaches.

### `startup`: decomposed, and declined

The one phase that is *entirely* serial, with all 16 cores idle. Splitting it
by pool width isolates the cost:

| workers | startup |
|---|---:|
| 1 | 0.356 ms |
| 16 | 0.93 ms |
| 32 | 1.30 ms |

**~36 us per worker `clone()`, serial, and `build_global` then blocks until
the last one is primed** (rayon's own doc says priming exists "for
benchmarking purposes"). So 0.55 ms of a 30 ms link is spawning threads, and
the remaining ~0.35 ms is process warm-up, not the fast-relink probe —
`BALD_CACHE=0` does not move it.

Not shipped. The fix is a `spawn_handler` fleet so the `clone()`s overlap,
which bottoms out near sqrt(n) spawners: ~288 us against ~540 us, so ~250 us,
or 0.8% of W6. And it buys that with a **hang**: if an inner spawn fails
(EAGAIN), that worker never runs and `wait_until_primed` waits forever. Going
through a non-global pool avoids the prime-wait and would capture the whole
0.55 ms, but that means wrapping the link in `pool.install` and depending on
rayon tolerating a worker that never arrives. A linker must not hang; 0.8% is
not the price at which to find out.

### Why the phase map is the wrong target anyway

Raising the pool to 24 workers, with the PMU watching (round 143's harness):

| W6 | 16 workers | 24 workers | wild |
|---|---:|---:|---:|
| cycles | 1,135M | **1,626M** (+43%) | 1,656M |
| instructions | 937M | **1,279M** (+37%) | 1,798M |
| P-core retiring | 20.1% | 26.5% | **36.0%** |
| **E-core retiring** | 17.0% | **15.0%** | **24.4%** |
| P-core backend, memory | 65.2% | 65.2% | 48.1% |

The extra eight workers execute **342M more instructions** on an identical
link. That is steal-loop overhead, not work. And E-core retiring goes *down*:
the new workers stall exactly like the old ones. Occupancy was bought, and
throughput per core was sold to buy it.

Note the memory-bound fraction: **65.2% at both widths.** It does not move
with contention, because it is not caused by contention.

So the two mechanisms of r143 are one. bald's workers idle *because* they
stall — each drains its queue slowly, so the pool runs dry and the phase
`cpus` reads low. Adding workers adds stalling workers. **Occupancy is a
symptom; the memory stalls are the disease**, and no scheduling change treats
it.

### Where that leaves the thread count

Two clean wall sweeps put 24 workers at roughly 2-4% ahead on the large links,
against an identical-arm noise floor of up to 3.4% — so a small real win, now
priced: it costs 43% more cycles to get it. Declined again, on better grounds
than r141's. 16 stays.

### What is actually next

Not the phase map. bald retires 17-20% of its issue slots where wild retires
24-36%, and ~65% of its backend stalls are memory at every pool width. The
target is the per-worker working set in `resolve`, `layout` and `write` —
which is a data-structure question, and the first one this branch has faced
that the PMU can score and the perf gate cannot.

## Update — 2026-07-27 (round 143): the PMU arrives — bald burns fewer cycles than wild and still loses

Hardware counters now work on this box (`scripts/bench-perf.py`; see its
docstring for the `CAP_PERFMON` setup and the two traps — the fork, and the
hybrid PMU split). Rounds 141 and 142 were both arguing about a mechanism
neither instrument could see. It can be seen now.

### W6 and W10, cgroup-scoped, n=7

| | bald | wild | mold |
|---|---:|---:|---:|
| **W6** cycles | **1,123M** | 1,658M | 2,716M |
| instructions | **885M** | 1,799M | 1,725M |
| IPC | 0.79 | **1.09** | 0.64 |
| LLC-load-misses | **251k** | 456k | 923k |
| page faults | 34.7k | **26.9k** | 35.5k |
| **W10** cycles | **1,234M** | 1,640M | 2,868M |
| instructions | **1,106M** | 1,777M | 1,752M |
| IPC | 0.90 | **1.08** | 0.61 |
| LLC-load-misses | **441k** | 611k | 1,063k |

**bald burns 25-32% fewer cycles than wild and still loses the wall clock.**
Not fewer instructions at more cycles each — fewer of *both*. Whatever the gap
is, it is not the amount of work, and it is not DRAM traffic either: bald takes
*fewer* last-level misses than wild in absolute terms.

### Where the slots go (topdown)

| W6, P-core issue slots | bald | wild |
|---|---:|---:|
| retiring | 20.5% | **34.1%** |
| backend-bound | **60.9%** | 42.3% |
| — of that, memory-bound | **68.9%** | 48.2% |
| frontend-bound | 11.9% | 16.5% |
| bad speculation | 6.7% | 7.1% |

Composing the two backend rows: **42% of bald's issue slots are stalled on
memory against wild's 20%.** On W10 it is 39% against 27%, and bald's bad
speculation is also up (12.7% vs 8.5%) — mispredicts worth their own look.

So round 141's instinct was right and its evidence was not. bald is memory
bound, by a factor of two, and it is **L1/L2 latency, not DRAM** — the LLC
miss counts say the data is arriving from mid-level cache, not memory. That is
a different fix from anything r137 proposed.

### The other half: occupancy

Same runs, cycles divided by wall (harness overhead dilutes the absolute
number; the ratio is the signal):

| | bald | wild |
|---|---:|---:|
| W6 avg cores turning | 4.0 | **5.9** |
| W10 | 4.4 | **6.1** |

wild keeps ~1.4x as many cores busy. Combined with the cycle counts this is
the whole standing: bald needs less machine and gets less of it. **At wild's
occupancy and its own cycle count, bald would finish W6 in about 0.68x wild's
time** — a 1.5x win rather than a 1.21x loss. That is the headroom claim r141
made on bad evidence, restated on good evidence, and it now points at
`BALD_STATS`' per-phase `cpus` column (x0.02 startup, x6.9 extract, x8.7
expand) rather than at a locality hunt.

### cachegrind, scored against the machine

| W6, bald | cachegrind | hardware |
|---|---:|---:|
| last-level read misses | 4,520,911 | **251k-399k** |

**Cachegrind overstates real misses by 12-18x here**, because it models no
prefetcher and no L2. Round 142 argued this from one failed experiment; this
is the number. Its miss profile should be read as a map of memory *traffic*
and never as a map of stalls.

### Standing instruction

Three instruments, three jobs, and none substitutes for another:

- **callgrind Ir** — did a change remove work? Exact, deterministic, and now
  known to be insufficient on its own (r141).
- **cachegrind** — where does the traffic go? Not where the time goes.
- **perf topdown** — where do the cycles go? The only one that sees the
  machine. Use it before proposing a memory fix, not after.

## Update — 2026-07-27 (round 142): cachegrind cannot see a prefetcher, and the miss ranking it produces is not a to-do list

Round 141 ranked source files by last-level read misses, found
`bald-elf/src/lib.rs` at 8.3x its instruction share and the AVX2 NUL scan at
13.6x, and called them "a locality bug with a known address". Tested: no.

### The experiment

The strongest specific hypothesis the ranking supports: `c_str_hash2` reads
each global's name at `strtab + st_name`, a **data-dependent** address the
hardware prefetcher cannot compute until `st_name` itself lands. The symbol
array streams, so a later symbol's `st_name` is free to read — prefetch the
name it points at, `NAME_PREFETCH` symbols ahead, and the dependent stall
becomes overlap. Two lines at `_MM_HINT_T0`, ~100-byte names, distance 8.

Output stayed byte-identical on w5/w6/w8. Result, paired and interleaved:

| | wall min | wall med | user CPU |
|---|---:|---:|---:|
| W6 | 1.082x | 1.003x | **1.024x** |
| W10 | 1.019x | 1.023x | **1.000x** |
| W5 | 0.938x | 0.948x | **1.028x** |

Nothing, and user CPU (the stable number) drifts the wrong way by the cost of
the prefetch instructions. Reverted.

### Why: the access was never dependent

Walking one of mold's larger objects: **99.7% of global symbols have a
non-decreasing `st_name`, median forward delta 74 bytes.** String tables are
built in symbol order, so iterating symbols walks the strtab front to back.
It is a textbook sequential stream and the hardware streamer already had it.
There was no stall to remove.

### What that means for the instrument

**cachegrind models no hardware prefetcher.** Every miss it reports is a miss
against an idealised cache with no speculation, so a perfectly-streamed first
touch and a random dependent chase are indistinguishable in its output — and
they differ by roughly the whole memory latency in reality.

Re-reading round 141's table with that in mind, *every* entry near the top is
a sequential stream: the AVX2 scan walks strtab in order, `Rela::sym`/`rtype`
stream the relocation array, `bald-input` is mmap first-touch in file order,
and `memmove` is the copy itself. The ranking was measuring **traffic**, not
stalls. It is a fine map of where the bytes go and a bad map of where the time
goes.

This is the same shape as r118 (Ir said -2.7%, wall said +4.8%, and the memset
being removed was pre-faulting pages) and r135's frontier sort: an instrument
that cannot see the machine's speculation will keep proposing work for it.

### And the cost-per-instruction table is withdrawn

Round 141 divided cgroup user CPU by callgrind Ir and reported bald's
instructions costing 2.2-12.6x wild's. Two faults:

1. **`--threads=1` does not make bald single-threaded.** `bald-output` runs a
   dedicated `MADV_POPULATE_WRITE` helper (deliberately — see its comment:
   populating on the rayon pool measured 16-40 ms *slower*). bald@1 measures
   x1.4-x1.8 cores. That thread burns CPU faulting pages while executing
   almost no instructions, which is exactly the shape of "expensive
   instructions" — and it is the design working.
2. **Instruction counts are not comparable across linkers.** bald's are
   deliberately wider: AVX2 name scanning, PGO, packed tables sized so
   misaligned copies never happen. One instruction doing 32 bytes of work
   *should* cost more than one doing 8.

Cross-linker Ir remains a real and striking fact — bald does a tenth of wild's
instructions on W1 — but it prices neither work nor time, and nothing should
be built on the ratio without an instrument that can see stalls. On this box
that means perf counters, which need `perf_event_paranoid` below 4 and a
`linux-tools` build matching the kernel; neither is present.

### Ledger

Fifth harness trap of this branch, and the first where the *instrument's model
of the machine* was the fault rather than the harness around it. The rule to
carry: **a miss count from a simulator with no prefetcher ranks traffic, and
traffic is only a stall when the address is unpredictable.** Check whether the
access is sequential before proposing to prefetch it — one walk of the offsets
would have killed this idea before the build.

## Update — 2026-07-27 (round 141): bald executes half the instructions and loses anyway

Every round from 115 to 140 optimised **instructions**, and the ledger closed
on "the large-link gap is memory-bound, serial by definition, or needs a
redesign" (r137). The first half of that is right and the conclusion drawn
from it was too pessimistic. Nobody had measured wild's instruction count.

### The measurement nobody had taken

callgrind, full cold links, both linkers. wild forks, so its child must be
counted too — a fixed `--callgrind-out-file` silently reports the parent's
4.3M and looks like a 200x win. Use `%p` and read both summaries.

| workload | bald Ir | wild Ir | bald/wild | wall |
|---|---:|---:|---:|---|
| W1 (2000 objects) | 37.5M | 374.5M | **0.10x** | bald 1.86x faster |
| W5 (300 C++ -g) | 55.6M | 493.3M | **0.11x** | bald 1.62x faster |
| W6 (mold self-link) | 466.7M | 1,417.5M | **0.33x** | bald 1.21x slower |
| W10 (debug Rust) | 840.4M | 1,690.3M | **0.50x** | bald 1.26x slower |

bald does a **tenth** of wild's instructions on W1 and wins by only 1.86x. It
does half on W10 and *loses*. Instruction count stopped predicting wall time
somewhere in this corpus, and every instrument the ledger trusts most (Ir,
`--separate-callers`, the perf gate) is blind to whatever replaced it.

### What replaced it

> **Corrected by round 142.** The per-instruction cost table that stood here
> (bald "2.2-12.6x more expensive per instruction") was confounded twice over
> and is withdrawn: `--threads=1` does not make bald single-threaded — the
> `MADV_POPULATE_WRITE` helper in `bald-output` still runs, at x1.4-x1.8 cores
> — and bald's instructions are deliberately wider (AVX2, PGO, packed
> tables), so fewer-and-costlier is the design working, not a pathology. The
> Ir table above and the cachegrind counts below are unaffected.

cachegrind on W6, both single-threaded:

| | bald | wild | ratio |
|---|---:|---:|---:|
| I refs | 510.1M | 988.2M | 0.52x |
| D refs | 199.8M | 413.8M | 0.48x |
| **LL misses** | **6.45M** | **5.26M** | **1.23x** |
| LL misses / 1k instr | 12.6 | 5.3 | **2.4x** |

Half the instructions, half the data references, **more cache misses in
absolute terms**. That much is deterministic and survives round 142.

What does not follow from it is "2.4x the misses per instruction, therefore
stalls are the gap" — cachegrind models no hardware prefetcher, so a
perfectly streamed miss and a dependent pointer chase count the same. See
round 142.

The corpus shape is still suggestive: bald wins whenever the input set is
small (W1 3.1 MB, W5 13.3 MB) and loses once it is large (W6 113 MB, W10
259 MB). The turn is input *bytes*, not input *count*.

### Where the misses are

W6, single-threaded, LL read misses attributed by source file (parse `fl=`
from the raw cachegrind file — rayon inlining defeats `cg_annotate`, r125):

| file | DLmr | Ir | over-represented |
|---|---:|---:|---:|
| `bald-elf/src/lib.rs` | 15.0% | 1.8% | **8.3x** |
| `core_arch/.../avx2.rs` | 10.9% | 0.8% | **13.6x** |
| `bald-output/src/lib.rs` | 21.3% | 6.1% | 3.5x |
| `bald-input/src/lib.rs` | 18.2% | 18.7% | 1.0x (mmap first touch — inherent) |
| `memmove-vec-unaligned-erms.S` | 10.3% | 2.4% | the copy itself |

The first two are 26% of all last-level read misses for 2.6% of the
instructions. That reads like a locality bug with a known address. **Round 142
tested it and it is not one** — both are sequential streams the hardware
prefetcher already covers, and this ranking cannot tell that kind of miss from
a stalling one.

### What this changes

Instruction count has stopped being a sufficient instrument, and the perf gate
is built entirely on it. A change that trades instructions for locality reads
as a **regression** there. That much stands regardless of round 142.

The claim that went too far — "the headroom is a third of wild's time, go take
it" — assumed the cost-per-instruction table, and goes with it.

### Also settled: the worker count, and a trap avoided

`pool::threads()` computes physical cores as `logical / siblings(cpu0)`. On a
hybrid CPU that is wrong: this i9-14900K has 8 SMT P-cores and 16 non-SMT
E-cores, so 32/2 = **16 workers on a 24-physical-core box**. A wall-clock
sweep duly showed 24 workers winning the large links by 5-9%.

It is not a win. Repeating the sweep with an identical-arm noise control
(`default` and `16 thr` are the same configuration) put the box's floor at
3-7%, as large as the effect. cgroup CPU accounting settled it:

| | CPU at 16 | CPU at 24 | wall |
|---|---:|---:|---|
| W6 | 388.3 ms | 481.0 ms (+24%) | 43.8 -> 38.7 |
| W8 | 417.4 ms | 517.4 ms (+24%) | 41.7 -> 43.0 |
| W10 | 372.9 ms | 472.0 ms (+27%) | 43.9 -> 44.5 |

The extra eight workers burn a quarter more CPU and buy nothing — the spin tax
this module was written to avoid. 16 stays. The miscount is real and worth
fixing when it can be measured on a quiet box; on this evidence it changes
nothing.

### Tooling

- `scripts/bench-cpu.py`: total CPU per link via cgroup accounting.
  `/usr/bin/time` cannot do this — all three linkers fork their teardown, and
  getrusage only counts waited-for children, so wild measures 0.00s for a
  25 ms link. Reports the user/system split; sys is 27-44% for every linker
  here and no instruction count sees it.
- `scripts/bench-threads.py`: worker-count sweep under bench-stand.py's
  protocol. Always include a duplicate arm as a noise control.
- W10 restored and made regenerable (see `bench-setup.sh`); it is now a
  response file driven by `bench-stand.py`, not a bash replay.

## Update — 2026-07-26 (round 140): the 1% list, actually tested

Round 137-139 dismissed several small candidates by argument rather than
measurement. Testing them found one argument that was flatly wrong — and no
wins. Both halves are worth recording.

### The wrong assumption

`apply_relocations` does a `merge_sym[sym_idx]` load per relocation. It was
dismissed with "nearly every file references the merged `.debug_str`, so a
per-file hoist would never fire". Counting:

| | files with any merge-section symbol |
|---|---|
| W10 (debug Rust) | 1007 / 1016 (99%) |
| **W8 (mold self-link)** | **110 / 760 (14%)** |

So on the mold self-link the hoist would fire for 86% of files, not never.
The assumption was right for the workload it was formed on and wrong for the
one it was applied to.

**It still does not pay.** Hoisting it: Ir +0.3-0.4% on the small links (the
extra `any()` pass costs) and flat on w6/w8; wall 1.000 / 1.005 / 1.041.
`merge_sym` is one bool per symbol, so the table is cache-resident and
skipping the load saves nothing measurable. Reverted — but the *reason* it
does not pay is cache residency, not the frequency claim that was used to
dismiss it.

### Already optimal, with the numbers on record

- **Per-relocation symbol bounds check** (5.08M Ir). Parse validates symbol
  indices only for SHF_ALLOC-targeting relocations, which feed unchecked fast
  paths, and deliberately exempts the debug relocation flood — 88% of
  relocations on a -g C++ link — because eager validation measured ~1M
  instructions and ~65k cache misses. The apply-side check covers exactly
  those. Removing it moves a bounds check rather than removing one.
- **`layout.assign`** (0.577 ms): already `par_iter` over globals and over
  per-file value tables.
- **`is_pinned`** (0.4% Ir, 1.7% of LL read misses): the misses are the first
  touch of each object's `shstrtab`, and gc's precompute is what touches it
  first. The names have to be read to know what is pinned.
- **`digest_pre`**, **`c_str_hash2`**: closed in round 137.

### NSHARDS, settled

Left ambiguous on a loaded box in round-shards. Rebuilt from current HEAD (the
first comparison used a binary predating three perf commits — invalid) and
measured quiet: w6 0.977 then 1.015, w8 1.012, W10 1.001. Neutral to slightly
worse; 16 stays.

### What this says

The 1% items are not sitting there waiting. Of six candidates, four are
already at their design optimum with the supporting measurements written down,
one is inherent to reading input, and one had a wrong justification but the
right conclusion. That is a different claim from "there is nothing left" — the
redesign candidates in round 137 remain — but it does mean the cheap sweep is
done.

## Update — 2026-07-26 (round 139): the large-link gap is not bought quality

A standing possibility behind the W6/W8/W10 losses: maybe bald is slower there
because it does *more* — deduplicating `.debug_str` harder, or emitting a
tighter symbol table — and is paying time for a smaller binary. If so the gap
would be a trade rather than a deficit.

It is not. Output sizes, same inputs, same run:

| | bald | wild | mold |
|---|---:|---:|---:|
| W10 (debug Rust) | 48,513,320 | **48,404,070** | 50,202,208 |
| W8 (self-link + gc) | **48,167,856** | 48,385,518 | 49,494,136 |

bald is 0.2% larger than wild on one and 0.4% smaller on the other — parity,
inside the noise of layout choices. Both are 3-4% smaller than mold.

So the three large-link losses are not bought with anything. bald produces the
same binary as wild and takes longer to do it, and the per-block accounting in
round 137 is the whole story: memory-bound copying, a serial extraction order,
a relocation applier already at 51 instructions per relocation, and sharded
hash tables in symbol resolution.

That is worth stating plainly because the alternative reading — "bald trades
speed for output quality on large links" — would have been a comfortable
place to stop looking, and it is false.

## Update — 2026-07-26 (round 138): correctness validation for the session's changes

Byte-identity proves an output did not change. It does not prove the code is
right on inputs the benchmark corpus does not contain — and this session
changed machinery where that distinction matters: the ELF record types are now
`repr(C, packed)` (every parse), archive header parsing was split into two
passes, the gc live bitmap's mark path changed, and the GOT/import folds now
dedup in the producer.

So the harnesses that generate *new* inputs were run against the final binary:

| harness | what it exercises | result |
|---|---|---|
| `difftest.py` (60 programs) | COMDAT winners, weak vs strong, commons, partially-referenced archives, gc-sections, debug info — behaviour vs **GNU ld** | **60/60 matched** |
| `fuzz-archive.py` | mutated ar member headers, size/name fields, long-name table, magic | 22,031 runs, **0 findings** |
| `fuzz-semantic.py` | semantic mutations of link inputs | 30,316 runs, **0 findings** |
| `fuzz.py` | malformed object bytes | 23,910 runs, **0 findings** |
| `corpus-check.sh` | bald links mold; that mold links a program byte-identically to reference mold; ICF at scale | **OK** |

The transitive check is the strongest of these: a linker built by bald must be
indistinguishable from the original, which exercises the whole pipeline
through a second link rather than through a comparison.

Two sqlite cases skipped loudly (amalgamation not present in this container) —
recorded rather than silently passed.

Worth pairing with the byte-identity result: the current binary is
byte-identical to the session's starting binary on all nine corpora plus a
shared-library link, *and* the generated-input harnesses are clean. The first
says nothing changed on known inputs; the second says the changes hold on
inputs nobody wrote down.

## Update — 2026-07-26 (round 137): count the redundancy before optimising the consumer

Three changes, one observation: **a serial fold whose input is mostly
duplicates is a producer problem, not a data-structure problem.**

Layout's shape pass folds every file's scan output into the GOT table
serially. Counting what it receives:

| workload | offered | distinct |
|---|---:|---:|
| W10, GOT keys | 64,748 | 12,766 |
| W8, import references | 159,555 | **296** |

Every GOT reference to a symbol pushes a key and every import reference
pushes a flag, so a file calling one import ten times offers ten identical
entries. The scan that produces them is already per-file parallel, so it can
drop them itself; keeping first occurrence leaves the global first-come slot
assignment, and the output, unchanged.

The third change is in the gc mark: ~800k edges each did an unconditional
`fetch_or` on a shared live bitmap, taking a cache line exclusive twelve
workers wide, mostly to find the bit already set. Bits are only ever set, so
a relaxed load first is conclusive.

Cumulative, paired medians:

| workload | | |
|---|---:|---|
| W8 (self-link + gc) | **0.916** | min 0.940 |
| W6 (self-link) | 0.984 | |
| W5 (C++ -g) | 0.983 | |
| musl | 1.000 | no gc, few imports |

### The attempt that went the wrong way, and why it is instructive

The fold looked like a hash-table problem, so the first attempt reserved
capacity — growing from empty rehashes a dozen times inside a serial loop.
That made it **14.8% slower**: reserving for 64,748 insertions when 12,766 are
distinct gives a five-times-oversized table, and every lookup then pays the
locality. The redundancy was the cause of both the rehashing and the cost;
removing it fixed both, and pre-sizing only made the symptom worse.

### Ir is the wrong instrument for this, and says so

Ir is flat (+-0.1%) on all five callgrind loads for the dedup changes. Nothing
is removed — the same hashing happens, in the parallel producer instead of the
serial consumer. A change that moves work off a critical path is invisible to
an instruction count, and that is not a defect in the change.

### What is now closed in the write phase

`digest_pre` (~0.8 ms) is the build-id hash: already `par_chunks`, gated on
`--build-id=hash`, and its position in the join was already tuned (moving it
measured a ~1 ms loss). `c_str_hash2` is 7.9% of instructions with ~0% of
misses and its values must stay bit-identical for the warm-relink cache.
Neither is a lead.

## Update — 2026-07-26 (round 136): final standings for this branch

Current binary, all workloads, interleaved, n=15, every output executed
(load average 2.98):

| workload | bald | wild | mold | vs wild |
|---|---:|---:|---:|---|
| musl static | **2.58** | 5.09 | 4.66 | **bald 1.97x faster** |
| W1 (2000 objects) | **7.94** | 13.88 | 13.64 | **bald 1.75x faster** |
| W5 (300 C++ -g) | **5.73** | 9.01 | 8.53 | **bald 1.57x faster** |
| W6 (mold self-link) | 26.49 | **21.90** | 49.83 | bald 1.21x slower |
| W8 (self-link + gc) | 26.54 | **22.35** | 51.38 | bald 1.19x slower |
| W10 (debug Rust) | 31.89 | **23.91** | 45.90 | bald 1.33x slower |

**bald beats mold on all six**, by 1.44x to 1.94x. Against wild it wins the
three many-small-input links and loses the three large ones — the same
signature round 126 described, unchanged in shape.

Movement on the two workloads this branch targeted most, against round 126:

| | round 126 | now |
|---|---:|---:|
| musl | 4.65 | **2.58** |
| W10 vs wild | 1.37x | **1.33x** |

The musl figure is larger than the sum of the increments measured for it
(round 131 put the composed effect at 3.49 ms), and W5 also reads better than
its individual A/Bs predicted. Some of that is machine state rather than
code — these were taken at load 2.98 and round 126's at 0.28, which should
push the other way, so the honest position is that the per-change paired A/Bs
are the trustworthy attributions and these standings are the trustworthy
snapshot of where the link sits.

### Where the remaining large-link gap is

Measured this session, per phase on W10, with what each is bound by:

| block | ms | bound by |
|---|---:|---|
| gc mark (in resolve) | ~4.8 | memory; edge chase + bitmap atomics (improved r135) |
| `resolve.phase2` | 3.1 | sharded hash tables, cache misses |
| archive-extraction drain | 1.9 | **serial by definition** — pull order decides membership |
| `apply_relocations` | ~5 | 51 Ir/reloc, no dominant line |
| section copy (memcpy) | ~2 | the job itself |

Nothing there is a missing optimisation of the kind this branch has been
landing; each needs either a redesign (hash table, relocation dispatch) or is
irreducible (copy volume, extraction order). That is the honest read on the
1.33x.

## Update — 2026-07-26 (round 135): the gc mark's atomics — a win, and a locality idea that was not

The gc mark is the largest single block in a debug Rust link (~4.8 ms, ~15%),
and it is bound by memory rather than cores: ~40k nodes and ~800k edges, each
edge an unconditional `fetch_or` on a shared live bitmap. Every one of those
took a cache line **exclusive** across twelve workers — including the majority
that found the bit already set.

Bits are only ever set, never cleared, so a relaxed load is conclusive when it
sees the bit. Loading first leaves the line shared and only falls through to
the RMW when the bit is genuinely absent:

| workload | paired median |
|---|---:|
| w8 (mold self-link, --gc-sections) | **0.938**, **0.948** on a repeat |
| w7 (300 C++ TUs, --gc-sections) | 0.997 |
| w6 (no gc) | 1.003 |
| W10 (debug Rust) | 1.008 |

The win scales with edge count and worker contention, which is why the large
gc link moves and the small one does not.

### The idea that failed: sorting the frontier

The same batches touch `per_file[f]`, `targets[f]` and the live bitmap for
whatever files their nodes happen to live in. Sorting each batch by file
clusters all three, and the closure is order-independent so it is free to do.

It is not free to do:

| | run 1 | run 2 |
|---|---:|---:|
| w7 | 0.949 | 1.024 |
| w8 | 0.990 | 0.998 |
| W10 | — | 1.037 |

Sorting ~40k seed nodes and re-sorting every spawned batch costs more than the
locality returns. Reverted.

### What cachegrind says is left there

Simulated on the mold gc link: `bald_gc::is_pinned` is 0.4% of instructions
but **1.7% of all last-level read misses** — 89,279 of them, a 16% miss rate
on its reads, because it dereferences a section name out of each object's
shstrtab. It is already byte-dispatched to fail fast; the misses are the
pointer chase itself, not the comparisons. Worth knowing, but at 0.4% of
instructions the ceiling is small.

The larger miss population is in `bald-input` (19.5% of LL read misses), and
that is object parsing touching mmap'd file pages for the first time —
inherent to reading the inputs at all.

## Update — 2026-07-26 (round 134): the new corpora audit the constant that motivated them

The mid-size corpora were added so the pool-width regime could be re-measured.
Re-measuring it on a **quiet box** (load 0.20-0.66, against 2.9-6.7 for
everything in rounds 130-132) partly falsifies the data the constant was
fitted to.

| workload | inputs | bytes | best width (quiet) |
|---|---:|---:|---|
| musl-static | 3 args / 1345 files | ~4 MB, archive | **4** |
| mid61 | 61 | 92 KB | 3-6 |
| mid201 | 201 | 300 KB | **4-6** |
| w5 (C++ -g) | 301 | 2.2 MB | **12** |
| w1 | 2001 | 4 MB | 8-12 |

Two corrections fall out:

**musl's optimum is 4, not 6.** Round 133 measured 6 and used it to argue that
argument count mis-sizes musl. On 21 samples per width with the box quiet, 4
wins on both min (2.172) and median (4.618) — the shipped rule is right there,
and round 133's complaint about it was noise.

**mid201's optimum is 4-6, not 12.** That is the measurement that produced
`INPUTS_PER_THREAD = 16` in round 132, and it does not survive a quiet box:
t12 is now the *worst* width by median (5.104 against 4.253 at t4). The rule
therefore over-provisions a 201-input link by about 20%.

Note what this does and does not invalidate. Round 132's change replaced a
cliff at 24 inputs with a smooth rule; mid201 got the full pool **before and
after**, so the change is still a net improvement — it fixed mid61 (t4 2.870
against t12 3.418, confirmed quiet) and left mid201 where it already was. The
20% miss is pre-existing, not introduced.

### The discriminator, finally visible

mid201 and w5 have nearly the same input count (201 vs 301) and opposite
optima (4-6 vs 12). What separates them is bytes per input — 1.5 KB against
7 KB — i.e. **work**, not count. And bytes alone cannot decide either, because
musl's 4 MB is mostly archive members that are summary-scanned and never
parsed, so it behaves like a small link.

So: work per input decides, archives break byte-counting, and neither is
knowable from the command line. This is the third distinct attempt to find a
cheap pre-expand proxy and the third to fail on a different workload. The
conclusion stands from round 133 and is now better evidenced: **size the pool
after `expand_inputs`**, where file count, byte total and archive membership
are all known, using `ThreadPool::install` for the phases that follow. No
further constant is worth fitting before that.

## Update — 2026-07-26 (round 133): the pool-width constant has no right value — stopping here deliberately

Round 132 set the width at one worker per sixteen input arguments, floored at
four. Probing the floor shows the floor is wrong too, and — more usefully —
that no cheap function of the arguments can be right:

| corpus | 1 thr | 2 | 3 | 4 | 6 | best |
|---|---:|---:|---:|---:|---:|---|
| 9 objects | 1.358 | **1.238** | 1.280 | 1.378 | 1.465 | 2 |
| 61 objects | 1.747 | **1.561** | 1.616 | 2.200 | 3.256 | 2 |
| musl-static (3 args) | 4.970 | 3.928 | 4.321 | 4.305 | **3.553** | 6 |

**musl wants more threads than a 61-object link while having 3 arguments to
its 61.** It expands to 1345 files, and argument count cannot express that.
Bytes cannot either: 300 C++ TUs at 2.2 MB want 12, musl at ~4 MB wants 6, and
61 objects at 92 KB want 2. The quantity that decides is parallelisable work,
which depends on what is inside the inputs — symbol counts, debug sections,
archive membership — none of which is known when the pool is built.

Where the shipped rule lands against the measured optimum: correct on 201
objects, 300 C++ TUs and musl's own argument-count bucket; 3% off on 2000
objects; ~10% off on 9 objects; ~30% off on 61. Every one of those is a large
improvement on the previous behaviour of "always the machine width", which was
57% off on the 9-object link.

### Why this stops here

A third constant fitted to these six points would be fitting noise: the same
61-object corpus measured 3.088 ms at 4 threads in one session and 2.200 ms in
the next, and round 132 already burned a refinement on a corpus whose links
were failing. The rule as it stands is monotonic, defensible from measurements
on valid links, and never worse than the old behaviour.

The principled fix is structural, not a better constant: **size the pool after
`expand_inputs`, when the real file count and byte total are known**, instead
of guessing from the command line. That needs the phases after expand to run
inside an explicitly-sized pool (`ThreadPool::install`) rather than rayon's
global one, since a global pool cannot be resized once built — a real
refactor, and the right next move for anyone continuing here.

## Update — 2026-07-26 (round 132): benchmarking a link that fails — the corpus that invalidated its own result

Round 130's pool sizing gave up past 24 inputs, so a 61-object link at 92 KB
still got the full pool. Closing that gap needed a mid-size workload, and the
one reached for first was **invalid**.

Slicing a prefix off the 2000-object corpus does not link. That corpus is a
call chain — `step0` calls `step1` calls `step2` — so `s0..s58` reference
`step59`, which is not there. Every "8 / 24 / 60 object" timing taken on it
was of a link that **failed during resolve and never reached layout or
write**, and those runs happily reported a clean-looking, monotonic result:
4 threads best at every size. A refinement was built on it and measured a
19% win before the failure surfaced — the exit code was never checked,
because the harness that always checks it (round 94: *every output is
executed*) was not being used for a corpus invented on the spot.

### What valid links say

Rebuilt as real corpora — each links clean and runs, returning its expected
exit code — with the thread count forced on one binary:

| corpus | 4 thr | 6 | 8 | 12 | best |
|---|---:|---:|---:|---:|---|
| 9 objects | **2.054** | 2.502 | 3.128 | 3.219 | 4 |
| 61 objects | **3.088** | 3.290 | 3.329 | 3.403 | 4 |
| 201 objects | 3.785 | 4.127 | 3.976 | **3.247** | 12 |

The turn is between 61 and 201 inputs — not "4 always wins", which is what
the broken corpus claimed. Width is now one worker per sixteen inputs,
floored at 4, capped at the machine, and it picks the measured-best width at
every point available (9, 61, 201 objects, musl-static, 300 C++ TUs, 2000
objects) except the last, where it is 3% off.

### Ledger

The rule that caught this is the oldest one in this file and it was applied to
the benchmark corpus but not to a synthetic one: **execute the output, check
the exit code — including for workloads invented mid-investigation.** A failed
link is fast and its timings look plausible; nothing about the numbers said
they were fiction.

Second-order note on the A/B that followed: with the fix in place, the
paired comparison reported 0.854 on the 201-object corpus and 1.082 on the
2000-object one, both of which pick the *same* width under both binaries and
must be identical. That is a +-15% noise band on this box today, and it is why
the claim above rests on the forced-thread-count sweep — one binary, one
corpus, only the pool width changing — rather than on the A/B.

## Update — 2026-07-26 (round 131): what rounds 127-130 did to the small-link path

The four small-link rounds, measured end to end. musl-static cold link,
min of 15:

| | round 126 | now |
|---|---:|---:|
| **total** | 4.65 ms | **3.49 ms** (-25%) |

That matches what the individual paired A/Bs predicted (0.971 x 0.819 ~ 0.80),
which is the check worth doing: increments that do not compose usually mean one
of them was noise.

Phase by phase, and where the time went:

| phase | before | now | |
|---|---:|---:|---|
| startup | 1.279 | **0.581** | pool sized to the link (round 130) |
| expand | ~1.0 | **0.587** | archive members parsed in parallel (129) |
| extract | 0.42 | 0.364 | |
| write | 0.23 | 0.194 | |
| layout | 0.52 | 0.146 | |
| resolve | 0.17 | 0.115 | |

The null-link path, separately, went 0.819 -> 0.178 ms (round 127).

### On the standings number, with a caveat

This run put musl at bald 3.49 against wild 8.70 — **2.49x** — where round 126
measured 1.23x on a quiet box. Most of that swing is not bald: the load average
was 2.90 here against 0.28 there, and wild's own min moved 5.71 -> 8.70 while
bald's moved 4.65 -> 3.49. Interleaving cancels drift between linkers, but it
does not make a linker that spawns more threads immune to a busy machine.

So the honest claim is the one bald controls: **its own musl minimum improved
25%**, by increments each verified independently. Whether that reads as 1.6x or
2.5x against wild depends on the machine, and both numbers are recorded rather
than the flattering one.

### Where the small link stands now

`startup` (0.581 ms) and `expand` (0.587 ms) are now the top two of a 2.11 ms
sum, and both are close to their floor: startup is ~0.23 ms of argv/parse/hash
plus a pool build that is ~0.25 ms fixed inside rayon, and expand is the
archive's serial boundary chain plus parallel member work. Further gains here
need a cheaper pool primitive than `build_global`, not better use of it.

## Update — 2026-07-26 (round 130): twelve threads is the wrong answer for a small link

Round 127 found the pool costs ~0.25 ms plus ~25 us per thread and stopped
there. The obvious follow-up question — *is a full-width pool even worth it?* —
had not been asked. Sweeping the thread count on cold links:

| workload | 4 threads | 8 | 12 |
|---|---:|---:|---:|
| musl-static (3 inputs) | **2.281** | 2.392 | 2.644 |
| 300 C++ TUs (301 inputs) | 7.309 | 6.274 | **6.249** |
| 2000 objects (2001 inputs) | 9.954 | **8.436** | 8.688 |

**musl is 14% faster with a third of the pool.** The build cost explains only
~0.2 ms of the 0.36 ms gap; the rest is per-region wake-up and stealing
overhead on phases that are individually tenths of a millisecond. The
many-input links want every core, as expected.

### Sizing it without over-fitting

Argument count alone would mis-handle `--whole-archive` of one big library, so
the estimate is **bytes**: stat the direct paths, charge a nominal 2 MB per
`-l` rather than resolving it (resolving means the library-search probes
`expand_inputs` is about to run anyway), and give up past 24 inputs — beyond
that the link is not small and the stats would not pay for themselves. The
estimate errs upward, so a mis-priced `-l` grants *more* threads, never fewer.
An explicit `--threads` or `RAYON_NUM_THREADS` always wins.

musl paired median **0.819** (min 4.001 -> 2.963). The large links are
untouched by construction, and verified rather than assumed: w5 resolve
x11.39 -> x11.41, w6 x10.16 -> x10.59 — still the full pool. Byte-identical
on all seven workloads, tests green.

### Ledger

This is the fourth finding in a row from the same neglected millisecond
(rounds 127-130), and each came from asking a question one level below the
last: *what is in startup* -> *the pool* -> *is the pool needed on this path*
-> *is it the right size*. The measurement that started it was free — the
phase table had been printing `startup x0.02 cpus` all session.

Small links are also where bald's competitive margin is thinnest: the round
126 standings put it 1.23x ahead of wild on musl, the narrowest of the six
workloads. This round is worth more there than anything done to the large-link
path.

## Update — 2026-07-26 (round 129): the archive walk, shortened instead of sped up

Round 128 failed to make the serial archive-header loop cheaper. This round
takes the work off it instead.

The chain is only needed for **boundaries**: each member's size field gives
the next member's offset. Everything else the loop was doing — long-name table
lookups, building the "<archive>(<member>)" display name, and for thin
archives an open plus mmap of the member's own file — depends on nothing but
the member itself.

So pass one walks the chain reading only the size field, recording where each
member starts, and pass two does the per-member work in parallel. Below 64
members it stays serial; a thin archive drops to 8, because each of its
members costs an open and an mmap.

| musl, n=21 interleaved | before | after |
|---|---:|---:|
| `expand` min | 0.574 | **0.522** |
| `expand` paired median | | **0.920** |
| whole link paired median | | **0.971** |
| callgrind Ir | 5,706,515 | **5,673,128** (-0.5%) |

Ir is flat on w1/w5/w6/w8 — none of them are archive-bound — and minor faults
moved 803 -> 823. Byte-identical on all seven workloads, tests green including
the thin-archive and armap paths.

### Two rounds, one loop, opposite outcomes

Round 128 attacked the same 0.4 ms by making its 1342 allocations cheaper, and
lost to glibc's tcache: fewer, larger operations beat many small ones only
when the small ones are actually expensive, and free-list pops are not. Round
129 attacked it by moving the same work to other cores, and won.

The distinction worth keeping: **when a serial region is the critical path,
ask what has to be serial before asking what is slow.** Here the answer was
"the size field, and nothing else" — about fifteen instructions per member out
of three hundred. The other 95% never needed to be there.

## Update — 2026-07-26 (round 128): batching 1342 mallocs into one buffer — rejected, and the sub-measurement that lied

Round 127 left `expand` on the musl link at **x3.20 cpus**, and the reason is
structural: archive member headers are a chain (each member's size gives the
next offset), so the walk cannot be parallelised. With one archive supplying
1342 of the link's inputs, that walk is the critical path.

Instrumenting it: **0.33-0.44 ms for 1342 members — ~300 ns each** to parse a
60-byte header. The culprit looked obvious: `join_member_name` builds
"<archive>(<member>)" with a `String::with_capacity` + four pushes +
`String::leak` **per member**, so a 1342-member archive does 1342 mallocs and
1342 leaks inside a serial loop.

Batching them into one buffer (append all names, record spans, leak once,
slice each member out afterwards) measured the walk at **0.195-0.23 ms — 45%
faster**, byte-identical on all seven workloads, tests green.

It is still a regression, and three instruments say so:

| instrument | verdict |
|---|---|
| callgrind Ir (musl) | 5,702,736 -> 5,726,824 (**+0.4%**) |
| minor faults (musl) | 800 -> 828 |
| `expand` phase, n=21 interleaved | min 1.071 -> 1.165, **paired median 1.030** |

The whole-link A/B could not see it either way — W1, which contains no
archives at all and cannot be affected, swung 1.022-1.050 in the same run,
which is the noise floor.

### Why batching lost

glibc's tcache makes repeated small same-size allocations very cheap — near
free-list pops. Against that, the batched version added a spans vector (1342
entries), a second pass over every member to install the slices, and
reallocation of a growing 40 KB buffer. It trades cheap operations for fewer
but larger ones and loses.

### The lesson is about the measurement, not the allocator

The one signal that favoured the change was a timer *inside the region I was
optimising*, and it was the only one that was wrong. A sub-measurement can
improve while the phase containing it gets worse — work moves, allocator state
changes, later passes pay for earlier savings. **A timer inside the thing you
are changing is the least trustworthy instrument available, precisely because
it cannot see what your change did to everything else.** Round 123 said phase
minima cannot size an effect below ~10%; this says a sub-phase timer cannot
adjudicate one at all.

Reverted. The x3.20 utilisation on musl's `expand` stands as a real,
unresolved limit: the header chain is inherently serial, and the fix would
have to be reading member offsets from the archive symbol index instead of
walking the chain — a different change, not a faster loop.

## Update — 2026-07-26 (round 127): startup was never profiled — and it is a third of a small link

Every phase profile this session started at `expand`. `startup` sat there the
whole time at **x0.02 cpus**, entirely serial, and nobody had asked what was
in it. On a quiet box:

| workload | total | startup | share |
|---|---:|---:|---:|
| musl static | 3.779 ms | **1.279 ms** | **34%** |
| W1 (2000 objects) | 6.661 ms | 0.973 ms | 15% |
| W5 (300 C++ -g) | 5.080 ms | 0.747 ms | 15% |
| W10 (debug Rust) | 31.7 ms | 1.067 ms | 3% |

Breaking it down: argv + parse + args hash 0.232 ms, fork 0.11 ms, and
**`pool::install` 0.77 ms** — building the rayon worker pool. It scales as
~0.25 ms fixed plus ~25 us per thread (measured at 1, 4, 12 and 24 threads).

### The null link was paying for twelve workers to do nothing

| musl null link | pool build | check itself |
|---|---:|---:|
| 12 threads | 0.594 ms | **0.074 ms** |
| 1 thread | 0.294 ms | 0.074 ms |

An unchanged small project spent ~85% of its relink spawning workers it never
used — `null-link` runs at **x0.07 cpus**.

But the cutoff has to be careful, because the same is not true at scale:

| W1 null link | pool build | check itself |
|---|---:|---:|
| 12 threads | 0.876 ms | **0.670 ms** |
| 1 thread | 0.541 ms | 2.336 ms |

At 2000 inputs the check's own stat sweep is 3.5x faster parallel, so the pool
pays for itself several times over.

### Fix

Below 48 inputs the pool waits until the fast path has declined. The cutoff
sits deliberately under `cache::fast_relink`'s existing threshold of 64 files,
below which that check is *already* serial — so the deferred window cannot
trigger rayon's lazy global pool, which would size itself to the logical CPU
count and silently turn our later `build_global` into a no-op. That
pre-existing threshold is what makes the change safe; without it this would
need plumbing.

**musl null link 0.819 -> 0.178 ms (4.6x).** Cold links unchanged, verified by
phase utilisation rather than assumed: resolve x11.23 -> x11.33, write x9.91
-> x10.65, i.e. still a 12-thread pool and not a 24-thread lazy one.

### Ledger

The lesson is about where profiles start, not about thread pools. Every
breakdown this session began at the first phase mark, and the serial millisecond
before it was invisible for twelve rounds — while being **a third of the musl
link**, a workload where bald's lead over wild is only 1.23x. Profile from
process entry, not from the first thing you instrumented.

## Update — 2026-07-26 (round 126): full standings on a quiet box — where bald wins and where it does not

The box went quiet for the first time this session (load average 0.28 against
the 2.8-11 everything else was measured under). Full corpus, interleaved,
n=15, every output executed:

| workload | bald | wild | mold | vs wild |
|---|---:|---:|---:|---|
| musl static (1342-member archive) | **4.65** | 5.71 | 5.67 | **bald 1.23x faster** |
| W1 (2000 objects) | **8.40** | 14.61 | 15.45 | **bald 1.74x faster** |
| W5 (300 C++ -g) | **7.97** | 14.12 | 18.48 | **bald 1.77x faster** |
| W6 (mold self-link) | 25.46 | **21.57** | 49.40 | bald 1.18x slower |
| W8 (mold self-link, --gc-sections) | 27.38 | **22.04** | 53.54 | bald 1.24x slower |
| W10 (debug Rust) | 33.34 | **24.35** | 45.94 | bald 1.37x slower |

(minima, ms. bald beats mold on every row, by 1.2-2.3x.)

### The pattern is consistent, and it is a design signature

bald wins **many-small-input** links outright — 2000 objects, 300 C++ TUs, a
1342-member archive — by 1.2-1.8x. It loses **large monolithic** links —
mold's own self-link and a debug Rust binary — by 1.18-1.37x.

That is what bald's design predicts. Zero-copy mmap, per-file parallel parse,
and the fork-early-exit teardown all scale with input *count*, and the fixed
per-link overhead they avoid is a big share of a small link. On a link
dominated by a few huge inputs with hundreds of megabytes of debug info, none
of those advantages are load-bearing, and what matters instead is the per-byte
cost of copying and relocating — which is where rounds 122-125 found bald
spending 16.9% in `apply_relocations` and most of its remaining memcpy.

### Session ledger

| | W10 vs wild |
|---|---:|
| round 114 (after harness correction) | 1.56x |
| after rounds 115-116 | 1.45x |
| after rounds 117-123, quiet box | **1.37x** |

Instructions over the same span: 779.5M -> 728.0M (**-6.6%**).

The gap that remains on the large-link workloads is not a list of missing
micro-optimisations — rounds 124-125 accounted for the top items and found
`apply_relocations` at ~51 Ir/relocation and the remaining memcpy to be the
section copy itself. Closing it needs a structural answer to per-byte cost on
huge-debug-info links, not another 1%.

## Update — 2026-07-26 (round 125): the two unattributed blocks, identified — and both are real work

Round 124 flagged 40.5M Ir (5.5%) of memcpy/memset that `--separate-callers`
could not name, and proposed instrumentation. Neither instrumentation nor
deeper separation was needed — the raw callgrind file records caller->callee
edges *and* the source file of inlined bodies. Parsing it directly:

| | Ir | calls | Ir/call | source |
|---|---:|---:|---:|---|
| memcpy | 22.27M | 21,535 | 1,034 | **`crates/bald-output/src/lib.rs`** |
| memset | 29.34M | 35,126 | 835 | `core::ptr::write_bytes` (arena fills) |
| memset | 9.67M | 3,276 | 2,952 | `bucket_by_shard` (named, deliberate) |
| memcpy | 2.50M | 121,391 | 21 | `bald_output::write::{{closure}}` |

`--separate-callers=8` still bottomed out in rayon plumbing because these
closures are inlined with no symbol of their own; the *file* attribution was
available the whole time and answers it in one pass. Worth knowing for next
time: **when caller separation bottoms out, parse the raw file for `fl=`, not
deeper `--separate-callers`.**

### Both are work, not waste

The 22.27M memcpy is `copy_bytes`'s large path in the write phase — 21,535
calls averaging ~1.4 KB, which is the linker copying input section bytes to
the output. That is the job. It cannot be removed, only made to copy fewer
bytes, and the byte count is set by the input.

The memset is arena fills, and the biggest named one is `bucket_by_shard` —
kept deliberately in round 118 because it pre-faults a scatter destination and
removing it cost 4.8%.

One hypothesis was tested and killed on the way: the per-shard `MergeFrag`
fill was assumed to be the anonymous memset. Converting it to virgin pages
left memset **unchanged at 29,507,188 vs 29,507,216 Ir** — `arena_slice` with
an all-zero fill of a 16-byte type is inlined by LLVM, never a memset call.
Reverted (round 118 already showed the fill is worth keeping anyway).

### Where that leaves the link

With memcpy and memset both accounted for as real work, the only large
reducible item left is `apply_relocations` at **16.9%** — and that is ~51
instructions per relocation over 1.69M relocations with no dominant line, so
it is a series of ~1% wins needing an instrument that can see 1%. On this box
that means Ir, not wall clock. [Retracted in round 222 — the instrument was
not the blocker; the remaining checks are load-bearing or already optimal.]

## Update — 2026-07-26 (round 124): standings after the packing work, and where the remaining Ir sits

W10 (debug Rust, direct exec, interleaved, n=15) with load average 6.27:

| linker | min | |
|---|---:|---|
| wild | 25.10 | |
| **bald** | **34.84** | **1.39x behind** |
| mold | 49.45 | |

Trend across this session's measurement points — same-run ratios, which is the
only fair comparison since wild's own min drifted 23.77 -> 25.10 as the box
got busier:

| | bald vs wild on W10 |
|---|---:|
| round 114 (harness corrected) | 1.56x |
| after rounds 115-116 | 1.45x |
| after rounds 117-123 | **1.39x** |

Total instructions over the same span: **779.5M -> 728.0M (-6.6%)**.

### What is left, and what is opaque

| item | Ir | share |
|---|---:|---:|
| `apply_relocations` (incl. inlined `map_offset`) | 123.4M | **16.9%** |
| memcpy, anonymous rayon frames | 24.2M | 3.3% |
| memset, anonymous rayon frames | 16.3M | 2.2% |
| memset, `bucket_by_shard` | 9.67M | 1.3% |
| `scan_file` | 21.5M | 3.0% |

`bucket_by_shard`'s memset is deliberate — round 118 kept it because it
pre-faults a scatter destination, and removing it cost 4.8%.

`apply_relocations` is the obvious target at 16.9%, but it is already ~51
instructions per relocation across 1.69M relocations with no dominant line:
the per-relocation checks are 3-6 Ir each, so it is a series of ~1% wins
rather than a structural one. Worth doing, but only with an instrument that
can see 1% — Ir can, this box's wall clock cannot.

> **Retracted in round 222.** The instrument was never the blocker, and the
> wins are not sitting there uncollected. Every per-relocation check in that
> loop is either load-bearing by a design decision recorded in another crate
> or already at its measured optimum. See round 222.

The two anonymous entries (40.5M Ir combined, 5.5%) resisted attribution:
`--separate-callers=3` bottoms out in `bridge_producer_consumer::helper`
because the bald closures are inlined into rayon's plumbing, so deeper caller
separation will not name them either. Attributing them needs a different
approach — a build with `#[inline(never)]` on candidate closures, or
counters on the suspect allocation sites — not more callgrind depth. That is
the most promising unexplored block left in the link.

## Update — 2026-07-26 (round 123): the rest of the copying, and a noise calibration worth more than the increment

With `Sym` and `Rela` packed, the leftover misaligned copies were named by
type: **`Shdr` 572 copies / 4.73 MB**, `Ehdr` 572 / 0.04 MB, `u32` 184 / ~0.
One per object whose archive member landed on an odd-of-8 offset. Packing
those two finishes the job:

| | Ir | minor faults |
|---|---:|---:|
| Sym/Rela packed | 731.7M | 39,467 |
| + Shdr/Ehdr | **728.0M** (-0.5%) | **38,407** (-2.7%) |

Wall clock cannot see it. Five interleaved A/Bs straddle 1.000 in both
directions — debug Rust 0.992 then 1.000, w5 0.966, w6 1.024, w1 1.005 —
so this landed on the two deterministic instruments agreeing, and the honest
summary is "strictly less work, no measurable time". Cumulative for rounds
117-123: **779.5M -> 728.0M Ir (-6.6%)**.

### The accident worth more than the result

Mid-round a build failed *after* the binary was copied, so a stale binary was
benchmarked against itself without either side knowing. Nine interleaved runs
of **two byte-identical binaries** reported:

| phase | apparent ratio |
|---|---:|
| resolve | 0.892 |
| extract | 0.915 |
| expand | 0.921 |
| write | 0.972 |
| layout | 1.039 |

Up to **11% apparent difference from nothing at all** — and it looks exactly
like a real result, complete with a plausible story (copies removed help the
input phases, hot loops pay elsewhere).

That is the same shape as the phase table published in round 122 to explain
where the packing win came from. The direction there is corroborated by Ir and
fault counts, and `extract` at 0.766 is larger than this noise band, but the
`resolve` 1.040 and `write` 1.058 figures quoted in that round are **inside**
it and should not have been reported as measurements. Round 122's conclusion
stands on Ir, faults and four workloads' wall minima; its per-phase attribution
of the cost does not.

Two rules out of it, both now in force:
- **`cmp` the binary against the baseline before benchmarking it.** A failed
  build leaves the previous one in place and every downstream number is fiction.
- **Phase minima are not an instrument below ~10% on this box.** Use them to
  locate work, not to size it. Ir, fault counts, and full-link paired A/Bs are
  what size it.

## Update — 2026-07-26 (round 122): 34 MB per link of copying, caused by `ar`'s 2-byte member alignment

Chasing `memcpy` (58.1M Ir, 7.7%) started with a wrong guess and ended with
the best instruction win of the session.

The guess was `copy_bytes`, which has a hand-rolled word loop below a 256-byte
cutoff. A histogram killed it immediately: **171,314 calls, 43.1 MB, and 91.9%
of them under 256 bytes** — only 13,801 calls reach memcpy at all, nowhere
near 58.1M Ir. Cheap to check, and it stopped an afternoon of tuning a cutoff
that was already right.

`--separate-callers=3` found the real source: `ObjectFile::parse_impl`
(23.4M Ir) and `aligned_slice` (3.8M). Instrumenting the cast:

    aligned_slice: 16,895 aligned, 29,968 copied (63.9%), 34.05 MB copied

**`ar` aligns archive members to even offsets.** ELF tables inside a member
inherit that 2-byte alignment, `bytemuck::try_cast_slice::<Sym>` rejects
anything under 8, and every rejected table is copied into an aligned arena
buffer. A linker whose entire input path is zero-copy was copying 34 MB per
link because of a 1970s archive format detail. (musl: 88.1% of casts copied.)

`Sym` and `Rela` are `repr(C)`, u64-containing, padding-free. The *only*
thing forcing the copy is their alignment of 8. `repr(C, packed)` sets it to
1 and the cast always succeeds:

| | before | after |
|---|---:|---:|
| casts copied | 29,968 (63.9%) | **1,328 (2.8%)** |
| bytes copied | 34.05 MB | **4.77 MB** |
| total Ir | 756.0M | **731.7M** (-3.2%) |
| minor faults | 46,729 | **39,500** (-15%) |

### The trade, stated honestly

Unaligned access is not free everywhere, and the phase split shows exactly
where it lands:

| phase | ratio |
|---|---:|
| extract | **0.766** |
| expand | 0.954 |
| layout | 1.028 |
| resolve | 1.040 |
| write | 1.058 |

The copies were in `extract`, so `extract` wins big; `resolve` and `write`
pay 4-6% for unaligned field access in their hot loops. Summed phase minima
come to only -0.5%, while the full-link A/B reads better than that — W10 min
0.902 / paired 0.972, w6 0.984, musl 0.996 min / 0.974 paired, w5 0.968 min.
Every workload's min improves, so it lands, but this is a 1-3% change and not
the 3.2% the instruction count alone would suggest.

Only x86-64 and aarch64 ever run this code (the riscv64 support is a *target*,
not a host), and both take unaligned loads cheaply. The one hazard packing
introduces — taking a reference to a field — is a compile error (E0793), not
a silent bug, and there was exactly one such site in the tree.

### Ledger

Third instrument to disagree with the other two this session, and the pattern
is now clear enough to state: **Ir counts work removed, faults count memory
touched, and wall counts what the machine actually does with both.** Rounds
117, 118 and 122 each had two of the three agree and one dissent, and the
dissenter was right about something the others could not see. Read all three.

## Update — 2026-07-26 (round 121): round 120's own proposal, built and rejected — the barrier costs more than the balance

Round 120 ended by proposing a two-phase expansion: parse archive headers in
parallel, then scan every archive's members as one flat work list, "balanced
by construction for any distribution". It was built. It is a regression, and
the reasoning that produced it was wrong in a way worth writing down.

| W10, interleaved n=9 | nested (shipped) | flat |
|---|---:|---:|
| `expand` min | 2.960 | 4.296 |
| `expand` median | 4.258 | 9.746 |
| whole-link min | 45.73 | 50.34 |

Other workloads moved the other way — musl 0.896, W6 0.998, W1 0.973 — which
is exactly what the balance argument predicted. The balance argument was just
not the dominant term.

### What the proposal missed

Splitting expansion into "enumerate everything, then scan everything"
introduces a **barrier**, and phase 1 is not cheap: on a debug Rust link ~300
of the 321 inputs are plain objects, which phase 1 fully parses. So the link
now parses 300 objects, waits for all of them, and only then starts scanning
1663 archive members. The nested version has no barrier at all — one input's
members are scanned while another input is still being mmap'd and parsed, and
rayon overlaps the whole lot.

Perfect balance within a phase is worth less than never idling between
phases. That is the same lesson as round 119 from the opposite side: there,
moving parallel work into a "short arm" gained almost nothing because the
pool was shared; here, splitting work into two perfectly-balanced phases lost
because the split itself serialised the boundary.

### A correction to round 120's premise

The straggler measurement stands — one rlib really is 18.1% of the expansion,
and the member counts are what they are. But the **x7.07 cpus** that motivated
the whole investigation does not reproduce. The same shipped binary measured
x8.08 during the round-120 sweep and **x9.97** here, with `expand` itself
ranging 2.28-3.20 ms across sessions. That figure was taken during a single
loaded-box sample and was read as a structural property when it was partly
load.

So the phase is less under-utilised than round 120 claimed, the fix it
proposed makes things worse, and the chunk-size constant it rejected remains
the right call. Nothing to carry forward here except the negative result —
which is the point of writing it down.

## Update — 2026-07-26 (round 120): expand's straggler found and measured — but no constant fixes it

Applying the round-119 rule (find a genuinely serial block, or do less work)
pointed at `expand`, the least-utilised phase at **x7.07 cpus of 12** and the
one part of the link never examined this session.

The work distribution explains the number exactly:

    expand: 321 inputs -> 1663 raw; largest 301 (18.1%)
            libcompiler_builtins-...rlib; top4 54.2%

One input is 18.1% of the expansion work. No outer parallelism can finish
faster than its largest single item, which caps speedup at 1/0.181 = 5.5x —
and x7.07 is what that looks like with the rest overlapping.

Archive members already fan out (`into_par_iter().with_min_len(32)`), so the
chunk size is the lever. Sweeping it:

| workload | 32 | 16 | 8 | 4 | 1 |
|---|---:|---:|---:|---:|---:|
| W10 debug Rust | 3.204 | 3.018 | **2.482** | 2.677 | 2.566 |
| musl (one 1342-member archive) | **0.591** | 0.615 | 0.618 | 0.624 | |
| W6 mold self-link | **4.407** | 4.696 | 4.707 | 4.782 | |

At `min_len=8` W10's expand runs at **x11.01 cpus** against x8.08 at 32 — the
balance is reachable. But the preference inverts across workloads, monotonically
in both directions, so it is not noise: W10 wants 8, musl and W6 want 32.
Shipping 8 would buy W10 0.72 ms and cost W6 0.30 ms.

Nothing was landed. The obvious explanations do not survive the data — musl
has 3 inputs and one huge archive and wants *coarse* chunks; W10 has 321
inputs and wants *fine* ones, which is the opposite of "less outer
parallelism needs finer inner splitting". Without a mechanism that predicts
the direction, picking 8 is fitting a constant to one workload.

### The fix this actually calls for

The chunk size is a proxy for the real problem: **parallelism is nested
per-input, so balance depends on how the work happens to be distributed
across input arguments.** A two-phase expansion would not need the constant
at all — parse archive headers in parallel (cheap, header-only), then fan out
member scanning over *all* members of *all* archives as one flat work list,
reassembling groups in argument order afterwards. That is balanced by
construction for any distribution, and W10's x11.01 at min_len=8 is evidence
the ceiling is worth reaching.

Estimated at ~0.7 ms on W10 with no regression elsewhere, against roughly 80
lines of restructuring in `expand_inputs`/`expand_path`. Left for a session
with room to verify it properly rather than started and half-finished.

## Update — 2026-07-26 (round 119): rejected — the arm-balance model does not apply to arms that are themselves parallel

Layout's join has looked lopsided since round 116: `bin_finish` 0.82 ms
against `scan_pre` 2.72 ms, with the whole phase at x8.2-8.6 cpus of 12. The
obvious move is to fill the short arm — and `.eh_frame` collection (0.64 ms,
sitting *after* the join in `layout.shape`) is a perfect candidate. It reads
only each placement's `out_sec`, and the serial tail never writes that field:
`bin_finish` contains no reference to `out_sec` at all, which is the same
invariant the `scan_pre` arm already documents and relies on.

Implemented as a nested join, it worked exactly as designed and was not worth
keeping:

| mark (W10, min of 5) | before | after |
|---|---:|---:|
| `shape.eh_collect` | 0.638 | **0.004** |
| `layout.shape` | 3.168 | 2.699 |
| `layout.bin_finish` | 0.543 | **0.924** |
| `layout.bin` | 2.802 | 3.155 |
| net | | **-0.116 ms** |

The collection did vanish from `shape`. It reappeared as +0.38 ms on
`bin_finish`.

### Why — and what the model was getting wrong

The two-arm model came from round 110 and has been re-derived after every
increment since: *only the longer arm matters, so move work into the shorter
one*. That is true when the arms are **serial** — one core each, and the
short arm genuinely idles.

These arms are not serial. `bin_finish`, `scan_pre` and `eh_collect` are all
internally rayon-parallel and draw from the same 12-worker pool. There is no
idle *arm*; there is only idle *pool capacity*, and the arms were already
competing for it. Moving a parallel task earlier does not fill a hole — it
redistributes the same work over the same workers, and the task it now runs
beside gets fewer of them. 18% of the theoretical 0.64 ms prize survived,
which is what redistribution rather than gap-filling looks like.

So the rule needs a qualifier, and it is the one that decides whether an
increment like this is worth attempting at all:

- **serial arms** — arm balance holds; move work into the short arm.
- **parallel arms sharing a pool** — arm balance says nothing. What matters
  is total CPU work, and the only wins are doing less of it or raising
  utilisation, not moving it between phases.

Layout at x8.2-8.6 of 12 still has real idle capacity. But that headroom is
not reachable by shuffling already-parallel work across the join; it needs
either a serial block that can be parallelised (rounds 115-116, which is why
those worked) or less work overall (rounds 117-118).

Reverted: the unsafe placement views, the newly public `has_eh_frame`, and a
parameter threaded through two crates are not worth 0.116 ms that this box
cannot even measure.

## Update — 2026-07-26 (round 118): the memset was doing a second job — a 20.75M Ir win that was 4.8% slower

Round 117 left `memset` at 39.2M Ir (5.1%) with the source unidentified.
`--separate-callers=3` found it: `arena_slice(len, ZERO)` calls whose
destination is completely overwritten immediately afterwards. The fill is
redundant by inspection, and the arena bump-allocates freshly mapped pages
that are already zero — `arena_slice_zeroed` gets identical bytes for free.
(The invariant is deliberate: `shrink_last` re-zeroes any dirtied tail it
returns to the arena.)

Converting every such site removed **20.75M Ir (-2.7%)**, took total Ir to
745.1M, and produced output byte-identical on all seven workloads including a
warm relink into a reused inode.

It was also **4.8% slower on W10**, reproducibly — 1.027 and then 1.048 on
two independent 25-pair A/Bs.

### What the memset was actually for

It was not only zeroing the destination. It was **faulting it in, in one
sequential streaming pass**. Remove it and the first touch moves into the
consumer — and the two biggest consumers here are counting-sort scatters,
which touch the destination in shard order. The faults then arrive randomly:

| | minor faults |
|---|---:|
| before | 46,801 |
| all sites converted | 52,207 (**+12%**) |
| converted only where the fill is sequential | 46,576 |

### The rule this gives

Whether a redundant zero-fill is worth removing depends on **how the
destination is filled next**, not on whether the fill is redundant:

- **sequential** consumer (the merge scan's per-section fragment vectors,
  the symtab counts arrays) — take virgin pages, one pass instead of two;
- **scatter** consumer (`bucket_by_shard`'s sorted output, the per-shard
  fragment tables) — keep the explicit fill; it pre-faults the pages in
  order and the instructions are cheaper than the faults.

Both kinds now carry a comment saying which they are, because the code looks
strictly redundant in the second case and will otherwise be "cleaned up"
again.

Final: Ir 765.9M -> **756.0M** (-1.3%), faults 46,801 -> **46,576**, wall min
favouring it in four independent A/Bs (0.985, 0.979, 0.985, 0.897).

### Ledger

The exact mirror of round 117, one round later. There, wall clock could not
see a real 1.74% Ir win. Here, Ir confidently reported a 2.7% win that was a
4.8% loss. Neither instrument is the judge on its own: **Ir counts
instructions, and page faults are not instructions.** The minor-fault counter
already in the phase stats is what settled it, and it is the cheapest
instrument of the three — it should be read on any change that alters when
memory is first touched.

Cumulative across rounds 117-118 on the debug Rust link: total Ir
779.5M -> 756.0M (**-3.0%**).

## Update — 2026-07-25 (round 117): the hottest function nobody had looked at — and a bound that is worth 14M Ir

Round 116 left `scan_pre` as layout's long arm (2.72 ms against `bin_finish`'s
0.82 ms), and the plan was to attack `scan_files` inside it. Callgrind said
not to bother: **scan_file is 21.5M Ir over 1,765,836 relocations — 12
instructions per relocation.** There is no work to remove. The earlier "~250
cycles per relocation" estimate was wall time on a pool shared with the other
arm, divided by relocation count; it measured contention, not work.

The same profile named the real target. `FragMap::map_offset` — resolving a
reference into a deduplicated merge section — was **71.9M Ir, 9.2% of the
entire link**, second only to `apply_relocations`, over 1,025,644 calls.
**70 instructions per call** to find a fragment 3 steps away.

Three separate faults, all visible only at line level:

1. The lazy index builder's closure sat inline in the middle of the lookup,
   making the function too large to inline into the applier — callgrind
   listed the two separately, which is what gave it away.
2. The error paths formatted their message inline in the hot body.
3. Both walks were indexed loops (`while i + 1 < frags.len() && ...`), which
   reload the slice length and redo the bounds check every step: **11
   instructions per step** for a load, a compare and an increment.

Outlining the builder and the error as `#[cold]`, then walking by slice:

| | Ir |
|---|---:|
| lookup walk line | 45.1M -> **23.6M** |
| total link | 779.5M -> **765.9M** (-1.74%) |

### The bound form is worth more than the walk rewrite

Three ways to express the same in-bounds slice, same output, same algorithm:

| form | total Ir |
|---|---:|
| `frags[start.saturating_add(1).min(len)..]` | **768.8M** |
| `frags.get(start + 1..).unwrap_or(&[])` | 779.4M |
| `frags[start + 1..]` | 783.3M |

A 14.5M Ir spread — 1.9% of the link — between three spellings of one
expression. The saturating form is the only one that leaves the loop without
a panic landing pad. This is the kind of thing that is invisible without a
deterministic instrument, and it is why the ugly-looking bound has a comment
on it rather than being "cleaned up" later.

### Ledger: what to do when the wall cannot see it

Wall clock could not resolve 1.74% on this box. The same pair of binaries,
same workload, 21 interleaved pairs at 2 threads, run twice:

| repeat | paired median |
|---|---:|
| 1 | 0.949 |
| 2 | 1.072 |

Twelve percent apart, opposite directions. W5 read 0.971 in one session and
1.036 in the next. So the change is landed on **Ir alone**, with no wall win
claimed — and Ir is the right judge here precisely because the change alters
no thread behaviour and no memory access pattern; it only removes
instructions. That matters most on the few-core CI containers, where the link
is not memory-bound and instruction count converts to time.

### Open lead, with the evidence already gathered

The same profile leaves `__memset_avx2_unaligned_erms` at **39.2M Ir (5.1%)**
on W10, of which `--separate-callers=1` attributes **26.0M to a rayon parallel
loop**. It is not either of the two zero-fills one would suspect: both the
reused-inode sweep and the copy jobs' `lead`/`trail` padding fill are gated
off when the output is a fresh inode, which is what the benchmark harness
always produces. Roughly 300 MB is being zeroed somewhere inside parallel
work and it is not yet clear where. Next step is `--separate-callers=2` or a
`vec![0u8; ...]`/`arena_slice` audit of the parallel closures.

Also worth noting for whoever picks this up: `apply_relocations` is now
11.2% + 4.9% (the inlined `map_offset`) = **16.1% of the link**, comfortably
the largest single thing left, and `scan_file` at 12 Ir per relocation is
already lean enough not to be worth touching.

## Update — 2026-07-25 (round 116): the merge fragment copy parallelised — write goes x7.6 -> x10.9

With layout's serial block gone (round 115), `write` became the largest pool
of idle cores: 12-16 ms at **x7.1-8.4 cpus** of 12. Its existing marks were
too coarse to say why — one of them spanned 165 lines — so four more went in.
The answer was immediate:

| step (W10) | ms |
|---|---:|
| GOT entries | 0.11 |
| **deduplicated SHF_MERGE fragments** | **4.0-4.3** |
| compressed debug blobs | 0.004 |
| IPLT + dynamic relocs + veneers | 0.001 |

One serial loop held all of it. The debug Rust link has **416,824 fragments
across 1,460 input sections**; they were copied one at a time.

Dedup guarantees exactly one owner per distinct fragment, so every write goes
to a disjoint output range — the same property that lets the section copy run
parallel through a raw base pointer. Reusing that pattern:

| | before | after |
|---|---:|---:|
| `write.content.merge` | 4.1 ms | **1.5 ms** |
| `write` phase utilisation | x7.6 | **x10.9** |

W10 paired A/B for this increment alone: **0.887**.

### The small-link scare that was not one

W1 (2000 tiny C objects) looked 7-12% slower in the write phase across two
runs. Counting the work explained why it might be real — W1 qualifies
**1 merge entry with 2 fragments**, so it was paying a 12-thread pool wake-up
for nothing — and a fragment-count gate went in to keep small links serial.

But the gated binary then measured *worse* than the ungated one, which is
incoherent: on W1 the gate takes the serial path, so the two are the same
code. Medians were running at double the mins on that run. Callgrind settled
it — **+0.0% Ir on all five loads** (w1, musl, w5, w6, w8), so the new code
does not do more work on small links, and both "regressions" were the box.

The gate stayed anyway: dispatching a pool for two fragments is pointless
whatever the noise says, and Ir at one thread cannot see a wake-up. But it is
in for the dispatch, not for a measured win — no claim is made for it.

### Session standing on W10

| | paired median vs session start |
|---|---:|
| round 115 (.eh_frame parallel) | 0.970 |
| round 116 (merge copy parallel) | 0.887 |
| both | **0.881** |

Confirmed twice on independent runs (0.897, 0.881) on a box whose absolute
mins drifted 40.4 -> 54.8 ms for the *same* binary between them — which is
exactly why the paired statistic is the one being quoted.

Standings on W10 (direct exec, interleaved, n=15) after both increments:

| linker | min | |
|---|---:|---|
| wild | 24.18 | |
| **bald** | **35.09** | 1.45x behind (round 114: 1.56x) |
| mold | 50.09 | |

The gap closes by less than the 12% the A/B measured, because wild's own min
moved 23.77 -> 24.18 between the two measurement sessions. The paired A/B is
the statement about bald's change; the standings are the statement about
where the link sits today, and both are quoted rather than the flattering one.

## Update — 2026-07-25 (round 115): .eh_frame parsed in parallel — layout's largest serial block removed

Round 111's rule (find the phase with idle cores, then find the serial block
inside it) pointed at **layout**: 6.9 ms at **x6.7-7.3 cpus** of 12, the least
utilised phase in the link. Breaking it down found `shape.eh_collect` at
1.6-1.8 ms, and `bald_eh_frame::collect` was a plain serial double loop over
every file x every section.

### It was not the scan

The loop visits **115,998 placements to find 1,012 .eh_frame sections**, which
is the shape that made `ctor_sort` worth fixing in round 108. Not this time —
instrumenting the two halves separately:

| | ms |
|---|---|
| scanning 116k placements | 0.11 |
| parsing 1,012 sections / 24,408 records | **1.59** |

The work is genuinely in the parse, so the fix had to be parallelism, not a
smaller scan. Worth the ten minutes it cost to check: the obvious-looking
answer was the wrong one.

### What is actually per-section

Record parsing — walking records, resolving relocations, reading the CIE
augmentation for the FDE pointer encoding — touches nothing outside its own
section. The cross-section state is only three things: the CIE dedup table,
the fragment order, and the running output offset.

So: `parse_section()` turns one section into an ordered vector of records in
parallel, then `collect()` folds those records **in input order** to dedup
CIEs and assign fragment indices and offsets. The fold replays records in the
order the serial walk visited them, so fragment order — and the output bytes —
cannot change. This is the same split as `build_jobs` and `collect_symtab`:
parallel gather, deterministic in-order assembly.

### The single-thread check that changed the design

The first version won 3.0% on W10 (paired median 0.970) and 2.7% on W5. But
pinning the thread count showed where it came from:

| threads | 1 | 2 | 4 | 12 |
|---|---|---|---|---|
| serial original | 1.658 | 1.831 | 1.642 | 1.712 |
| parallel v1 | 2.148 | 1.597 | 0.963 | 0.687 |
| parallel v2 | 1.763 | 1.293 | 0.773 | **0.569** |

**All** of the win was parallelism; the restructure itself made single-threaded
work 30% *slower*. That is the CI case — so it mattered. The cause was the
record type: one per input record (24k of them), carrying its CIE dedup key,
so ~56 bytes with an owned Vec inside, paid by every FDE when only one or two
records per section are CIEs. Shrinking it to a flat 16 bytes with the keys in
a side list (v2) cut the single-thread penalty from +30% to +6% and improved
every other thread count as well.

Also: the FDE pointer encoding is now parsed once per CIE instead of once per
FDE. A link with 24k FDEs re-parsed its CIEs 24k times.

### Result

| mark (W10, min of 5 interleaved) | before | after |
|---|---:|---:|
| `shape.eh_collect` | 1.849 | **0.653** |
| `layout.shape` | 3.886 | **2.681** |

The 1.205 ms drop in `layout.shape` is the 1.196 ms drop in `eh_collect` —
nothing else moved, which is what an isolated change should look like.
`eh_collect` on the mold self-link: 0.582 -> 0.259 ms.

### Ledger

W6/W8 wall-clock A/B could not see this: the paired medians read 1.010/1.014
in one run and 0.991/0.972 in the next, on a box whose W6 min drifted 27.3 ->
32.9 ms between them. A 0.4 ms improvement is not visible under that. The
phase marks were the signal, and they agreed across workloads and thread
counts. When the box is noisier than the effect, measure the thing that
changed, not the wall.

Tooling: `BALD_STATS` now does what `--stats` does, so a link whose argv a
build system owns can be profiled without hand-building a binary with stats
forced on.

## Update — 2026-07-25 (round 114): the replay harness was in the measurement — W9/W10 ratios corrected

Chasing 6.91 ms of W10's wall that the phase sum did not account for found a
measurement fault, not a linker one.

The W9/W10 workloads replay a wild `run-with` capture, which is a **bash
script with ~350 arguments**. Driving it costs:

| | ms |
|---|---|
| `bash run-with <no-op linker>` | **4.53** |
| bare `bash -c true` | 0.82 |

So every sample since round 104 carried ~4.5 ms of bash. It is added to every
linker equally, so the A/B comparisons between bald versions are unaffected —
both arms pay it. But it is a fixed ADDITIVE term, and adding a constant to
both sides of a ratio pulls that ratio toward 1: it was flattering bald in
every bald-vs-wild number on these two workloads.

`scripts/bench_rwargs.py` extracts the capture's argv so a replay can exec the
linker directly, verified byte-identical to the bash path.
`scripts/bench-stand-rw.py` uses it.

### Corrected standings

| workload | bald | wild | mold | ratio (was) |
|---|---|---|---|---|
| W9 release Rust | 18.87 | **16.48** | 30.41 | **1.15x** (reported 1.35x) |
| W10 debug Rust | 36.97 | **23.77** | 44.94 | **1.56x** (reported 1.48x) |

W9 is much closer than believed and W10 further away. The corrected W10 gap
is 1.56x against the 1.63x first measured in round 105, so the two shipped
increments are worth ~4% there, not the ~11% the uncorrected numbers implied.

The C/C++ workloads (W1/W5/W6/W8/musl) are driven directly by
`bench-stand.py` and were never affected.

### Ledger

Fourth harness trap of this session, and the same shape as the others: the
number was not wrong, the thing being measured was. The rule that would have
caught it earlier — **measure the harness's own floor before trusting a
workload built on it** — now sits with the other three (Ir depends on thread
count; `-o` position in a response file; relative paths need the right cwd).

## Update — 2026-07-25 (round 113): the dedup characterised — it is doing real work, at cache-miss speed

Round 112 closed both ways of spreading the merge dedup wider and concluded
it could only be improved by doing less work. This round asks whether there
is less work to do. There is not much.

### Is the work redundant? Mostly not

Whole-section dedup first, since Rust CGUs repeat: of the merge sections in
the loose objects, 573 of 1031 are byte-identical duplicates — but they carry
**0% of the bytes**. The repeat groups of 257 and 256 are `.comment`. The
bulk (`.debug_str`) is unique per object, so collapsing identical sections
would eliminate sections and almost no fragments.

At fragment level the dedup is doing exactly what it exists for:

    W10 fragments: unique 121,391  duplicate 298,665  (71% duplicate)

420k fragments collapsing to 121k. The 71% that are duplicates MUST probe —
that is how they find their representative's offset — so the only skippable
work is the 29% that are unique, and knowing which those are requires
building a uniqueness oracle during the scan.

### What it costs, and why

3.96 ms of wall across 8 shards over 420k fragments is ~75 ns per fragment of
CPU. That is cache-miss speed, not compute: each shard's table holds ~52k
entries at 40 bytes, well past L2, so nearly every probe misses. The entry is
`(h: u64, ni: u32, frag: &[u8], out: u64)` — the fat slice alone is 16 of
those 40 bytes.

The two remaining ideas, both data-layout rather than parallelism:

- **Shrink the entry.** Pointer + `u32` length instead of a fat slice, `u32`
  offset, `u16` name index: 40 -> ~28 bytes, ~25% denser, maybe 10-15% fewer
  misses.
- **Skip the unique 29%.** Needs a per-shard uniqueness filter built during
  the scan, which costs scan time to save dedup time.

Neither is obviously worth more than ~0.5 ms, and both are in armB, which at
6.4 ms is the limiter only until it drops below armA's 3.4.

### Standings after increments 1 and 4

| workload | bald | wild | mold |
|---|---|---|---|
| musl static | **2.96** | 5.15 | 5.03 |
| W5 C++ -g | **6.40** | 9.53 | 9.61 |
| W6 mold self-link | 27.16 | **22.37** | 52.49 |
| W10 debug Rust | 41.35 | **27.90** | 51.41 |

W10 was 47.78 when it was first measured (round 105) and is 41.35 now; the
gap to wild is 1.63x -> 1.48x. W6 is unchanged at 1.21x — both shipped
increments target archive-heavy and gc-heavy links, which W6 is neither.

### Where the front half stands

    armA  ~3.4 ms   resolve_mid 2.4 + gc_early 0.2 + max(resolve_finish 0.5,
                    gc_drain 0.75)
    armB   6.4 ms   classify 0.3 + merge scan 2.56 + merge dedup 3.96

armB is the limiter by 3 ms, and its three parts are: a pre-pass that must
precede it, a scan that is already parallel and bandwidth-shaped, and a dedup
that is cache-miss-bound at 75 ns per fragment. `resolve` now runs at x13-14
of 16 cpus — close enough to work-bound that further parallelism cannot help
by construction, which is what rounds 110 and 112 kept demonstrating the hard
way.

## Update — 2026-07-25 (round 112): increment 4 shipped (gc mark), increment 5 rejected twice over

### Shipped: work-stealing gc mark

Round 111 identified armA's limiter as the gc mark (4.35-4.51 ms), already
98% parallel but running as 30 synchronised rounds chunked at a fixed 256 —
a typical round split five ways and left 11 of 16 workers idle. Each task now
expands a batch and spawns its successors, carrying one batch itself so a
deep narrow chase stays spawn-free.

| | before | after |
|---|---|---|
| `gc.arm_drain` W10 | 4.35-4.51 | **0.745** |
| `gc.arm_drain` W9 | 0.649 | **0.317** |
| `resolve` W10 | 9.04-9.21 | **8.273** |

Paired A/B **W8 (gc C++) 0.960**, W6 (no gc) 0.999 — a win where gc runs,
neutral where it does not. Instructions flat.

Correctness is structural: `live.mark` is an atomic test-and-set and
`expand_pre` pushes only what it newly marked, so no node is expanded twice
and the scope ends exactly at the fixpoint. The live set is a reachability
closure — traversal order cannot change it. This is precisely the property
the archive extraction fixpoint LACKS (there, order decides which member is
pulled), which is why that loop stays serial and this one does not.

End to end it is worth ~0.9 ms rather than the 3.6 ms it removes, because
armB (6.4 ms) became the limiter — the cap round 111 predicted. The arm model
has now predicted three outcomes in a row.

### Rejected, again: more dedup shards

With armB now the limiter, round 110's shelved measurement should have paid.
Fixed `NSH = 16`:

| | |
|---|---|
| armB (`arm2_total`) | 6.425 -> 5.369 |
| `resolve` (interleaved) | 8.001 -> 7.385, at x11.17 -> x13.96 cpus |
| W10 end to end (n=31) | **0.969 / 0.978 / 0.981** — a real ~2% win |
| W5 / W8 / W6 | **1.071 / 1.038 / 1.018** — real losses |

So 16 shards buy Rust ~2% and cost C/C++ 2-7%: the trade round 105 first saw,
confirmed cleanly.

The obvious answer is a volume-adaptive count, and it was built: 8 shards
below 8 MB of merge input, 16 above, chosen once per link from the inputs so
the layout stays deterministic — and, usefully, C/C++ links stay at 8, so
their references never change. It works and it is still a loss. Isolating the
machinery by comparing it against the fixed builds ON WORKLOADS WHERE IT
PICKS THE SAME COUNT:

| | paired |
|---|---|
| W6 (adaptive picks 8, same as before) | **1.039** |
| W5 (picks 8) | **1.023** |

The indirection and the per-section allocation that replace a compile-time
constant cost 2-4% by themselves — more than the shard win they enable. Ir
confirms it (+0.3% on the large links, +0.9% on W1) even after passing the
count as a parameter instead of loading it per fragment.

**Both forms are now rejected on measurement.** The merge dedup is only
improvable by making it do less work, not by spreading it wider.

### Ledger

Two measurement errors of my own this round, both caught: a determinism
check that globbed `.bald-cache` sidecars into `md5sum` and reported a
phantom nondeterminism (`cmp` showed zero differing bytes), and a phase
comparison run as two batches instead of interleaved, which inflated a
0.6 ms difference into 1.8 ms. Interleave everything; glob nothing.

## Update — 2026-07-25 (round 111): armA measured — the limiter is the gc mark, and both arms cap each other

Round 110 redirected the rearchitect at armA and guessed its largest part
was `resolve_finish`, which no round had broken down. Measured, that guess
was wrong and the real answer is more useful.

### armA on a debug Rust link

| step | ms |
|---|---|
| `armA.mid` (resolve_mid) | 2.37 - 2.60 |
| `armA.gc_early` | 0.16 - 0.20 |
| `armA.finish_join` | 4.68 - 4.91 |
| — of which `resolve_finish` | **0.42 - 0.56** |
| — of which **`gc.arm_drain`** | **4.35 - 4.51** |

`resolve_finish` is half a millisecond. **The gc mark traversal is the
limiter of the limiter.**

### The mark is already parallel — and that is the problem

`drain_pre` is a hybrid: serial chase below a 128-node frontier, parallel
rounds above it. Instrumented (`BALD_GC_STATS` now reports it):

    gc.drain_nodes: serial 785  parallel 40461 in 30 rounds
                    (avg 1348/round, smallest 143)

**98% of nodes already take the parallel path**, so the frontier threshold
is not the lever. But the rounds are chunked at a fixed 256, so an average
round splits five ways and leaves 11 of 16 workers idle; the smallest round
runs on one worker.

Chunking to the frontier instead (several chunks per worker) took
`arm_drain` **4.4 -> 4.17 ms** — and no further. 30 rounds at ~145 us for
~1350 nodes is ~108 ns per node: these rounds are bound by their barrier and
by edge-chasing latency, not by core count. 0.23 ms is 0.5% of the link,
below this host's resolution, and the paired A/B could not see it (min
1.025, medians 0.953 / 0.977). Not shipped; the reasoning is left in the
code so the next attempt starts from it.

### The structural finding: the arms cap each other

armA is 7.4 ms (2.4 + 0.2 + 4.8) and armB is 6.4. **Any fix to armA alone is
worth at most 1.0 ms**, because armB becomes the limiter — and round 110
already showed the symmetric result, that a 1.5 ms cut to armB was worth
nothing while armA was longer.

So the front half cannot be improved one arm at a time. It needs either:

- **both arms shrunk together** — the gc mark (4.4, needs a work-stealing
  traversal rather than level-synchronous rounds) AND the merge dedup (4.1,
  where 16 shards are already measured to save 1.5 ms); or
- **work moved between arms** — with 7.4 against 6.4, rebalancing is worth
  ~0.5 ms for no algorithmic work at all, and is the cheapest thing on this
  list. What in armA could move to armB is unexamined.

Estimated ceiling if both land: front half 15.5 -> ~12.5 ms on a debug Rust
link, against wild's 9.7. That closes roughly half the remaining Rust gap
and is several rounds of work.

### Ledger note

Three increments in a row (2, 2b, 3) were cancelled by measurements that
cost minutes, after round 108's target list was ordered by item size. The
ordering that matters is: **which arm is the limiter, and what is the
largest item inside it** — re-derived after every increment that lands,
because increment 1 changed which arm was longer and nothing noticed for two
rounds.

## Update — 2026-07-25 (round 110): increment 3 investigated — the dedup is not on the critical path

Round 109 named the merge dedup (4.1 ms, the largest remaining front-half
item) as increment 3 and sketched a 150-line rewrite. Before writing it, the
shard count was made a runtime value so both settings could be measured with
ONE binary. That measurement cancelled the increment.

### Step A: shard count made runtime (behaviour-neutral, then reverted)

`NSH` was a compile-time constant baked into `ScanSec`'s array type and the
merge-scan cache blob's stride. Made it a runtime value; every reference
stayed byte-identical at the default of 8. Cost: **+0.9% to +2.3%
instructions** (an atomic load in `shard_of`, which runs per fragment, plus
a per-section arena allocation replacing a fixed array). Kept only long
enough to measure.

### Step B: what more shards actually buy

With one binary and `BALD_SHARDS`, so nothing but the count differs:

| | scan | dedup | sum |
|---|---|---|---|
| W10 debug Rust, 8 | 2.561 | 3.961 | 6.52 |
| W10, 16 | 2.394 | **2.592** | **4.99** |
| W10, 32 | 2.407 | 2.564 | 4.97 |
| W6, 8 | 1.199 | 0.997 | 2.20 |
| W6, 16 | 1.234 | 0.990 | 2.22 |

16 shards take 1.53 ms out of the phase on a Rust debug link and are neutral
on the mold self-link — better than round 105's compile-time trial suggested,
which was confounded by other changes in flight.

### Step C: and it buys nothing end to end

| | paired A/B (16 vs 8 shards) |
|---|---|
| W10 | 0.996 |
| W6 | 0.989 |
| W5 | 0.993 |
| musl | 0.971 |

Direct check of why:

| | resolve | armA (`finish+drain`) | armB (`arm2_total`) |
|---|---|---|---|
| W10, 8 shards | 9.214 | **9.002** | 6.425 |
| W10, 16 shards | 9.662 | 9.620 | 6.971 |

**armA is the limiter at 9.0 ms; armB is 6.4.** The dedup lives in armB, so
1.5 ms out of armB changes nothing — `resolve` tracks armA, and measured
slightly worse. Round 106 recorded these arms at 5.0 and 6.46; increment 1
moved parse work out of `materialize` and changed the balance, and the
priority list was never re-derived after it. It has been now.

Everything from increment 3 is reverted. The 150-line dedup rewrite would
have bought nothing.

### What this changes about the rearchitect

The front half is a two-arm join, and **only the longer arm matters**. The
ordered target list in round 108 was by item size, which is the wrong order —
`merge dedup 4.1` is the biggest item and is not on the critical path.

The correct next target is armA: `resolve_mid` -> `gc_early` ->
`join(resolve_finish, gc_drain)`. Its parts on W10 are `resolve.phase2`
2.75, `gc.drain_total` 0.80, `gc.arm_fdes` 0.61, `resolve.merge` 0.28, with
the balance in `resolve_finish` — which no round has yet broken down.

A second, cheaper lever now exists that did not before: the two arms are
6.4 and 9.0, so **moving ~1.3 ms of work from armA to armB balances them**
and is worth ~1.3 ms without making anything faster. `classify_all` and the
merge scan already sit in armB; what else could move there is an open
question, and it is a scheduling change rather than an algorithmic one.

## Update — 2026-07-25 (round 109): increment 2 rejected — the prologue is saturated, the fold is unresolvable

Two candidate increments, both settled by measurement rather than by
building them badly.

### The merge scan does NOT move (rejected for the cost of one number)

Round 108 listed "merge scan runs right after parse, could overlap the
prologue" as a target, conditional on the prologue having idle cores. It does
not: **`main.prologue_join` is 1.39 ms at x12.23 cpus** on a debug Rust link
(now reported under `BALD_RESOLVE_STATS`). Moving 2.1 ms of scan into a
window with 12 of 16 cores already busy is rounds 102 and 106 again. Not
attempted — one measurement, no code.

### The parallel lazy-table fold: built, measured, reverted

The extraction fixpoint's first-wins fold over archive symbol tables is a
min-by-member-index reduce, so it shards safely. Built it: shard by the same
high bits the Bloom slot uses (each shard then owns a disjoint, aligned run
of Bloom words, no synchronisation), bucket entries with a counting sort so
each shard sees its own in command-line order, build the eight tables in
parallel.

It works and it is not worth it:

| workload | lazy symbols | serial fold | parallel fold |
|---|---|---|---|
| musl | 5,054 | 0.099 | 0.269 |
| W6 mold self-link | 7,714 | ~0.30 | 0.424 |
| W10 debug Rust | 45,035 | 0.798 | 0.469 |

Only the largest table wins, by 0.33 ms — 0.8% of that link, below what this
host resolves. Gating it by table size (serial under 16k symbols) then
required keeping both builds, and the sharded `LazyTab` slowed the SERIAL
path too: W9, which stays under the gate, measured 1.031. Paired A/Bs after
the gate were contradictory (W10 min 0.951, paired-median 1.017). ~90 lines,
two code paths and a threshold constant, for a win the box cannot see.
Reverted.

Two things worth keeping from it. The first attempt dropped the single
table's `with_capacity`, so eight tables grew from empty and rehashed —
W6 measured 1.051 until that was restored, a reminder that "same algorithm,
more tables" silently changes allocation behaviour. And `extract` is now at
**x10.06 cpus** after increment 1 (from x2.2), which is why its remaining
serial pieces no longer pay to parallelise: the pipeline already fills the
phase.

### Standing state of the rearchitect

| increment | status |
|---|---|
| 1. pipeline extract against member parsing | **shipped**, W10 -1.7 ms, W9 -1.5 ms |
| 2. move the merge scan earlier | rejected — prologue at x12.23 cpus |
| 2b. parallel lazy fold | built, rejected — 0.33 ms, unresolvable |
| 3. merge dedup (4.1 ms, the largest item left) | open — see below |

The remaining front-half item worth real effort is the merge dedup. Its
probing is 3.0 ms of the 3.8 (round 106 measured the byte compare at 0.82),
and it is capped at 8 shards because a shard defines the canonical offset
order. The output-preserving design is to split it: a fully parallel
detection pass that records, per fragment, the index of its first occurrence,
then a cheap per-shard walk in canonical order that assigns offsets
(`off[frag] = if rep == frag { new } else { off[rep] }`, and the
representative always precedes its duplicates). That removes the probe from
the assignment entirely and lets detection use any width. It is a ~150-line
rewrite of `dedup_frags` with exact-offset preservation as the correctness
bar — the next real increment, and not one to start at the end of a session.

## Update — 2026-07-25 (round 108): front-half rearchitect, increment 1 — pipelining extract

The decision was taken to rearchitect the front half. This is the first
increment, and it also establishes how the rest should be done: pick the
target from utilisation data, prove correctness structurally rather than by
testing, and gate on a measured discriminator.

### Increment 1: the extraction fixpoint pipelines against member parsing

`extract` runs at **x2.2 of 16 cpus** on a Rust link — the worst utilisation
in the linker — and the phase immediately after it (`materialize`) parses
exactly the members the drain just marked. Parsing is a pure function of a
member's bytes, so each parse now starts the moment its member is marked,
inside a `rayon::scope` that joins before the phase returns.

| | before | after |
|---|---|---|
| W10 materialize | 2.50 | **0.09** |
| W10 resolve | 11.04 | **8.74** |
| W10 extract | 3.44 | 4.07 |
| **W10 net** | | **-1.7 ms** |
| W9 materialize | 1.92 | **0.06** |
| W9 resolve | 6.26 | **4.32** |
| **W9 net** | | **-1.5 ms** |

Paired A/B: W10 **0.971** and 0.957 across two runs, W9 **0.986**. C/C++
workloads unaffected (Ir flat, musl +0.2%).

Correctness is structural, not incidental: slots are indexed by file so the
order is what the sequential pass produced, and `materialize` parses any slot
the pipeline did not fill, so partial engagement is correct by construction.
W5/W6/W8 byte-identical; the debug Rust output is deterministic across runs.

### The two gates, and why guessing them failed

- **Spawn only after 8 MB of extracted members.** Ungated, the small links
  paid 0.30 ms of scheduling to overlap a 0.13 ms `materialize`. Live volumes:
  musl 29 members / 0.04 MB, mold self-link 59 / 2.0 MB, debug Rust 753 /
  98 MB — three orders of magnitude apart, which is what makes the gate clean.
- A first attempt gated on **member size** (spawn members >= 64 KB) and did
  **not** discriminate at all: the mold link's archive members are large too.
  Volume, not size, is the signal.
- **Allocate the slot table only above 8 MB of archive material.** musl has a
  1342-member `libc.a` and pulls 0.04 MB from it; a slot per member cost
  +2.2% instructions for nothing. Now +0.2%.

### Where the rearchitect goes next

Increment 1 took the idle window that measurement actually identified. The
remaining front-half items and what each needs:

| target | ms (W10) | approach |
|---|---|---|
| merge dedup | 4.1 | volume-adaptive shard count (layout depends on input size — needs its own correctness argument) |
| merge scan | 2.1 | content-only, mask-independent: could run right after parse, overlapping the prologue — but only if the prologue has idle cores, which is unverified |
| gc drain | 2.3 | traversal, latency-bound; overlaps arm B today |
| lazy fold | 0.85 | min-by-member-index reduce, parallelises safely |
| materialize hash reuse | ~0.5 | needs the lazy scan to stop skipping weak undefs |

The lesson from increments so far, including the two that failed (deferred
dedup, round 102; classification fusion, round 106): **an overlap only pays
where the profile shows idle cores.** `extract` at x2.2 cpus paid. The
memory-bound phases did not, twice.

## Update — 2026-07-25 (round 107): the incremental case on Rust — measured, and it does not save bald

Round 106 ended by asking which case bald should optimise. Answering that
needed the dev-loop and CI numbers, and getting them required correcting a
measurement error of my own making.

### The retraction

A first pass appeared to show bald relinking a Rust binary in **7-9 ms
against wild's 33-42 ms** — a 4-5x win on the edit-compile-link loop. It was
wrong. wild's `WILD_SAVE_BASE` capture COPIES the inputs into the capture
directory, so replaying a captured link always links identical bytes. The
"relink after an edit" was bald's **null-link path** (nothing changed),
measured twice. cargo never triggers that: it does not invoke the linker
unless something changed.

Corrected, using two captures (before and after a real source edit):

| | bald | wild |
|---|---|---|
| cold Rust link | 55.5 | 35-46 |
| **relink after an edit** | **53-58** | **35-46** |
| repeat relink, nothing changed | 7.2 | ~33 |

**bald is behind on the dev loop as well as cold.** The null-link path is
genuinely fast and genuinely rare.

### Why the cache misses on Rust

Editing one file in the binary crate makes **258 of 314 inputs new paths**:
Rust recompiles every codegen unit of that crate under a fresh hashed
filename. bald's cache keys on path + mtime, so it misses all of them. The
incremental machinery assumes make/ninja semantics — the same `.o` path
rewritten in place — and Rust violates that by design.

And the misses are almost entirely spurious: of 257 recompiled CGUs,
**256 are byte-identical** across the edit. Only the edited unit differs.
Content-addressed keys would turn ~82% miss into ~1% miss.

### The ceiling that closes it anyway

Before designing that, the prize was bounded — `BALD_NULL=0` forces a full
link with every cache entry valid:

| | bald |
|---|---|
| cold Rust link | 50.0 - 53.6 ms |
| same link, every cache entry valid | **45.9 - 49.0 ms** |

**A perfect cache is worth ~4-5 ms**, and generously so — the warm runs also
get output-inode reuse, which is independent of key design. Per-phase, the
table serving is ~1.6 ms (expand 4.05 -> 3.39, extract 4.34 -> 3.97, resolve
12.71 -> 12.09) against 262 confirmed hits.

So content-addressing is a ~1.6 ms optimisation, not a gap-closer. The cache
serves parse-derived tables, and a Rust link's cost is the extraction
fixpoint, gc, merge dedup and `materialize` — none of which it covers.

The shared cross-output cache is in the same position: on this workload it
delivered **262 table hits and no measurable time**, against a documented
~14% per sibling at mold scale.

### Where that leaves the decision

Everything except one option is now bounded by measurement:

| option | bound |
|---|---|
| incremental path | does not apply — cargo won't relink unchanged |
| cache key redesign | <= 1.6 ms |
| cheap cold-link wins (lazy fold, materialize hashes, adaptive shards) | ~2-3 ms |
| merge dedup: more shards / drop the byte compare | rejected / 0.82 ms |
| **front-half redesign** | the only lever sized to an 18 ms gap |

bald's design won C/C++ links by doing 27% less work and hiding teardown.
Rust breaks both assumptions: it renames every object on rebuild, defeating
the cache, and its links are archive- and gc-heavy — the phases bald keeps
separate and wild fuses. Winning Rust means becoming architecturally more
like wild in the front half. That is a product decision, not a tuning round.

## Update — 2026-07-25 (round 106): the Rust gap, fully attributed — it is the front half, and it is diffuse

Round 105 left `resolve` at 11.0 ms on W10 (debug Rust) against wild's 5.4,
as the largest single gap in the project. This round attributes it
completely. The answer is that there is no single hot spot to fix.

### Where resolve's 11.0 ms goes (W10, min of 7)

    prologue          4.01   materialize 2.50 + first join (dedup_comdats 1.02
                             || phase1 0.93 || gc_precompute 1.47)
    arm B (limiter)   6.46   classify 0.30 + merge scan 2.08 + merge dedup 4.1
    arm A             5.0    resolve_mid (phase2 0.63, merge 0.28) + gc_early
                             + join(resolve_finish, gc_drain 2.33)

`prologue + max(armA, armB)` = 10.5, which is the phase. Two arms within
1.5 ms of each other means fixing either one alone buys at most that
difference.

### The whole front half, against wild

| | bald | wild |
|---|---|---|
| input loading | expand 3.20 | Open input files 1.77 + Load into symbol DB 2.51 |
| archive extraction | extract 3.44 | (inside Load) |
| resolve+gc+classify+merge | resolve 11.04 | Resolve 1.71 + alt 0.09 + Section resolution 1.32 + Find required sections 2.32 |
| **front half total** | **17.7** | **9.7** |
| layout | 8.05 | 9.34 |
| write | 14.11 | 14.02 |

bald's back half already **wins or ties**. The entire deficit is the front
half, and it is spread across nine items of 1-4 ms each — merge dedup 4.1,
materialize 2.5, gc_drain 2.3, merge scan 2.1, extract drain 1.8 (was 5.4
before round 105), gc_precompute 1.5, lazy fold 0.85, dedup_comdats 1.0,
phase1 0.9 — most of them already parallel, several at measured floors.

wild's front half is smaller because it does **fewer passes**, not faster
ones: COMDAT handling folded into symbol resolution, one traversal for
required sections, one pass over input symbols. bald separates them.

### Ceilings measured this round, so nobody re-derives them

- **Merge dedup's byte comparison**: `e.2 == frag` compares fragment bytes on
  every probe. Skipping it entirely (wrong output, timing only) takes dedup
  3.82 -> 3.00 ms. The remaining 3.0 ms is hash-table probing, irreducible
  without more shards — and more shards is round 105's rejected trade. A
  confirm-hash to replace the compare would cost a second hash over 20.4 MB
  in the scan, more than the 0.82 ms it saves.
- **The lazy-table fold** (first-wins over archive symbol tables) is 0.845 ms
  on W10, 0.099 ms on the musl archive link, and its allocation is 0.037 ms.
  It is a min-by-member-index reduce, so it parallelises safely, but a shard
  routing change to `LazyTab` for ~0.6 ms on one workload did not clear the
  bar this round.
- **Reusing the lazy scan's hashes in `materialize`** (the same waste round
  105 fixed in the drain) needs the scan to emit a placeholder for weak
  undefs first — it currently skips them, so its list is not 1:1 with the
  globals a full parse hashes. Worth doing when someone touches that code.

### Standing conclusion

bald leads every small and mid link by 1.5-1.8x, and trails wild by 1.15x
(mold self-link), 1.35x (release Rust) and 1.63x (debug Rust). The Rust
deficit is entirely in the front half, it is diffuse, and closing it means
merging passes rather than speeding them up — a design change to the
expand/extract/resolve boundary, with the determinism of symbol resolution
and COMDAT ordering to preserve. That is the decision to take before the
next round, not another measurement.

## Update — 2026-07-25 (round 105): W10, the debug Rust link — and a cache that trusted the wrong thing

W9 (round 104) showed bald standing worse on a release Rust link than on the
C/C++ corpus. **W10 is the debug profile — the actual edit-compile-link loop
bald's whole design targets** — captured the same way (ripgrep 14.1.1,
`cargo build`, 308 objects and rlibs, 48 MB output).

| workload | bald | wild | mold |
|---|---|---|---|
| W6 mold self-link | 26.84 | **23.30** | 53.17 |
| W9 ripgrep release | 26.24 | **19.50** | 35.42 |
| **W10 ripgrep debug** | **47.78** | **29.25** | 52.53 |

**1.63x behind — bald's worst standing anywhere**, and on the workload it
cares most about. Five rounds of tuning against C/C++ links never saw it.

### Shipped: the drain stopped rehashing

`extract` runs at x2.2 cpus on Rust links, and its fixpoint drain was
**5.41 ms**, the single largest sub-item in the link. The drain folded each
newly-extracted member's symbols into the definition state by calling
`name_hash` and `name_confirm` per symbol — two full scans of each (long,
mangled) name, on the serial drain thread. Those hashes had ALREADY been
computed in parallel moments earlier, when `hashed_lazy` was built for the
lazy symbol table; the drain threw them away and redid the work.
`hashed_lazy[member]` is 1:1 with that member's symbols, so the values are
identical by construction.

  extract.drain  5.41 -> 1.80 ms      extract phase  5.67 -> 3.44 ms

Paired A/B on W10: **0.951**. W9 0.992 (it extracts far fewer members).
C/C++ workloads unaffected — Ir flat — which is exactly why the old corpus
never surfaced it.

### The bug that found itself

Trialling a shard-count increase produced intermittent panics in the A/B
harness, and chasing them found something worse than the experiment:

  thread panicked at bald-layout-bin/src/lib.rs:684:
  range start index 31 out of range for slice of length 0

A cache written by one bald build, read by another. The merge-scan blob's
stride is `(NSH + 1) * 4`; every validator in the cache checks the INPUTS —
size, mtime, content probes — and **none of them notice that the linker
changed**. The documented guarantee ("corruption is harmless by construction;
at worst a full relink, test-enforced including truncations and bit flips")
covers DAMAGED bytes. It does not cover a structurally different but
self-consistent file, which is what a different build writes.

The header now carries the writing binary's identity and a cache is served
only to the binary that wrote it. This is the same hazard as round 101's
null-link fix — that one covered the OUTPUT being stale, this one covers the
TABLES being misshaped — and both come from the same blind spot: the cache
validated everything about the inputs and nothing about the linker.

### Measured and rejected: NSH 8 -> 16

| | dedup | whole link (paired) |
|---|---|---|
| W10 debug Rust (20.4 MB merge data) | 4.37 -> 2.88 ms | — |
| W6 (9391 sections, 0.7 MB) | 1.34 -> 1.25 ms | **1.044 (worse)** |
| W5 | — | **1.038 (worse)** |

The dedup wins and the link loses: doubling the shard count doubles the
per-section counting sort in the *scan*, and W6's 9391 tiny merge sections
make that fixed cost dominate. A volume-adaptive shard count would pay on
both, but it makes output layout depend on input size — its own round.

### Standing

bald leads every small and mid link by 1.5-1.8x, trails wild by 1.15x on the
mold self-link, 1.35x on a release Rust link and **1.63x on a debug Rust
link**. The Rust gap is the one that matters for the stated goal, and it is
the least explored: two of this round's three findings came from a workload
that had never been run.

## Update — 2026-07-25 (round 104): W9, a real Rust link — where bald stands worst

Rounds 99-103 tuned against a corpus of C/C++ links. Nobody had ever
benchmarked the workload most people actually run: **`cargo build` linking a
Rust binary**. Captured with wild's `WILD_SAVE_BASE` (ripgrep 14.1.1, 68
objects and rlibs, `--gc-sections`, 27 MB output), replayed through each
linker, added to the corpus as **W9** and wired into
`scripts/bench-stand.py`.

| workload | bald | wild | mold |
|---|---|---|---|
| W6 mold self-link | 26.84 | **23.30** | 53.17 |
| **W9 ripgrep (Rust)** | **26.24** | **19.50** | 35.42 |

**bald stands worse here (1.35x behind wild) than on the flagship large link
(1.15x)** — a result five rounds of tuning against the old corpus could not
have shown. A Rust link is shaped differently: most input arrives as rlib
archive members, so `extract` + `materialize` are ~20% of the link instead of
~5%.

What the profile says, and it is not what W6 says:

| phase | W9 | cpus | note |
|---|---|---|---|
| startup | 0.75 | x0.03 | newly visible (below) |
| expand | 1.47 | x9.1 | a third of W6's — fewer, smaller files |
| **extract** | **2.11-2.36** | **x2.4** | 13 of 16 workers idle |
| resolve | 6.26 | x7.9 | |
| layout | 3.40 | x7.3 | |
| write | 6.57 | x7.9 | |

`extract` is the worst-utilised phase in the linker and the one phase no
round had opened: `lazy_maps` 0.6-0.9 ms (a serial first-wins fold over the
archive symbol tables — parallelisable as a min-by-member-index reduce, which
is commutative), `drain` 1.1-1.8 ms (the extraction fixpoint, genuinely
order-dependent: whether a member is pulled depends on `def_state` at that
moment, so level-synchronous BFS could extract a different member set), and
`seed_pass` 0.3-0.5 ms (already parallel).

**bald's phases individually beat wild's on this link** — layout 3.40 vs
8.49, write 6.57 vs 10.88, resolve+gc 6.26 vs 8.10 — and bald still loses,
because wild's phases sum to 31.4 ms inside a 19.5 ms wall. Same structural
story as W6, on a workload where the idle cores are real (a fixpoint waiting
on pointer chases) rather than a saturated memory bus.

### Total machine cost, measured for the first time

The fork trick hides teardown from build latency, so `/usr/bin/time` on any of
these linkers reports ~0 (it measures the early-exiting parent). With
`--no-fork` on all three, the honest per-link cost of the Rust link:

| linker | CPU (user+sys) | wall |
|---|---|---|
| **bald** | **0.20 s** | 0.050 |
| wild | 0.22 s | 0.020 |
| mold | 0.39 s | 0.040 |

bald is the cheapest in total machine work — the "27% less work" property
holds on Rust too — which settles a fair worry about the deferred teardown:
it is ~25 ms of single-threaded `munmap`, cheap in CPU, and it does not steal
from a parallel build.

### `startup` is now a phase

`--stats` reported phases summing to several ms below observed latency, and
nothing accounted for the difference. Everything before the first phase —
argument parsing, the early fork, the worker pool, cache init, the
fast-relink probe — is now measured and printed as `startup`. On W9 it is
**0.75 ms at x0.03 cpus**. Small, but it was invisible, and an unmeasured
region is where the last three surprises came from.

## Update — 2026-07-25 (round 103): the traffic thesis is wrong too — ceiling 0.58 ms

Round 102 closed the overlap idea and pointed at the successor: "the last
~1.15x needs less memory traffic — a resolution design that doesn't scan
every global's name on a cold link." **That is falsified, by roughly 9x.**

The census first: 125,430 globals carrying 15.36 MB of name bytes, of which
30,706 (24.5% of globals, 2.15 MB = 14.0% of bytes) sit in COMDAT sections
that dedup discards — hashed at parse and then thrown away. That looked like
the reducible slice, and a design existed for it (drop the parse-time table,
Bloom-prescreen the extraction fixpoint on cheap tags, hash in phase 1 with
the discard mask applied).

Then the ceiling experiment, before building any of it: a throwaway binary
that **skips global name hashing entirely** (wrong output, timing only).

| configuration | expand (min of 7) |
|---|---|
| baseline | 4.277 ms |
| no global name hashing | 4.066 ms |
| no per-section name lengths | 3.790 ms |
| neither | **3.698 ms** |

Hashing all 125k global names is **0.21 ms**. Both name scans together are
**0.58 ms** — 2% of a 26.8 ms link. The 14%-of-bytes slice the design would
have recovered is worth **~0.07 ms**, for a restructure spanning three crates
and the extraction fixpoint. Dead on arrival, and cheap to prove.

Where `expand`'s 4.28 ms actually goes: **~2.18 ms is the kernel** (mapping
and faulting 154 MB of inputs — the measured floor from round 100), 0.58 ms
is the two name scans, and ~1.5 ms is structural parse work (the fused
section-header walk, symtab validation, RELA mapping, arena allocation) over
data that must be read regardless.

So the honest correction to round 102: expand is not "bandwidth-bound on the
string tables". It is **half kernel floor**, and its scanning is small. The
17 GB/s figure was real but it was measuring the wrong thing — total bytes
moved, most of them by the kernel faulting input pages, not by bald scanning
names.

**Standing conclusion after three closed leads** (phase overlap, deferred
dedup, resolution traffic): every phase is within ~1.5 ms of a measured
floor, and there is no single remaining target above ~0.5 ms that this round
could find. bald is 1.15x behind wild on the mold self-link while doing 27%
less total work, and 1.6-1.8x ahead on every small and mid-size link. The
next honest step is not another optimisation round — it is deciding whether
the large-link case is worth a redesign at all, given where the wins have
actually come from.

Method note, since it has now paid three times: **run the ceiling experiment
before the redesign.** A binary that deletes the work entirely — accepting
wrong output — takes minutes and bounds the prize exactly. All three of this
session's abandoned designs would have cost days to discover the same thing
by building them.

## Update — 2026-07-25 (round 102): the overlap idea, measured and closed

Round 101 ended pointing at "pipeline input loading into resolution, which is
where the rest of the gap is". This round measured that claim instead of
implementing it, and it does not survive.

### What holds

wild really does overlap. Its `--time` top-level phases (parents only — the
tree nests, and summing children double-counts) total **29.88 ms** against a
~23 ms wall. So ~7 ms of wild's work happens concurrently with other work.

### What doesn't

bald's non-scaling fraction is not *serialization*, it is *memory*. Amdahl on
the measured scaling — bald 107.5 -> 26.8 ms (4.01x), wild 136.4 -> 23.3
(5.85x) — reads as ~20% serial for bald against ~11% for wild. But the phases
that fail to scale are at measured memory floors, not waiting on a lock:

- `expand` moves ~76 MB (15.7 MB section headers + 6.8 MB symtabs + the
  scanned part of 53.2 MB of string tables) in 4.40 ms = **17 GB/s**, against
  a 22 GB/s ceiling for touching those same files (`perf/floors/`).
- `write`'s join writes ~54 MB against a cold-fault floor of ~4.6 ms/50 MB.

**Overlapping bandwidth-bound work with more bandwidth-bound work buys
nothing**, and every phase bald has left is memory-bound. Two experiments
confirm it rather than one:

1. **Deferred merge dedup** (built, measured, reverted). `dedup_frags` is
   1.3 ms that only 8 shards can work on, sitting in binning's chain inside
   the resolve window, whose output is not read until `bin_finish` a phase
   later — the textbook overlap candidate. Moved to run against the
   dynamic-shape pre-scan: `bin.fold` fell 2.62 -> 1.76 exactly as predicted,
   and `layout.bin` rose 1.60 -> **2.93**. Net **-0.5 ms, a loss**. The model
   was wrong in a specific way: `bin_finish`'s post-dedup work is ~1.3 ms, not
   the ~0.6 ms assumed, so the dedup is on that arm's critical path wherever
   it runs and only `scan_pre` (1.6 ms) can hide it. Byte-identical
   throughout — the idea was sound, the arithmetic wasn't.
2. **Fusing per-file classification into the parse** (analysed, not built).
   `classify_all` (0.75 ms) and `bin.classify` (0.75 ms) re-walk all 245k
   section headers that parse already touched, so moving them into expand's
   per-file map looks free. It is blocked twice: `bald-layout-bin` depends on
   `bald-input`, not the reverse, and `classify_all` needs the COMDAT discard
   masks, which need every file parsed. Both are surmountable with work — but
   the walks are themselves memory-bound, so they would compete with expand
   for the same 22 GB/s rather than filling stalled cycles. Not attempted.

### The honest position

The remaining ~1.15x on the large links is bald sitting closer to this
machine's memory system than wild does, while doing 27% less total work. That
is not recoverable by scheduling; it needs **less memory traffic**, which
means a resolution design that does not scan every global's name bytes on a
cold link. The warm cache already does exactly that — and is why warm relinks
are 27% cheaper — so the shape of the answer is known; making it apply to
cold links is a design project, not a round.

### Also this round

- **`STT_FILE` symbols** (see the commit): comparing symbol types against GNU
  ld showed bald matching on FUNC (-283), OBJECT (-7) and NOTYPE (-27) but
  emitting **0 of 758 FILE symbols** — the source-file headings `nm` prints.
  Now 752, and 83,014 symbols total against GNU ld's 83,323: within 0.4% in
  every class. Cost neutral.
- **W5, musl and W8 profiled for the first time** (rounds 99-101 profiled only
  W6). W8 is structurally different: `resolve` 6.46 -> 8.06 and `layout.bin`
  1.60 -> **3.29**, because on gc links the discard masks are rewritten after
  resolve, so `bin_core` cannot be overlapped into the resolve window the way
  a non-gc link overlaps it. ~1.7 ms that W6 hides and W8 pays.
- A third **too-good-to-be-true measurement** caught: the STT_FILE change
  first measured 7% *faster*, which is impossible for a change that only adds
  symbols. Drift. Rebuilt from git, it is neutral. All three of this
  session's phantom results were caught by checking the number against a
  physical model of what the change could do — that check belongs in the
  protocol, not in hindsight.

## Update — 2026-07-25 (round 101): the profile was lying — and a parity bug behind it

Round 100 ended with "the rest is structural". It wasn't. Two real findings
followed, and neither came from reading more code: one came from questioning
the *measurement configuration*, the other from questioning whether the
benchmark comparison was *fair*.

### The profiling configuration hid 2-5 ms

Every `--stats` run in rounds 99-100 used `BALD_CACHE=0` — the perf-gate's
cold-link protocol. The default configuration, which every standings number
measures, was never profiled. With the cache on:

| | BALD_CACHE=0 | cache on (default) |
|---|---|---|
| `bin.merge_scan` | 1.0 - 1.8 ms | **3.0 - 7.1 ms** |

`record_mergescan` took the record-index mutex AND the records mutex **per
merge section**, from inside the scan's `par_iter` — 9391 sections x 2
contended locks across 16 workers. Batched into one lock pair after the
parallel pass: **futex syscalls 1144 -> 481** (contended waits 403 -> 94),
paired A/B W6 **0.966**, W8 **0.906**. Recording after the pass also makes
each file's section order deterministic, where it had been whatever order
the workers finished in.

Ledger rule: **any phase whose behaviour depends on `BALD_CACHE` must be
profiled both ways.** The gate's protocol is not the user's configuration.

### bald was the only linker keeping compiler temporaries

Asking why bald wrote 113,922 symbols where wild wrote 79,280:

| linker | `.LC*` symbols emitted | total symbols |
|---|---|---|
| GNU ld | 0 | 83,323 |
| mold | 0 | 92,572 |
| wild | 0 | 79,630 |
| **bald** | **32,002** | 114,264 |

The inputs carry 32,117 `.L`-prefixed local labels — assembler bookkeeping
(`.LC0` string constants, `.LFB`/`.LFE` frame bounds) that reaches an
object's symtab only because debug info or cross-section relocations
reference it. Every other linker drops them; bald copied them through. That
was 28% of its symbol table, ~971 KB of output, and a visible `nm`
difference against every other toolchain. Now 82,262 symbols against GNU
ld's 83,323 — within 1%, where it had been 37% over. Ir **-1.1% W6, -0.9%
W8**; output 50.27 -> 49.30 MB.

### Which exposed a real cache bug

Regenerating the references produced two different outputs from one binary.
That looked like nondeterminism. It was not: **the null-link proof never
included the linker itself**. It validates every input file's identity,
every library-search probe, the command line and the output's own stat — but
said nothing about the binary that produced the output. Upgrade bald, relink
unchanged sources, and the build keeps the PREVIOUS bald's output. Any
developer switching linker builds hits this; it is not a benchmark artifact.

The executable's size and mtime now fold into the args hash — the same
stat-based standard the cache already applies to inputs, one syscall at
startup. Verified both directions: a changed linker forces a full relink, an
unchanged one still null-links in 0.37 ms.

### Also shipped

`.init_array`/`.fini_array` contributions were found by scanning every
placement of every file once per target section — 245k sections walked twice
to collect a few dozen entries. Now one pass, and none at all when the
output has neither array. Ir -0.2%; the wall effect is inside this host's
noise floor, so the Ir number is the claim.

### Falsified this round

- **NSH = 16 for fragment dedup**: *slower* (1.34 -> 1.6-2.2 ms). Each shard
  walks every section regardless of whether it owns fragments there, so
  doubling the shard count doubles the empty visits. This also closes the
  question round 100 deferred on output-layout grounds — for a better reason.
- **Restricting shards to non-empty sections**: instructions flat, wall a
  wash at the min. Reverted.
- **Prefetching symbol names in the symtab scatter**: no win. Within a unit
  the names are already in string-table order, so the hardware prefetcher
  has them; it is not the pointer chase it looks like.
- **PGO retrain** after this round's changes: paired 1.021 (W6) / 1.025 (W8)
  — slightly worse. The committed profile was already adequate; restored.
- **The 906 KB output-size gap vs wild** (`.text` +795 KB): real, but it is
  41,625 input sections with 323 KB of alignment padding, and bald's output
  (49.30 MB) now sits between wild's (48.39) and mold's (50.66) — bald is not
  the outlier, and closing it would buy ~0.07 ms of write time. Closed on
  payoff, not principle.

### A measurement error worth recording

Comparing cache-on against cache-off as two back-to-back *batches* showed a
12 ms difference. Interleaved, sample by sample, it is a wash. That is
exactly the drift trap round 94 documented, committed again by the same
person who wrote it down. The interleaving discipline is not optional on a
host with background load.

### Standings

| workload | bald | wild | mold |
|---|---|---|---|
| musl static | **2.98** | 5.31 | 5.07 |
| W1 many-object | **8.62** | 14.02 | 13.58 |
| W5 C++ -g | **6.44** | 9.01 | 9.55 |
| W6 mold self-link | 27.31 | **23.32** | 53.60 |
| W8 + --gc-sections | 28.21 | **23.10** | 53.41 |

Per-phase at 16 workers (min of 15, cache on), with what bounds each:

| phase | ms | bounded by |
|---|---|---|
| expand | 4.40 | memory bandwidth over 53 MB of string tables |
| extract | 1.21 | archive fixpoint, serial by nature — **still unexamined** |
| resolve | 6.46 | `bin.fold` 2.62 (merge scan + fragment dedup), `phase2` 1.67 |
| layout | 3.74 | `bin` 1.60, `shape` 1.37 (serial dynsym/dynstr build) |
| write | 8.19 | at the fault floor: the join writes ~54 MB, floor ~4.6 ms/50 MB |

## Update — 2026-07-25 (round 100): the floors, measured — and one of them was wrong

Round 99 closed the many-core gap from 1.59x to 1.23x. This round asks the
question that should precede any further grinding: **which phases still have
room, and which are already at the machine's floor?** Three microbenchmarks
answer it, and they are checked in (`perf/floors/`) so the next round does not
re-derive them.

Shipped first: **the auto-export Bloom build, parallelized** (see the commit).
A serial walk over all 62k globals — two dependent cache misses each — was
1.8-2.1 ms, the largest single item left in the mold self-link once the write
phase was fixed. Bit-sets are idempotent, so relaxed atomic ORs give a
bit-identical map. 1.8-2.1 -> 0.31 ms; `scan_pre` 3.2-5.8 -> 1.6-1.7 ms.
Paired A/B: W6 **0.955**, W8 **0.962** (W5 has no DSOs, so the path never runs
there — correctly unaffected).

### The floors

**Output copy: at the floor.** A bare 50 MB parallel memcpy in 64 KB pieces
into a fresh shared file mapping (`perf/floors/output-copy-floor.c`):

| threads | 1 | 8 | 16 | 24 |
|---|---|---|---|---|
| cold (fresh pages) | 24.3 | 5.33 | **4.60** | 9.02 |
| warm (already faulted) | — | 3.34 | **2.70** | 2.36 |

bald's whole content copy is 4.85 ms against a 4.60 ms cold floor. The 1.9 ms
cold/warm difference is the kernel's fault path — allocate a page, zero it,
then let us overwrite it — and **no arrangement of populate threads recovers
it** (below). Note also that 24 threads is *worse* than 16 cold and better
warm: fault contention, the same effect that made 32 workers a loss in
round 99.

**Input loading: two harness traps in one measurement, and the corrected
answer.** This took three attempts and both wrong versions are worth keeping,
because each pointed at a different wrong conclusion.

*Attempt 1* said open+mmap+touch of W6's 707 inputs cost 4.17 ms
single-threaded and got *worse* with threads — "expand is at the kernel
floor." But the microbenchmark **unmapped each file and bald never does**: it
keeps every input mapped for the life of the link, so the number priced in
work the linker does not do.

*Attempt 2*, with the unmap removed, said 0.48 ms — "the kernel half of
expand is half a millisecond, so its 4.12 ms is bald's own parse work, a
target." That was published here and it was **nonsense**: the input paths in
the response file are relative to mold's build directory, attempt 2 ran from
the worktree, **every `open` failed and the loop measured an empty file
list**. The giveaway was a later run of the same shape claiming 154 MB
touched in 0.44 ms — 350 GB/s, which no machine here can do. A floor that
looks too good is a bug, not a floor.

*Attempt 3*, correct cwd, 707 files that actually open, 154 MB:

| threads | 1 | 8 | 16 |
|---|---|---|---|
| open+mmap+touch every page (no munmap) | 8.24 | 2.69 | **2.18** |
| same, with munmap | 10.29 | — | 6.33 |
| touch every cache line of every input byte | 19.48 | 7.69 | **7.02** |

bald's `expand` is 4.12 ms at 16 workers, between the 2.18 ms cost of merely
mapping and faulting the inputs and the 7.02 ms cost of touching all of them.
It is **bandwidth-bound on the string tables, and close to its floor** — the
707 objects carry 15.7 MB of section headers, 6.8 MB of symtabs and **53.2 MB
of string tables**, and parse must scan a name per global symbol and per
section. That also explains the phase's 6.4x scaling: it saturates memory
before it saturates cores. The remaining ~1.5 ms would have to come from
reading fewer name bytes, which a cold link cannot avoid (the warm cache
already serves exactly these tables — that is what it is for).

Two ledger entries, then. **A floor measurement must do exactly what the
program does and nothing more** (attempt 1's extra munmap was most of the
number). And **a microbenchmark fed relative paths must be run from the
directory they are relative to** — attempt 2 measured nothing at all and
reported it as a result, which is worse than measuring the wrong thing.
`MAP_POPULATE` was also compared under attempt 2's broken conditions; that
comparison is withdrawn, not replaced.

**Harness noise floor.** A vs A, the same binary twice, n=21 paired:

| workload | min ratio | median ratio | paired median |
|---|---|---|---|
| W6 | 0.997 | 0.998 | 1.004 |
| W5 | 0.958 | 1.034 | 1.013 |
| musl | 0.977 | 1.020 | 0.997 |

On this (busy) host the large links resolve ~1%; the small ones only ~3-4%.
Every claim in rounds 99-100 clears its workload's floor — and it is why the
populate-crew result below was rejected rather than banked.

### Falsified

- **A 3-thread populate crew** sharing a cursor alongside the copy, replacing
  the single trickle thread: paired 1.018 on W6, 0.969 on W8 — inside the
  noise floor. Removed, along with round 99's `BALD_POPULATE=2` eager path.
  Both fail for the same reason: the kernel serializes the fault path, so
  threads on our side buy nothing.
- **Huge pages for the global bump allocator's region** (`MADV_HUGEPAGE` on
  the 8 GiB reservation; THP here is `madvise`-only, so it never got them):
  W6 0.997, W5 1.004, musl 1.023 — neutral to slightly worse, and the fault
  counts barely moved (expand 6682 vs 6840). The census explains why, and it
  matters beyond this experiment: **bald's page faults are overwhelmingly
  file-backed** — input mappings and the output mapping — which THP does not
  cover on ext4 or tmpfs. Round 66 blamed the container's missing THP for the
  scaling ceiling; round 99 showed the ceiling survives on a host that grants
  THP, and this is the mechanism. Huge pages were never the lever.

### Where the remaining 1.24x is

Per-phase at 16 workers on W6, with what each is bounded by:

| phase | ms | bounded by |
|---|---|---|
| expand | 4.12 | memory bandwidth over 53 MB of string tables (map+fault alone is 2.18) |
| extract | 1.24 | archive fixpoint, serial by nature |
| resolve | 5.68 | merge scan 1.0 + fragment dedup 1.1 (8 shards) |
| layout | ~4.3 | bin_finish 1.4-2.1, scan_pre 1.6 |
| write | 8.87 | fault floor (copy 4.85 vs 4.60), symtab 1.4, unmap 1.0 |

wild's own `--time` output sums to ~30 ms of phase work for a 22 ms link: it
overlaps ~8 ms. bald's phases are separated by hard barriers and sum to what
it costs. That, not any single loop, is the remaining gap — closing it means
pipelining input loading into resolution, which is a design change, not a
round.

Standings, interleaved, n=15, output on tmpfs:

| workload | bald | wild | mold |
|---|---|---|---|
| musl static | **3.02** | 5.31 | 5.17 |
| W1 many-object | **8.62** | 14.02 | 13.58 |
| W5 C++ -g | **6.38** | 9.84 | 9.59 |
| W6 mold self-link | 27.05 | **21.81** | 51.69 |
| W8 + --gc-sections | 27.67 | **21.92** | 51.87 |

New tooling, so none of this has to be rebuilt next time: `scripts/bench-ab.py`
(paired interleaved A/B of two binaries, outputs executed),
`scripts/bench-stand.py` (interleaved standings vs wild and mold), and
`perf/floors/` (the two microbenchmarks above).

## Update — 2026-07-25 (round 99): the many-core host — bald's scaling ceiling, found and partly fixed

First measurements on a **big box**: i9-14900K (8 P-cores + 16 E-cores, 32
logical), 125 GB RAM, THP in `madvise` mode, output on tmpfs. Every number
below is interleaved (round-94 protocol), n=15-25, outputs executed. Caveat
stated up front: this host runs a live desktop (~2.5 cores of Chrome/Electron
and another agent throughout), so medians wander and only mins and *paired*
ratios are trustworthy. Every accepted change here was judged by paired A/B
plus a single-threaded callgrind Ir check, never by a bare median.

**bald arrived at this box losing the large links for the first time.**

| workload | bald before | wild | verdict then |
|---|---|---|---|
| musl static | 4.24 | 5.14 | bald 1.21x |
| W1 many-object | 10.04 | 14.77 | bald 1.47x |
| W5 C++ -g | 8.59 | 10.41 | bald 1.21x |
| W6 mold self-link | 38.44 | 24.24 | **wild 1.59x** |
| W8 + --gc-sections | 40.21 | 25.10 | **wild 1.60x** |

The scaling curve says why, and it is not a work-volume problem:

| threads | 1 | 2 | 4 | 8 | 16 | 24 | 32 |
|---|---|---|---|---|---|---|---|
| bald W6 | 107.5 | 66.6 | 49.3 | 39.4 | 35.7 | 36.8 | 41.1 |
| wild W6 | 136.4 | 74.9 | 44.5 | 29.9 | 23.1 | 21.8 | 22.2 |

Single-threaded bald still wins by **1.27x** — the instruction arc is intact.
bald tops out at **3.0x and then goes backwards**; wild reaches 6.25x. The
entire deficit is parallel efficiency.

**Round 66's THP alibi is dead.** That round deferred this work with "on hosts
that actually grant huge pages the fault count drops ~500x — re-measure there
before touching this again." This host grants them (`AnonHugePages: 38912 kB`
during a link, against the container's pinned 0). The ceiling is unchanged.
THP was never the cause.

Three real causes, measured:

1. **Serial tails invisible at 4 cores.** At 32 threads `write.open+jobs` (the
   copy-job build) cost 3.26 ms — *more* than its own single-threaded 2.07 ms.
   `write.tail_side`, `layout.shape`, `shape.merge+classify` and `extract` all
   sat at or below 1.0x. Roughly 10 ms of a 31 ms link was not scaling at all.
2. **The idle-worker spin tax.** `strace -c` on one W6 link: **4,209
   `sched_yield` at 8 threads, 16,211 at 32.** Every short serial stretch has
   the other workers spinning and yielding around it, which is exactly why the
   serial stretches got *slower* as the pool grew. Parallel bald burns 3-4x the
   CPU of serial bald at 32 threads (round 66 measured +15% at 4).
3. **The output copy is at the platform floor, not bald's.** A standalone
   50 MB parallel memcpy into a fresh shared file mapping (`bwtest.c`, 64 KB
   pieces like copy jobs) costs **4.16 ms at 16 threads** on this box — 24.3 ms
   at 1 thread, 5.26 ms at 32. bald's whole content copy is 4.76 ms. The write
   phase is fault-bound, one trap per 4 KB page with the kernel zeroing each
   before we overwrite it, and there is ~0.6 ms available there, not 4.

### Shipped

- **`build_jobs` parallelized** — a counting sort: per-file job lists and
  per-output-section counts in parallel, a prefix pass for exact destination
  slots, then a parallel scatter straight into the flat list. Replaces the
  serial push-into-buckets-then-append. 3.26 ms -> 1.34 ms, and it is *cheaper
  single-threaded too* (the bucket vectors' growth and the append copies are
  gone): W6 Ir -3.4%, W8 -3.9%, W1 -2.7%, W5 -2.0%.
- **Global symbol compaction parallelized** — the count-then-push pair over
  every global was ~1 ms of serial critical path and the reason
  `collect_symtab` scaled only 2.1x. Same counting-sort shape. 2.08 -> 1.39 ms.
  Origin recording now allocates only under `--incremental`.
- **Worker-pool policy (`crates/bald/src/pool.rs`)** — one worker per physical
  core (inferred from a single sysfs read; a per-CPU topology walk costs
  ~150 us of syscalls, 5% of a 3 ms musl link, so the measurement must not cost
  more than it saves). Hosts with <= 8 logical CPUs keep every CPU, so the
  4-core CI container is untouched. Paired A/B of 16 workers vs 32, wall ratio:
  **musl 0.72, W5 0.77, W7 0.72, W1 0.83, W6 0.84, W8 0.86** — every workload,
  small and large. The plateau runs from ~16 to ~24 workers (16 vs 24 is a tie,
  12 is 2-6% worse), so the policy only has to land inside it.
- **`--threads=N` / `--no-threads`** accepted, as mold and lld spell them.
  Previously an unknown-flag bail: a build system passing `--threads=8` failed
  the link outright.
- **PGO retrained** after reshaping those two hot functions (round 64's rule).
  Worth another ~5% on W6/W8. `scripts/pgo-corpus.sh` also had one session's
  hardcoded scratchpad path baked in, which made it unrunnable anywhere else;
  it now takes `$BALD_SCRATCH` or a temp dir.

Standings after, same protocol:

| workload | bald | wild | mold | verdict |
|---|---|---|---|---|
| musl static | **3.02** | 5.31 | 5.17 | bald **1.76x** |
| W1 many-object | **8.62** | 14.02 | 13.58 | bald **1.63x** |
| W5 C++ -g | **6.50** | 9.99 | 9.70 | bald **1.54x** |
| W6 mold self-link | 28.50 | **23.21** | 50.41 | wild 1.23x |
| W8 + --gc-sections | 29.98 | **21.97** | 54.12 | wild 1.36x |

Honest summary: the small and mid links now win by a wider margin than they
ever did on the 4-core box, and **the large links are still losses** — the gap
closed from 1.59x/1.60x to 1.23x/1.36x, it did not flip. bald leads mold on
every row.

### Falsified this round (so nobody re-treads them)

- **Eager parallel populate of the output map** (`MADV_POPULATE_WRITE` fanned
  over the pool before the copy, instead of the single trickle thread): 36.5 ms
  vs 33.6 ms on W6. The 4-core-era verdict survives a 32-core host. Reverted.
- **Deferring the output `munmap` into the teardown child** (`mem::forget` on
  the mapping, ~1.2 ms of the critical path): **breaks every "link then run"**.
  A writable shared mapping holds the inode's writecount, so the linked binary
  gets `ETXTBSY` while the child lingers. The benchmark harness caught it on
  the first run. The unmap stays on the critical path and now carries a comment
  saying why.

### Harness traps found (ledger)

- **callgrind Ir is only box-independent at a fixed thread count.** rayon's
  spin instructions land in the count: the musl link measures **5.7M Ir at 1
  thread and 216.8M at 32**. `scripts/perf-gate.sh`'s committed baselines are
  therefore unreproducible on a many-core host — and doubly so because the
  corpus itself is regenerated per machine (different gcc, different musl
  `libc.a`, different mold checkout), so the *inputs* differ too. Ir comparisons
  must pin `RAYON_NUM_THREADS=1` and compare two binaries on ONE machine's
  corpus; the checked-in numbers are the container's and were left alone.
- **The W6/W8 response files carry their own `-o mold`.** A harness that puts
  its `-o` before `@rsp` silently relinks mold's build tree instead of writing
  its own output — it replaced the mold binary the benchmark then measured.
  `-o` goes last.
- **`lto_relink_never_takes_the_null_path` failed for want of lld**, which the
  test passes as an inert `-fuse-ld=lld` (clang rejects the flag outright when
  lld is absent). Now a loud skip like its neighbours.

### Next, in order

The write phase is at the platform floor; the remaining scaling deficit is
spread across `expand` (~6 ms, 4.2x), `resolve` (5.9 ms, 4.6x — `bin.fold` is
2.2 ms at 2.4x), `layout` (5.0 ms, 2.9x — `layout.shape` 1.5x with
`shape.merge+classify` flat at 1.0x) and `extract` (1.5 ms, 1.8x). Underneath
all of them is the structural difference: bald's phases are separated by hard
barriers, so every serial stretch idles (and spins) the whole pool, while wild
overlaps loading with layout. Closing the last 1.2-1.4x on the large links
likely needs that overlap, not more micro-parallelism.

## Update — 2026-07-23 (round 98): capability soak — found + fixed a latent RELR bug

Consolidation round after the ICF/RELR/compress sprint: a combination matrix
(base, icf, relr, zlib, zstd, and every pairing up to icf+relr+compress) on a
`-g -fPIE` C++ program that exercises all three — template instantiations to
fold, function-pointer/string tables for relative relocs, DWARF to compress.
Each combo is run under ASLR, checked for determinism (two links
byte-identical), gdb line info, and bfd loadability.

**The soak earned its keep — it caught a real bug no single-feature test saw.**
Every RELR binary bald has produced since round 91 was **rejected by every
bfd-based tool** — `gdb`, `objdump`, `strip`, `addr2line` all said "file format
not recognized" — even though the kernel loaded and ran it perfectly (10/10
under ASLR, which is all round 92 checked). Cause: the `.relr.dyn` section
header had `sh_entsize = 0`; bfd requires `SHT_RELR` sections to carry
`sh_entsize = 8` (as RELA=24, REL=16 do) and rejects the WHOLE file otherwise.
The kernel maps via program headers and never reads section headers, so only a
bfd tool exposes it — and RELR outputs aren't in the byte-identity refs, so the
gate never saw it either. readelf even *masked* it, printing the corrected `08`.
One-line fix: `SHT_RELR => (0, 0, 8)` in the shdr builder. This is why the
combination soak matters: a feature can be "correct" by every runtime check and
still emit a toolchain-hostile file.

After the fix all 11 combinations pass — run=42, deterministic, gdb+objdump
clean — including all three features stacked (icf + RELR + zlib/zstd). The RELR
static-pie test now asserts `objdump -h` accepts the binary so this can't
regress. Suite 172 tests 0-fail; refs W5/W6/W8 byte-identical; gate green (the
one-arm change needed no retrain).

## Update — 2026-07-23 (round 97): --compress-debug-sections=zstd

Adds the zstd variant (`ELFCOMPRESS_ZSTD`) alongside round 96's zlib. The flag
became a mode (`DebugCompress::{None,Zlib,Zstd}`); the layout/writer machinery
is shared — only the encoder and the `Chdr.ch_type` differ. `zstd` picks the
`ELFCOMPRESS_ZSTD` header and a zstd stream, `zlib` the deflate one.

**Stayed C-free.** bald already decompresses zstd INPUT sections via `ruzstd`
(pure Rust). ruzstd 0.8.3 gained a pure-Rust ENCODER (`encoding::compress_to_vec`),
so zstd output reuses a crate already in the tree — no `zstd-sys`/C toolchain,
matching bald's no-`-sys`-deps stance (only `libc` for syscalls).

**Tradeoff, stated honestly.** ruzstd's `Fastest` (≈ zstd level 1) is a basic
encoder — its ratio trails miniz's zlib level 6. On sqlite `-g`: plain 4.09MB,
zlib 2.57MB (−37%), zstd 3.08MB (−25%). So zstd here is for format
compatibility / faster decompression (and matching a toolchain that expects
zstd debug), NOT the best ratio; zlib stays the size-optimal choice until a
stronger pure-Rust zstd level lands. Both honor the only-if-smaller gate.

**Validation.** Both formats deterministic (fixed level → byte-identical across
runs). readelf/gdb (binutils 2.42 / gdb 15.1, both zstd-aware) decode the ZSTD
sections back to DWARF **byte-identical to the uncompressed build**; sqlite `-g`
zstd links and runs. Suite 172 integration tests 0-fail (new zstd roundtrip +
determinism test; the zlib tests still assert `.debug_info` AND `.debug_str`).
Refs W5/W6/W8 byte-identical (off by default). corpus-check OK. Gate green
after the routine PGO retrain (the mode enum + zstd branch shifted codegen;
w1/w6/w8 were +1.5–2.2% stale, back to ≤+0.4%).

## Update — 2026-07-23 (round 96): --compress-debug-sections=zlib — new capability, shipped

A capability wild/mold/gold have and bald didn't: compress output `.debug_*`
sections into the ELF `SHF_COMPRESSED` (zlib) format. `-g` builds are huge;
this cuts them substantially. Opt-in via `--compress-debug-sections[=zlib]`
(was a silent no-op stub); unsupported algorithms (zstd, the deprecated
`.zdebug_` zlib-gnu) fall back to no compression.

**The circularity, resolved cheaply.** A debug section's compressed size
depends on its *relocated* content, and that size shifts every later file
offset — the same size↔offset knot as RELR. But debug sections are NON-ALLOC
(`sh_addr == 0`), so compression changes **no virtual address and no relocated
byte of any section** — cross-debug references are section-relative offsets,
not file offsets. That means **no second layout pass** (unlike RELR): lay out
once, then `compress_debug_sections` assembles each section's fully-relocated
bytes (the same copy + `apply_relocations` the writer does, into scratch),
deflates it, and — only when it shrank (GNU ld's rule) — rewrites the section
to `Elf64_Chdr ++ zlib-stream`, sets `SHF_COMPRESSED`, and re-flows just the
non-alloc file-offset suffix. The writer skips copy jobs for those sections and
drops the prebuilt blob in; the shdr builder, `symtab_off`, and `e_shoff` all
re-derive from the shrunken `file_data_end` automatically — the tuned write
concurrency is untouched.

**Merge sections too.** `.debug_str`/`.debug_line_str` are `SHF_MERGE` string
sections with no copy jobs — their bytes come from the deduplicated-fragment
loop, not `apply_relocations`. `compress_debug_sections` assembles those the
same way the writer's merge loop does (owning occurrence of each fragment, no
relocations) into the scratch buffer, so the compressed content matches
byte-for-byte; the writer's merge loop then skips compressed targets. Since
`.debug_str` is usually the largest debug section, this roughly doubles the
win on C++: the probe went 119K→95K with job-sections only, 119K→60K
(**−49%**) with `.debug_str` included.

**Validation.** Determinism (fixed zlib level → byte-identical output across
runs — the trust invariant holds). readelf transparently inflates the sections
and the decoded DWARF is **byte-identical to the uncompressed build** (strings
included); gdb resolves functions and line info; sqlite links, runs SQL +
integrity check. Size: `-g` C++ probe 119K→60K (−49%); sqlite `-g`
4.09MB→2.57MB (−37%). Suite 171 integration tests 0-fail (2 new: roundtrip
asserting `.debug_info` AND merge `.debug_str` compress, + determinism). Refs
W5/W6/W8 byte-identical (compression off by default). corpus-check OK. Gate
green (the round's first cut needed the routine PGO retrain after `build_jobs`
gained a `record` flag — w1/w6/w8 were +1.6–2.0% stale, ≤+0.2% retrained; the
merge extension needed no further retrain).

## Update — 2026-07-23 (round 95): W8 diet — investigated, no shippable Ir win (falsification)

Profiled W8 to find the "gc-sections gap." Two findings, one of them a
retraction of my own premise:

1. **W8 is not `-ffunction-sections`-heavy — it's just `--gc-sections`.**
   Function-by-function, W8 and W6 are *identical* on the shared work
   (parse_impl 45.1M both, scan_file, apply_relocations, nul_len_avx2 all
   equal): same input objects. W8's entire +80M Ir over W6 is the liveness
   mark/sweep. So there is no per-section-count blowup to diet; the earlier
   "10× sections" guess was wrong.

2. **The gc path is Ir-tight; the one available micro-opt is contention-only,
   invisible to the Ir gate, and unmeasurable on this box.** The gc cost is a
   dense targets-table build (23M — resolve every referenced global to its
   defining section, via `mid.peek_def` because gc runs *overlapped* with
   `resolve_finish`, so the final resolution isn't available to read) plus a
   compact-edge drain (10.5M). Both are inherent. The only lever found was a
   test-before-test-and-set in `Live::mark` (skip the atomic RMW when the bit
   is already set — correct because marking is monotone). Measured on
   identical builds it *adds* +112K Ir (+0.02%): under single-threaded
   callgrind there is no contention to avoid, so the extra relaxed load is
   pure overhead. Its real benefit — less cache-line ping-pong on hot targets
   during the parallel drain — only exists on many-core hardware and is
   sub-millisecond against this 4-core box's ~80ms wall-clock noise. Not
   shipped: an unmeasurable change that raises the gate's Ir is the wrong
   trade under this project's discipline.

Net: **no W8 Ir win banked.** Combined with round 94 (bald is at wall-clock
parity with wild on W8), the honest conclusion is W8 needs no diet — its cost
is fundamental `--gc-sections` work and bald is already competitive. Recorded
so a future round doesn't re-chase it. The measurable opportunity remains where
the margin is real: bald's reproducible ~35–40% lead over wild on small /
many-object links (musl, W1).

## Update — 2026-07-23 (round 94): standings CORRECTION — round 93's large-link numbers were measurement artifacts

Round 93 is wrong and this retracts its headline. Re-measuring with a proper
**interleaved** harness (alternate bald/wild per sample, unique output path
every run so nothing can null-link, 25 samples) tells a different, honest story.

What round 93 got wrong:
- **"W6 bald 5.6ms, 12× win" was an artifact.** Unreproducible — every clean
  cold W6 link is ~80–100ms (matches the `--stats` phase sum and the fork
  parent-return time). The 5.6ms run even reported its output as BROKEN. The
  best-of-N harness latched onto a transient fast/broken run and I read it as a
  real time. Rule (again): a wall-clock number that contradicts the phase-sum
  is an artifact, not a win.
- **The large-link margins vs wild are inside the box's noise**, exactly the
  round-75 warning. Interleaved W6: bald min 96 / median 173ms vs wild min 99 /
  median 176ms — a dead heat, and the 96→173ms spread on ONE linker dwarfs any
  bald-vs-wild gap. Non-interleaved batches (all-bald-then-all-wild) drift with
  system load and manufactured both round 93's fake win AND a fake 10–25% loss I
  saw mid-investigation. Only interleaving cancels that drift.

What actually holds up (interleaved, margin exceeds noise, reproducible):

| workload            | bald (min/med)   | wild (min/med)   | verdict |
|---------------------|------------------|------------------|---------|
| musl static         | 6.6 / 7.7 ms     | 10.0 / 11.3 ms   | **bald wins ~35%** |
| W1 many-object      | 17.9 / 19.3 ms   | 29.3 / 33.0 ms   | **bald wins ~40%** |
| W5 C++ archive      | 23 / ~60 ms      | 20 / ~30 ms      | noise-bound (bald higher variance) |
| W6 mold self-link   | 96 / 173 ms      | 99 / 176 ms      | **parity, within noise** |
| W8 gc-sections      | ~95 / ~110 ms    | ~76 / ~82 ms*    | not resolvable by wall clock here |

Honest conclusion: **bald decisively beats wild on small/many-object links;
on the large mold-scale links the two are indistinguishable by wall clock on
this shared THP-less container.** Round 93's "leads 4/5" is withdrawn.

Consequence for the "W8 diet": chasing a wild wall-clock gap on W8 is not
validatable here — there is no reliable gap to close. The box-independent
lever that IS meaningful is bald's own **instruction + fault count** (what the
perf-gate tracks). W8 is bald's heaviest workload (546M Ir; write phase alone
~13k page faults, ~10.9MB of per-section layout allocation from
`-ffunction-sections`), so an Ir/fault diet there is real work with a
measurable target — just measured by callgrind/`--stats`, never by racing
wild's wall clock on this machine. (*W8 wild numbers are non-interleaved and
carry the same noise caveat.)

## Update — 2026-07-23 (round 93): standings re-check vs wild — bald leads 4/5, W8 the exception
### (RETRACTED by round 94 — the large-link numbers below are measurement artifacts; see above.)

First full wall-clock standings since ICF (84–90) and RELR (91–92) landed.
Production defaults (each linker's own fork/exit trick counted — we measure the
latency the build observes), best-of-N cold, output + bald cache removed each
run so bald cannot null-link (round-63 trap). Cross-linker Ir was tried and
rejected: wild and mold each fork a worker, so a single callgrind summary
can't capture their total and the comparison isn't apples-to-apples.

| workload (real inputs)            | bald   | wild   | mold   | winner |
|-----------------------------------|--------|--------|--------|--------|
| W1  many-object static            | 19.3ms | 30.9ms | 33.1ms | **bald** |
| W5  C++ -g archive (301 objs)     | 20.9ms | 26.3ms | 31.7ms | **bald** |
| W6  mold self-link (dynamic/DSOs) | ~5.6ms | 70.6ms | 128ms  | **bald** (12×) |
| W8  mold + -ffunction-sections/--gc-sections | 101ms | **83ms** | 121ms | wild |
| musl static archive               | 7.1ms  | 11.1ms | 10.6ms | **bald** |

bald leads four of five, crushingly on W6. Every bald output was executed
(W6/W8 self-linked mold runs `--version`; W8 is byte-identical to its ref).

**The W8 gap is real and it's teardown/fault-bound, not link work.** bald's W8
*instruction* count is at baseline (perf-gate +0.4%), yet it trails wild in
wall clock. The tell: bald `--no-fork` on W8 is **372ms** vs its 101ms default
— ~271ms of that is teardown (munmap/free) the fork trick defers to the child.
`-ffunction-sections` explodes the input into ~10× as many sections, so the
link builds and then must tear down an order of magnitude more allocations;
on this THP-less box that teardown is page-fault-dominated (rounds 66/81), and
the fork only *hides* it from the parent — the machine still pays it. wild lays
the same link out with far less allocation churn. This is distinct from the
round-75 "within noise" reading: the min AND median separate cleanly, and the
`--no-fork` 4.5× gap is unambiguous.

Next target: **close W8** by cutting allocation/fault volume under
`-ffunction-sections` (fewer, larger arena allocations; less per-section
bookkeeping to free), so the machine — not just the parent — sees the win.

## Update — 2026-07-23 (round 92): RELR layout + writer integration — shipped

The round-91 encoder now has its layout and writer. `-z pack-relative-relocs`
(and `--pack-dyn-relocs=relr`) packs a PIE's `R_*_RELATIVE` relocations into
`.relr.dyn` (DT_RELR) instead of `.rela.dyn`. Opt-in; every fast path and the
default output are byte-for-byte unchanged (W5/W6/W8 refs still identical).

**The two-pass, as blueprinted.** `.relr.dyn` sits in a RO segment before its
RW targets, so its size shifts the very addresses it encodes — but the encoded
word count is shift-invariant (all targets move uniformly). `bald_layout::compute`
lays out once with `.relr.dyn` sized 0, calls the shared `relr_addresses` walk +
`encode_relr` to get the word count, then re-lays-out with the exact size. The
size hint rides out-of-band in an `AtomicU64` on `Options`, so `build` /
`build_dynamic_shape` keep their pre-RELR signatures — the non-RELR path is one
pass, unchanged. `relr_addresses` (in bald-reloc) is THE single source of which
sites are relative, feeding both the sizing pass and the writer so a
count/emit mismatch is impossible. glibc's loader gate is honored: a dynamic exe
or `.so` using DT_RELR carries a bare `GLIBC_ABI_DT_RELR` verneed (so an old
loader refuses rather than mis-relocating); static-pie self-relocates and needs
none. If the marker is required but no linked DSO provides it, RELR falls back
to `.rela.dyn`.

**The ThinLTO trap — a `Vec` field cost +196K instructions on musl.** First
integration passed every correctness check but blew the perf gate: musl +4.3%,
entirely a single glibc `__memcpy_avx_unaligned_erms` (+195,755 Ir) in
bald-input's archive-copy path — even though musl is a static link that runs
ZERO RELR code. A field-by-field bisection pinned it: adding
`provided_versions: Vec<&'static [u8]>` to `SharedObject` (a struct bald-input
never even names) perturbed ThinLTO's whole-program codegen enough to flip that
memcpy from inlined-SIMD to a glibc call. The field's *init* never runs on a
static link — the compiled type change alone did it. Fix: store the one bit
actually needed, `provides_relr_ver: bool`, computed at parse time. musl
returned to the baseline exactly (memcpy 544K, was 739K). The broader w1/w6/w8
staleness from the new dynamic-shape code was the routine PGO retrain (the
profile predated the code). Ledger rule reaffirmed: **grow a hot shared struct
by a `Vec` and you gamble the whole binary's codegen — carry the minimal type.**

Gate green, no baseline ratchet: w1 +0.3%, w5 +0.2%, w6 +0.5%, w8 +0.4%,
musl +0.0%, w6null +0.1%.

**Validation.** Suite 169 integration tests 0-fail (3 new RELR: static-pie,
dynamic-pie-with-marker, shared-lib-dlopen — each links via the gcc driver and
runs, the executables 10/10 under ASLR). Encoder property tests (round 91)
intact. Refs W5/W6/W8 byte-identical. corpus-check OK. Size win confirmed: the
static-pie probe's `.relr.dyn` is 296 bytes vs the 528-byte `.rela.dyn` it
replaces, and the test asserts `.relr.dyn < .rela.dyn` on every build.

## Update — 2026-07-23 (round 91): RELR compact relative relocations — encoder + integration blueprint

RELR (DT_RELR) packs a PIE's `R_*_RELATIVE` relocations into a bitmap
(~1 bit each vs 24 bytes). The opportunity is large: a `gcc -static-pie`
probe carries 1,117 relative relocs; the mold binary carries **60,028**
— ~1.4MB of `.rela.dyn` that RELR shrinks ~99%. Every modern distro
ships PIE, so this is a real win.

**Landed (round 91):** the algorithmically tricky core — `encode_relr`
(address word + greedy 63-slot bitmap words) and the DT_RELR/RELRSZ/
RELRENT/SHT_RELR constants — with 8 property tests: round-trip against a
loader-model decoder, and the **shift-invariant word-count** property.
Confirmed the hard prerequisite: bald's apply already writes the value
in-place (`R_*_64` = S+A even in PIE, slot content == addend), so RELR
needs NO apply changes. Also confirmed bald's existing relative-reloc
handling is correct — dynamic-PIE and real `gcc -static-pie` outputs run
correctly under ASLR across many runs.

**Deferred (round 92), with the plan fully mapped:** the layout+writer
integration has one real hazard — a circular dependency. `.relr.dyn` is
read-only and precedes its RW-data targets, so its size shifts the very
addresses its content encodes. The resolution (proven safe by the
shift-invariance property): all relative-reloc targets live in ONE
segment (the RW/RELRO data segment), and `.relr.dyn` is in a different
(RO) segment before it, so its size shifts every target UNIFORMLY —
leaving the encoded word count invariant. Integration therefore needs a
localized two-pass inside `assign_addresses`: (1) place with `.relr.dyn`
sized 0, (2) collect relative-reloc addresses + encode → word count N
(correct despite wrong absolute addresses), (3) set `.relr.dyn` = N*8,
(4) re-run the placement loop for correct final addresses. Plus: one
shared `relr_addresses(...)` walk feeding the sizing pass AND the writer
(the existing code warns a count/emit mismatch corrupts `.rela.dyn` —
RELR must not add a second such fault line), `-z pack-relative-relocs` /
`--pack-dyn-relocs=relr` args, DT_RELR emission, and `.rela.dyn` keeping
only the non-relative relocs. Acceptance: static-PIE + dynamic-PIE
through the real loader under ASLR, and the size-win measurement.

Split deliberately: RELR is security-critical (a subtly wrong bitmap =
ASLR crashes), so the encoder ships proven-correct first and the layout
surgery lands against it rather than debugging algorithm and integration
together.

## Update — 2026-07-18: input loading + pipeline overhaul

Same-day interleaved A/B (old bald vs new bald alternating on the same
box, 60 runs each, Workload 1 at 2000 objects): **min 16.1 → 12.6 ms,
median 18.3 → 14.3 ms — ~22% faster end to end**. The absolute numbers in
the tables below predate this change and were taken on a quieter day, so
they are not directly comparable; the ranking stands (re-verified: bald
still leads Workloads 1 and 3 against wild/gold/lld/GNU ld, and every
output executes correctly).

What changed, each measured in isolation:

- **Small inputs are `read`, not mmapped.** Parallel mmap of thousands of
  small objects serializes on the kernel's per-process mmap_lock, and every
  byte the link later touches pays a page fault on top. An optimistic
  128 KiB pread into a thread-local staging buffer (open + read + close,
  no stat) is >2x faster across 2000 objects; mid-size files read the
  remainder after one stat, and only large files (archives, which profit
  from lazy paging of unused members) keep mmap. This took the load phase
  from ~5.7 ms to ~3.3 ms on Workload 1.
- **The input pipeline is fused.** Expansion, the LTO-candidate probe, and
  parsing were three separate parallel passes with barriers between them;
  now a file is parsed (or an archive member summarized) inside the same
  parallel task that read it, while its bytes are hot in cache, and the
  LTO probe is a by-product of that walk instead of a separate scan over
  every input. Archive members get one fused header walk (LTO verdict +
  extraction summary) instead of two.
- **Section binning parallelized** (mold-style two-level scheme): a
  parallel pass classifies each file's sections into per-output-name
  chunks with relative offsets, a cheap serial fold in command-line order
  interns names and assigns chunk bases (numbering identical to the old
  serial walk), and a parallel pass scatters final placements. ~1.9 ms →
  ~1.0 ms at 2000 files; small links (< 512 files) keep the serial walk,
  which is faster at that size.
- **Assorted overhead removal**: the all-eager common case skips a
  pointless parallel repack in materialize, per-file symbol-index tables
  allocate in parallel, and the input arena hands out 2 MiB-aligned
  MADV_HUGEPAGE blocks (one fault per block instead of ~500 where THP is
  available; this container disables THP, so that part is dormant here).

Trade-off, reported honestly: the tiny-archive workload (Workload 2, a
~4 ms musl libc.a link) measures ~3–6% slower (+0.1–0.3 ms) than before —
the probe read of a >1 MiB archive plus fixed per-link costs that the
many-object regime amortizes. gold already led that row; the design target
(many-object links) is where the 22% landed.

## Update — 2026-07-18 (later): single-core instruction diet

Callgrind (exact instruction counts, immune to this container's wall-clock
noise) showed **37% of the link's user-space instructions inside glibc
malloc/free** and another 14% in memcpy — almost all of it per-file
bookkeeping, not real linking work. Two rounds of arena/layout changes cut
total instructions **19.40M → 8.70M (−55%)** on the 2000-object workload,
which the wall clock confirms where it can: 4-thread median 12.6 → ~10.8 ms
(min ~9.5 ms), single-thread task-clock −10–15%, and the musl archive
link −6–9% (recovering the earlier probe-read regression entirely).
By the end, glibc malloc/free is no longer in the top-10 functions at all,
and the remaining memcpy instruction count is dominated by genuinely moved
output bytes (callgrind counts `rep movsb` per byte, so memcpy Ir ≈ bytes).

What changed:

- Per-file fixed-size tables (`relas`, placements, symbol values, merge
  flags, `file_globals`, section classes, resolve's shard-bucketed
  occurrence lists) are bump-allocated from the leaked input arena via
  `arena_slice`/`arena_box` instead of individual `Vec`s: no malloc, no
  free, no drop walk. `ObjectFile`s are arena-boxed so pipeline enums stay
  pointer-sized and collects move 8 bytes, not ~200.
- Small-file loads now read straight into an arena reservation and return
  the unused tail (`shrink_last`) — the staging-buffer copy is gone.
- The big per-link structures are `mem::forget`-leaked once the output is
  written: their destructors ran *before* the fork parent was signalled,
  i.e. on the caller-visible critical path, and walked thousands of heap
  objects for nothing.
- Argument parsing short-circuits non-dash args (2000 object paths were
  each running a ~35-pattern option match — 3.7% of all instructions).
- The copy-job ordering in the write phase is a per-output-section bucket
  concatenation instead of a comparison sort (~10% of instructions): the
  binning fold already yields ascending offsets within each output
  section, with a per-bucket sort fallback for the priority-reordered
  init/fini arrays.
- `.symtab`/`.strtab` are assembled directly into the output mapping
  (sizes are computed from the collected symbols first), so the half-MB
  intermediate buffers and their copy-out are gone; fresh mmap pages are
  zero, so the null symbol and NUL terminators come free.
- Classification chunks live in a fixed inline array instead of a Vec per
  file; `FileBin` and other fat per-file values are arena-boxed so
  parallel collects merge pointers, not half-KB structs.
- SHF_MERGE sections keep their fragment tables and scan buffers in the
  arena, and only the *owning* occurrence of each deduplicated fragment
  writes output bytes — previously every duplicate `.comment` fragment
  re-copied identical bytes (thousands of redundant copies per link).
- The command line is read once from /proc/self/cmdline into leaked
  memory; arguments borrow from it. std::env::args cost an OsString
  allocation plus UTF-8 validation per argument — with 2000 object paths,
  several percent of the whole link. Input paths are now `&'static Path`
  borrows.
- The eh-frame collector is skipped entirely when binning saw no
  `.eh_frame` input (it walked every section of every file to discover
  there was nothing to do).
- Sub-256-byte copies (output sections average well under 100 bytes here)
  go through an inline word loop instead of a memcpy PLT call.

## Update — 2026-07-18 (third round): names, argv, and hash traffic

Instruction count continued **8.70M → 7.98M (−59% cumulative from 19.40M)**;
4-thread p10 ~10.2 ms. What changed:

- Object display names are `&'static str` borrows end to end: command-line
  paths borrow the leaked argv directly (the path *is* the name — no copy,
  no UTF-8 revalidation), archive member names are leaked once at
  construction. `InputKind::File` carries the borrowed `str`.
- The command-line buffer is UTF-8-validated once as a whole, not once per
  argument (2001 short validations were ~2% of the link).
- The binning fold resolves output-section names through a tiny
  pointer-identity cache before touching the interning hash map — chunk
  names are `output_name`'s canonical constants, so with thousands of
  files the map was hashing the same dozen names per file (~6% of the
  link across FxHash + hashbrown probe + memcmp eq).

## Update — 2026-07-18 (fourth round): the flat part of the curve

**7.98M → 7.73M instructions (−60% cumulative)**; 4-thread min ~9.0 ms,
p10 ~9.4 ms. Diminishing returns are real now — what's left is dominated
by output byte movement, ELF parsing, and symbol hashing.

- The argv splitter itself had become measurable: `str::split('\0')` runs
  a memchr per argument (~2%). Split as bytes and convert pieces with
  `from_utf8_unchecked` — the whole buffer was validated up front, and
  splitting valid UTF-8 at ASCII NULs preserves validity.
- `RawInput` was a ~64-byte enum (the archive-member variant's inline
  fields) copied through every per-path collect and the flatten; the fat
  variants now hold an arena-boxed payload, so the enum is two words.
- `ObjectFile` slimmed: the decompressed-sections map is an arena-boxed
  `Option` (it is almost always absent; inline it made every move 48
  bytes fatter) and COMDAT group indices are an arena slice.

Identified but not done: `materialize` still moves each parsed
`ObjectFile` (~150 B) from its arena slot into the dense `Vec<ObjectFile>`
— eliminating it means `files: Vec<&'static mut ObjectFile>` through
~30 signatures for ~3-4%. Mechanical but wide; a reasonable next step.

## Update — 2026-07-18 (sixth round): ELF parsing, and a measurement correction

**Measurement correction, for the record:** the "instruction count" figures
in rounds 2–5 were collected with callgrind's `--toggle-collect=main`,
which turns out to count only the **main thread** — the rayon worker
(which executes parsing, resolution phase 1/2, classification, symbol
values, and copy+relocate) was invisible. The full-process link is
**~32.4M instructions** (startup is 0.5M), not ~7.7M. The relative A/Bs
and every wall-clock number were and are valid — the same biased metric
was compared against itself, and the wall clock independently confirmed
each win — but per-function attribution was skewed toward serial
main-thread code. Full-process counts are noisy (worker spin-wait varies
run to run), so this round measures by per-function deltas, which are
deterministic.

With the worker finally visible, ELF parsing measured ~14% of the true
link, and three fixes took ~1.9M instructions (~6%) off it:

- **One fused section-header walk.** `ObjectFile::parse` ran five separate
  passes over the headers (bounds validation, symtab search, slim-LTO name
  probe, RELA/GROUP mapping, compressed-section scan) — and the expansion
  path ran `is_lto_bytes` as a sixth pass before it. A single sweep now
  reads each header and each section name once; `parse_object_or_lto`
  returns the LTO verdict from the same walk, and `is_lto_bytes` is gone
  (−~450k).
- **Small-string fast path in `c_str`.** Symbol and section names average
  ~10 bytes; memchr's SIMD setup dominated at that length. The first 16
  bytes scan inline, memchr handles the (rare) long tail (−~700k across
  the name-heavy passes).
- **Byte loops for tiny SHF_MERGE scans.** Every object's `.comment` is
  ~45 bytes; two SIMD passes (count + split) cost more in setup than the
  data. Sections under 128 bytes use plain loops (−~700k).

## Update — 2026-07-18 (seventh round): stop paying for proofs already made

Two ceremony clusters, identified while profiling round 6, retired.
Full-process count on the 2000-object link: **33.10M → 31.56M
(−1.54M, −4.7%)**, byte-identical output on both the synthetic and the
musl workloads.

- **`section_bytes` re-validated a parse-time fact on every call.** The
  fused parse walk already bails unless every non-NULL, non-NOBITS
  section's `sh_offset + sh_size` lies within the file — but each
  `section_bytes` call (~10 per section over a link: binning, merging,
  gc, eh-frame, copy, relocation) re-ran the checked-add + bounds +
  `with_context` machinery, ~58 instructions per call, ~1.2M per link.
  It now indexes the section table and slices, with a comment naming the
  parse invariant it leans on. Still fully safe code — a violated
  invariant panics instead of corrupting. (−~1.05M with `section_data`
  now confined to parse-time callers.)
- **`AlignArena` spent ~50 instructions per pointer bump.** The
  `RefCell<&'static mut [u8]>` design paid borrow-flag bookkeeping plus
  `mem::take`/`split_at_mut` slice reconstruction on each of ~23k allocs
  (~832k self + ~320k inlined helpers). Rebuilt on two `Cell<*mut u8>`
  bump pointers: the `#[inline]` fast path is load/compare/bump, the
  block-refill path is `#[cold]` and outlined. The whole cluster now
  measures 264 instructions per link — the allocs inline into their
  callers and disappear into the surrounding code (−~1.1M net).

Wall clock moved within noise (min 10.49 → 10.14 ms, medians equal) —
as expected: 1.5M instructions split across 4 worker threads is ~0.1 ms.
The instruction deltas are deterministic and will matter more on the
single-core end of the curve.

## Update — 2026-07-18 (eighth round): the "genuine work" was hiding more

Challenged on the claim that the remaining profile was real work, two more
passes took the full-process count from **31.56M to 27.89M (−11.6%)** —
cumulatively **33.10M → 27.89M (−15.7%) today** — byte-identical outputs
throughout.

Batch one (−2.06M): the malloc traffic wasn't "allocation the link needs",
it was **rayon's fallible collect**. `collect::<Result<Vec<_>>>` forces the
unindexed path — per-thread buffers and tree merges shuffling ~112-byte
`RawGroup` values (~4k Vec growths, ~1M instructions on the expansion pass
alone). Collecting `Vec<Result<_>>` keeps the indexed write-each-slot-once
path; errors surface in the serial flatten. With the same treatment for a
few Vecs whose fallible collects lost their size hints, malloc machinery
fell from ~1.4M to ~0.4M per link. Also: `parse_impl` arena-boxes the
`ObjectFile` in place (was two ~150-byte moves per file through the
`Result` rewraps), the write loop passes `section_bytes` into
`apply_relocations` instead of each fetching it, `Deletions::relaxed`
inlines to its empty-map test, and classify's per-file `merge_secs`/
`special_secs` Vecs became arena slices.

Batch two (−1.61M): the single hottest line in the link was the byte-wise
NUL scan in `c_str` — **1.2M instructions, 4% of the link** (~4 per name
byte over every section/symbol name lookup). Replaced with a word-at-a-time
SWAR scan (~1.25 per byte, one word for the common short name); the cluster
fell to ~100k. `Chunks`' inline slots became `MaybeUninit`, retiring a
~450-byte EMPTY-template stamp per file that memcpy'd again when the
`FileBin` moved into the arena; `Deletions::remap` and `is_placed` inline.

What genuinely remains at the top now: rayon's bridge machinery around the
per-file loops, memcpy of section content into the output image, the
resolve hash passes, `parse_impl`'s single fused walk, and relocation
application — each already one-pass and allocation-free on the hot path.

## Update — 2026-07-18 (ninth round): the structural candidates, measured

The two candidates left after round eight — replacing rayon's bridge, and
specializing relocation dispatch — were both investigated with numbers.
One produced a modest landed win; the other was declined.

**Rayon's bridge: mostly innocent.** Summing every rayon-core, crossbeam,
and rayon-iter function over the whole link gives **~360k instructions**
(~1.3%) of true distribution machinery — the big `bridge_producer_consumer`
entries in the profile are the *inlined loop bodies*, i.e. the work itself.
The one real overhead found was more of round eight's disease: every
remaining `collect::<Result<Vec<_>>>` and `try_for_each` on a parallel
iterator (classify, merge scan, dynamic-scan, gc FDE edges, global values,
the write copy loop) pays the fallible fold's per-item plumbing. All were
converted — a shared `par_collect_ok` keeps the indexed collect and unwraps
serially; the two `try_for_each` loops became infallible folds with a
Mutex error slot touched only on malformed input. Measured: **−187k**
(27.89M → 27.70M) on this workload, with the dynamic/gc/archive paths
(which this workload doesn't exercise) getting the same treatment. The
remaining `result.rs` attribution (~390k) is the per-file functions' own
`Result` semantics — removing it would mean making parse/classify/scan
infallible, which is not a trade worth making. Hand-rolling the work
distribution itself is declined: the ceiling is ~360k spread across every
phase, for a large amount of bespoke unsafe scheduling code.

**Relocation-dispatch specialization: declined with numbers.**
`apply_relocations` measures ~54 instructions per relocation end to end;
the type `match` itself is ~2 (a jump table), and the rest is the actual
work — bounds/deferred/merge guards, value computation, range check, and
the store. Splitting the loop by relocation type would save perhaps 10 per
relocation (~150k here) and require pre-sorting relocations, which costs
more than it saves. The per-relocation guards are load-bearing (malformed
input, TLS-relaxation leftovers), so there is no fat to cut.

## Update — 2026-07-18 (tenth round): parsing and hashing, sized up

Asked whether parsing and hashing could go faster with better algorithms
or SIMD, the answer from the profile is: parsing no, hashing yes — but
modestly at this workload's name lengths.

**Parsing is at its floor.** The fused header walk costs ~15 instructions
per section (name fetch, LTO/compression probes, type dispatch, bounds
proof); `c_str` is already the SWAR scan at ~7 per name. The remaining
per-symbol validation is load-bearing and ~2 instructions each. The one
SIMD idea evaluated — memmem over the whole shstrtab to gate the
per-section `.gnu.lto_`/`.zdebug_` prefix checks — pencils out as a wash:
the prefix checks fail on the length compare for almost every real name,
so they already cost ~1-2 instructions.

**Hashing had one real algorithmic hole: every name was hashed twice.**
Phase 1 hashed names for shard selection and threw the hash away; phase 2
re-hashed every occurrence inside `FxHashMap::entry`, and post-resolution
lookups hashed again. Now a single SWAR pass (`c_str_hash`) produces the
name slice *and* a well-mixed hash together — the NUL scan and the hash
read the same words once — and that hash rides through `Occ` into
`HashTable` shards probed by stored hash (growth re-slots without
re-hashing; by-name entry points recompute with the same function).
rustc-hash traffic fell 360k → 88k, but heavier `HashTable` probe
machinery gave back roughly half: **net −70k** (27.70M → 27.63M).
Two variants measured along the way: the `entry` API cost ~5 more per
occurrence than `find`+`insert_unique` (kept the latter), and crates.io
hashbrown 0.16 measured +76k over 0.15 here (reverted).

Two things worth knowing: the shard hash changed, so `.symtab` global
*order* differs from earlier builds (symbol sets, section tables, and
program headers verified identical; full suite green) — and the win
scales with name length, so C++ links with long mangled names should see
several times this workload's benefit, since the old cost re-read and
re-hashed every byte of every name.

## Update — 2026-07-18 (eleventh round): one win, one instructive dead end

Another sweep over the profile: **27.63M → 27.26M (−368k, −1.3%)**,
byte-identical outputs.

**Landed: FileBin is built in the arena from the start.** Its inline chunk
array makes it ~500 bytes, and building it on the stack then moving it into
`arena_box` at the end of `classify_file` was a per-file memcpy. Allocating
it first and filling through the reference removed more than the move
itself measured (−368k vs the ~154k memcpy) — the big stack temp was
evidently costing the loop codegen too.

**Dead end, reverted: hand-inlined name compares.** ~175k of libc memcmp +
~170k of inlined slice-compare traced to `starts_with(b"...")` and slice
`==` on short names, at ~25 fixed instructions per call. Two replacement
formulations were measured — const-size array copy + array `==`, and
explicit const-unrolled u64 loads — and both were *slower* than the code
they replaced (+258k and +445k full-process): the array equality lowered to
bytewise machinery, and the forced inlining bloated every calling loop.
The compiler's existing mix of inline compares and occasional memcmp beats
both. Reverted wholesale; the numbers are recorded here so nobody tries it
again without new evidence.

**Sized and declined:** the ~310k of small memcpys in the symtab name
appends are LLVM's loop-idiom pass converting `copy_bytes`' word loop back
into memcpy calls at ~13-byte sizes; every safe fix is a fragile
past-the-boundary pointer trick (clobbered NUL terminators, source
overreads at mmap page ends) for ~150k. The resolve globals concatenation
(384k) remains the price of a dense, indexable globals table — a two-level
table would tax every `globals[gidx]` access in the link.

## Update — 2026-07-18 (twelfth round): a C++ workload, and what it exposed

The benchmark suite had a blind spot: every workload was C, with ~10-byte
symbol names and ~13 sections per object. Real C++ links look nothing like
that, so `scripts/gen-bench-cpp.py` now generates **Workload 4**: 301
objects, 3,917 live symbols with ~130-byte mangled names (deep namespaces +
templates), COMDAT template instantiations duplicated across every TU,
`-ffunction-sections`/`-fdata-sections` (56 sections per object),
SHF_MERGE strings, `--gc-sections`, and a dense cross-TU call graph. The
output runs without libc and exits with a checkable code; all six linkers
produce a binary with identical behavior.

First profile on it exposed two real problems:

- **The parallel-binning cutoff counted files, not work.** At 301 files
  (< the 512-file cutoff) the entire classify pass ran serially inside
  `bin_sections` — ~7M instructions, 20% of the link, on one core — because
  the cutoff was tuned on C objects whose per-file classify cost is a tenth
  of these. The threshold is now **8192 total sections**, which puts this
  workload (17k sections) on the parallel path while leaving the musl link
  (~1.5k) serial as before.
- **The SWAR name-scan loops paid slice/`Result` ceremony per word.** The
  `rest[i..i+8].try_into()` idiom in `c_str`/`c_str_hash` did not fold
  away — invisible at 1-2 words per C name, roughly a doubling at 17 words
  per mangled name (~1.2M instructions of it). Both loops now use explicit
  bounds-guarded unaligned reads.

Result on Workload 4: **37.46M → 32.44M instructions (−13.4%)**, wall min
9.5 → 8.9 ms, byte-identical output. The C workload is untouched
(byte-identical, 27.26M → 27.19M) and musl is unchanged. Same-box table:

| Linker         | W4 (301 C++ objects, min / median) |
|----------------|-----------------------------------:|
| **bald**       | **9.1 / 10.3 ms**                  |
| wild           | 10.4 / 11.5 ms                     |
| mold (source)  | 16.0 / 17.9 ms                     |
| gold           | 26.7 / 29.7 ms                     |
| lld            | 42.2 / 49.1 ms                     |
| GNU ld         | 57.7 / 68.3 ms                     |

bald leads the C++ regime as well. The earlier prediction held: the
hash-once and name-scan work bought several times more here than on the
C workloads — long mangled names are where per-byte costs live.

## Update — 2026-07-18 (thirteenth round): the first workload bald loses

**Workload 5** is Workload 4's generator compiled the way real C++ ships:
unwind tables on (an .eh_frame FDE per function) and `-g` (4.6MB of DWARF;
`.debug_str` full of ~130-byte mangled names; 585 relocations per object,
~166k total, 88% absolute). All six linkers produce a behaviorally
identical, DWARF-clean binary. And here, for the first time, **bald
loses**: wild links W5 in ~15.6 ms to bald's ~19.3 (mold ~19.9).

The humbling calibration: bald executes **82M instructions to wild's 119M
and mold's 128M** — 30% less work, slower wall. The gap is memory behavior
and phase structure, not instruction count. Two fixes landed:

- **Mid-size files now mmap instead of read.** The read-into-arena path
  (a win for 2KB C objects, where mmap_lock contention dominates) was
  zero-filling and copying all 14.6MB of these 48KB objects: 6,682 page
  faults per link vs wild's 3,749. `READ_THRESHOLD` drops 1MB → 16KB;
  faults fall to 3,412 and W5 wall improves ~1.9 ms. W1 (2KB objects,
  still read) and musl (mmap'd archive, as before) are byte-identical.
- **SHF_MERGE dedup is now parallel, sharded by fragment hash.** Each of 8
  shards owns the fragments whose high hash bits select it, dedups in
  global first-occurrence order with shard-local offsets, and the shard
  regions are laid end to end per output section — deterministic layout
  independent of scheduling. Merge-section string order changes (verified:
  symbol sets identical, DWARF decodes clean, outputs execute). On W5 this
  is worth a few tenths of a ms; its real payoff is ripgrep-class links,
  where `.debug_str` dedup is tens of MB.
  A measurement lesson recorded for next time: most of what looked like
  "8M serial dedup" was the main thread's inline share of the *parallel*
  scan — callgrind attributes rayon work executed on the calling thread to
  the calling function.

W5 after both: **~17.5 ms min vs wild's ~15.6** — gap roughly halved, not
closed. What remains is not instructions (bald still executes far fewer):
it is cache/TLB traffic on 130-byte name compares, the DWARF copy flood,
and page-fault service. THP (disabled in this container, enabled in
production) should reclaim a chunk of the fault cost; the honest next
frontier after that is cycle-level (cachegrind/branch) analysis, not more
instruction dieting. W1/W4/musl walls are unchanged by this round.

## Update — 2026-07-18 (fourteenth round): cycle-level analysis

Hardware counters are unavailable in this container, so this round ran on
valgrind's cache and branch simulation. The headline comparison on W5:

|            | D refs | D1 misses | D1 rate | LLd misses | mispredicts |
|------------|-------:|----------:|--------:|-----------:|------------:|
| **bald**   | 27.5M  | 1.38M     | 5.0%    | 409k       | 525k (3.0%) |
| wild       | 55.7M  | 1.06M     | 1.9%    | 428k       | 642k (3.4%) |

bald touches HALF the data wild does but misses L1 more in absolute
terms; last-level misses and branch behavior are a wash. Reading the miss
attribution honestly, most of bald's D1 misses are **compulsory streaming**
— memcpy of 4.9MB output and 14.6MB input, memcmp verifying dedup hits,
and three full passes over 4MB of relocation records (parse-validate,
scan, apply) — not fixable by access-pattern tweaks at this scale.

What was fixable got fixed: **dedup shards now read pre-bucketed
fragment lists** instead of skip-scanning all fragment metadata NSH
times. Phase 1 counting-sorts each section's fragments by shard (stable,
so first-occurrence order — and the output bytes — are unchanged:
verified byte-identical). W5: 86.8M → 84.9M instructions, −31k D1 read
misses, wall ~−1 ms; all other workloads byte-identical.

Sized and declined: deleting the parse-time relocation validation pass
(~1M instructions + ~62k streaming misses on W5) — the aarch64 scan path
relies on that invariant unguarded, and trading a clean malformed-input
error for a panic across a 20-site audit isn't worth ~0.3 ms.

Where W5 stands: bald ~19.6 ms to wild's ~17.1 on the same box
(ratio 1.15, from 1.24 at first measurement). The remaining gap is
bounded by compulsory memory traffic and page-fault service — THP
(disabled in this container, on by default in production) is the next
lever, and it costs no code.

## Update — 2026-07-18 (fifteenth round): where wild's lead actually comes from

Challenged on why wild still wins W5 when THP is off for both linkers in
this container, the answer came from numbers already in hand: task-clock
is nearly EQUAL (bald ~50 ms, wild ~49 ms of CPU time per link) but wild
runs at ~2.55 CPUs utilized to bald's ~2.16. Same total work, better
spread: bald's strict phase-sequential design leaves cores idle in serial
stretches and at phase barriers. That is the whole gap.

`--stats` now prints per-phase CPU utilization (getrusage delta / wall
delta) to make those holes visible; on a quiet box W5 showed every phase
stuck near ×2 of 4 — gc ×1.66 (serial mark), write ×2.0-2.5 (serial
metadata tail), resolve ×2.0, expand ×2.4.

Landed: **the write phase's metadata half now runs concurrently with
copy+relocate.** Everything at or past `symtab_off` — symtab/strtab
assembly, shstrtab, the section-header table — depends only on layout,
never on section bytes, so the output buffer splits there and a
`rayon::join` runs the two halves in parallel (safe split, no unsafe).
Byte-identical output on every workload; W5 ~−0.8 ms.

Measured and declined this round:
- **Parallel GC mark**: W5's call graph is a 300-deep chain, so a
  frontier-per-round parallel BFS would pay one rayon barrier per level —
  strictly worse here. A hybrid (serial when the frontier is narrow) only
  pays off on bushy real-world graphs; revisit with such a workload.
- **MAP_POPULATE for input mmaps**: faults everything inside the mmap
  call, under mmap_lock — measured slower than WillNeed readahead.

What structurally remains for utilization is phase overlap ACROSS phases
(e.g. starting resolve while late files still parse), which is a
scheduler redesign, not a patch — recorded here as the shape of the next
big step if W5-class links become the priority.

## Update — 2026-07-18 (sixteenth round): reading wild's source

With wild's source in hand (`/home/user/reference/wild`, MIT/Apache), two
things came out of studying it and its `--time` output on W5:

**wild is phase-sequential too.** Its driver runs load → symbol DB →
resolve → sections → layout → write, just like bald — no cross-phase
pipelining. Its utilization edge is within phases. Its own timeline on W5
also corrects a wrong assumption: bald already BEATS wild on gc (2.0 ms
vs their "Find required sections" 3.96) and matches it on resolve and
write. The real deficit was loading: wild reads ONLY the symbol table at
load (~1.7 ms all-in) where bald's expand (~5 ms) eagerly does the full
fused parse — including streaming all 4MB of DWARF relocation records
just to pre-validate their symbol indices.

Landed, in bald's own idiom rather than wild's:

- **Parse-time relocation validation now covers only SHF_ALLOC-target
  relocation sections.** The DWARF flood (88% of W5's relocations) is
  exempt; the audit found its only consumers are `apply_relocations`
  (already guards per reloc), gc's `target_of` (already `.get`s), and the
  -r rewriter (guard added). The audit also caught a latent perf bug:
  the aarch64 scan was iterating non-alloc relocation records that the
  x86 scan skips — it now skips them too (and thereby keeps its
  validated-index invariant, since only alloc-target relas feed it).
- **The optimistic read probe drops 16KB → 4KB.** Files that end up
  mmapped (every W5 object) were paying a 16KB read into the arena that
  was immediately discarded; 4KB still swallows the 2-3KB C objects of
  W1 in one syscall.

W5: 84.9M → 83.8M instructions, task-clock 48.0 ms — now BELOW wild's
48.9 — wall min ~17.8 vs wild's ~15.2 on a drifting box (ratio ~1.15).
W1 improves slightly (probe change); all outputs byte-identical, suite
green. What remains of wild's lead is load-phase deferral (symbols-only
parse) and finer-grained work scheduling (they balance work into ~150+
groups by symbol count) — both are architecture-shaped changes, recorded
here as the candidates if this workload class becomes the priority.

## Update — 2026-07-18 (seventeenth round): the load-path syscall diet

Following up the wild study's two architecture-shaped ideas with
measurements instead of adopting them wholesale:

**"Symbols-only lazy parse" — absorbed, not adopted.** After the
deferred debug-relocation validation, syscall accounting (strace -c)
showed expand's remaining cost was not parsing at all but SEVEN syscalls
per input file: open, probe read, TWO statx (ours plus memmap2's
internal fstat), mmap, madvise(WillNeed), close — plus 888 sched_yields
of rayon starvation while they serialized. Three fixes:
- The explicit `metadata()` stat is gone (its only consumer was a
  mid-size read branch that PROBE == threshold had made dead code);
  mmap's internal fstat is now the only size lookup.
- `WillNeed` is gated on 128KB+: below the kernel's default readahead
  window it prefetches nothing, and each call took mmap_lock — with
  hundreds of parallel maps, straight contention. 307 madvise calls
  became 6 (the archives).
- Per-file syscalls: 7 → 5; total for the link 3,469 → 2,690.
Byte-identical everywhere; W5 wall min ~−1 ms; W1 slightly better.

**"Symbol-count-balanced groups" — declined as not applicable.** wild
groups files (~150+ groups) because its symbol DB assigns each group a
contiguous symbol-ID range and its per-group bookkeeping has real cost.
bald's equivalents don't have the problem: phases are item-parallel over
files with rayon range-splitting (no per-item task cost), and resolution
shards by name hash rather than by input position. All four workloads
have homogeneous per-file costs, so there is no imbalance to fix; the
remaining sched_yield count is barrier spin at phase edges, which
grouping would not change.

Where W5 stands after today: **bald ~15.8 ms, wild ~15.0 ms — ratio
1.056**, from 1.24 when this workload was first measured, with bald
executing ~30% fewer instructions and now less total CPU time than wild.
The residual gap is phase-barrier idling, and the honest fix — merging
adjacent parallel phases so workers never drain between them — remains
the recorded next step.

## Update — 2026-07-18 (eighteenth round): draining the phase barriers

The recorded structural item — keep workers busy through serial stretches
— landed as two `rayon::join`s at the points the utilization stats
flagged, both chosen because the serial side reads nothing the parallel
side writes:

- **gc**: the parallel FDE-edge precompute now runs concurrently with the
  serial relocation-edge mark (the mark only consults FDE edges in the
  fixpoint rounds after its initial drain). The live-set fixpoint is
  order-independent, so the result is bit-identical.
- **binning**: the merge-section scan (the heavy half of SHF_MERGE dedup
  — NUL search + hashing over every mergeable byte) now runs concurrently
  with the serial chunk fold. Merge inputs are known the moment
  classification finishes, and the fold reads none of the scan's output.
  The scan moved to a named function (`scan_merge_sections`) shared by
  the parallel and serial classify paths.

Byte-identical outputs on all four workloads, suite green. W5 wall:
~−1.2 ms, and for the first time **bald ties wild** — 100 interleaved
runs: bald median 17.91 ms, wild 17.93 (wild keeps a slightly better
best-case: min 15.7 vs 16.5); mold 22.9. On the day this workload was
created, bald lost it by 24%.

Remaining overlap candidates, smaller and noted for later: symtab
collect vs the serial jobs build in write (~0.2 ms), and resolve's
per-shard phase-2 against phase-1's tail (needs a per-shard readiness
latch — real machinery for ~0.3 ms).

## Update — 2026-07-18 (nineteenth round): the last two overlaps — and the lead

The two remaining overlap candidates landed, plus a verdict on the one
idea that stays declined:

- **COMDAT dedup ∥ resolution phase 1.** The serial group-signature walk
  and resolution's parallel per-file name hashing are independent —
  phase 1 never reads the discard masks (only phase 2 does). Phase 1 is
  now a public `resolve_phase1`, and main runs both under one join.
- **Symbol collection ∥ output open ∥ jobs build.** The write phase's
  parallel `collect_symtab` now shares a join with the output file's
  rename-aside/open and the serial copy-job build, none of which read a
  symbol; only `set_len`/mmap wait for the symbol sizes.
- **Per-file phase-2 streaming stays declined**: every file feeds every
  resolution shard, so streaming needs per-file readiness latches that
  spin inside rayon workers — a livelock-shaped design for ~0.3 ms.

Byte-identical outputs on all four workloads, suite green. On a quiet
box, 80 interleaved runs of W5:

| Linker | min | p10 | median |
|--------|----:|----:|-------:|
| **bald** | **13.04** | **13.71** | **15.06** |
| wild   | 13.77 | 14.47 | 15.77 |

**bald now leads wild on every statistic of the workload it lost by 24%
this morning** — while executing ~30% fewer instructions. With W1/W2/W4
already won, bald holds every workload in the suite against every
linker on this box.

## Update — 2026-07-18 (twentieth round): the relocation store diet

A fresh sweep with current eyes, hunting the "many significant
optimisations remaining":

- **Startup is already lean** — measured: bald pays 0.4 ms over a
  trivial binary from exec to work (wild pays 1.2), so static-linking
  bald itself would buy little. Closed.
- **The one big rock left on W5 was the relocation store path.**
  `apply_relocations` guards every relocation with an explicit
  `off + reloc_width(rtype) <= dst.len()` check, then the `write32`/
  `write64` helpers re-checked the same range through slice indexing —
  ~2.7M instructions of double-checking per 166k-relocation link. The
  match arms that store exactly at `off` now use `write*_at_off`
  unchecked helpers whose safety IS the width guard (and the unit test
  pinning 8-byte writers to width 8). The relaxation rewrites that
  store at `off + N` deliberately KEEP the checked helpers — their own
  preceding range checks cover less than the written span, and the
  first draft of this change (shadowing the helpers for the whole
  match) was unsound for exactly that reason before it ever ran.

W5: 83.6M → 82.7M instructions; interleaved wall now dead even with
wild (min 14.72 vs 14.77 on this run). All outputs byte-identical,
suite green.

The honest state of the hunt: no remaining single item on any workload
is worth more than ~1M instructions or ~0.3 ms. The frontiers that
remain are environmental (THP in production, many-core scaling that a
4-core container cannot measure) and workload-shaped (ripgrep-scale
links where the parallel dedup and streaming paths get to stretch),
not code sitting on the table.

## Update — 2026-07-19: Workload 6 — relinking mold itself

The first fully real workload: **mold's own link**, replayed from its
ninja build — 696 C++ objects (159MB of input), libtbb/libzstd/libblake3
static archives, libz + the full C++ runtime shared, `--build-id`,
`--eh-frame-hdr`, gnu hash, `--as-needed`, PIE with RELRO+NOW, 49MB
output. The linker command is the exact collect2 line the `c++` driver
issues (LTO plugin plumbing dropped; inputs are not LTO). Validation is
end-to-end: every linker's output mold runs AND successfully links a
workload itself.

Two immediate findings:

1. **bald did not support `@file` response arguments** — the first thing
   a real build system does. Now implemented (GNU semantics: whitespace
   split, quote/backslash handling, recursive), which is how bald links
   this workload at all.
2. **At real scale, bald placed THIRD**: wild 58.5 ms, mold 91.1,
   bald 107.6. The synthetic suite's 10–20 ms links had hidden a 2× gap.
   The per-phase utilization stats pointed straight at the biggest
   cause: `extract` — the archive-member reachability fixpoint — ran
   21–23 ms at ×1.00 CPUs, dominated by serially building definition
   summaries for every global symbol of all 696 eager objects.

**Landed: the extraction seed pass is now parallel.** The definition-
state map's transitions are a max (NO < COMMON < REAL) — commutative and
associative — so the map is built hash-sharded in parallel, exactly like
resolution. Only the QUEUE order is semantically ordered, and seeds are
collected per file and concatenated in command-line order, matching the
serial scan bit-for-bit (verified: the linked mold is byte-identical to
the pre-change bald output, and the musl link is byte-identical too).
extract: 21–23 ms ×1.0 → **10 ms ×2.9**.

W6 after: **bald 88.8 ms min — tied with mold (89.0), from clear
third**. wild (56.4) still leads; the phase stats name what remains, in
order: write 40 ms ×2.5 (49MB copy+reloc; ~4 ms serial build-id digest),
layout 26 ms ×2.1 (merge dedup at scale, dynamic shape), resolve
16–20 ms ×1.9 (the globals concatenation that W1 declined to fix is
~40× bigger here), extract's remaining 10 ms. Each is now a measured,
named target rather than a suspicion.

## Update — 2026-07-23 (round 80): corpus expansion — first new program, real bug

The corpus grew by four programs, and the FIRST one broke bald.

**The bug (zlib, found in minutes):** `libz.so.1: undefined symbol:
malloc, version ZLIB_1.2.0`. The versym index space is SHARED between
`.gnu.version_d` and `.gnu.version_r`; bald numbered verdef nodes
2.. AND needed-version entries 2.. — a guaranteed collision whenever
one link carries BOTH a version script and versioned libc imports.
zlib is exactly that shape; nothing in 244 tests, difftest's
version-script shapes (their libs import nothing versioned), three
referees, or the mold/sqlite corpus ever was. readelf even prints the
collision as "(*both*)". The loader resolved free@GLIBC_2.2.5's index
in verdef's favor and refused to bind free@ZLIB_1.2.0.

Fix: needed-version indices start after the verdef range. A second
bug fell out of the same repro: a shared library's UND imports
carried a nonzero st_value (the canonical-PLT convention, which is
executable-only); now 0 in shared outputs, GNU ld-identical.
Regression test pins both (structural readelf asserts + dlopen must
accept the library). Suite 245/0; W5/W6/W8 refs byte-identical (all
executables — unaffected by either fix); differential 40/40.

**The corpus after this round** (all linked by bald via `-B` staging,
all verified by execution, .bald-cache presence proving bald linked):
- zlib 1.3.1 — full `make test` including the shared-library test
  that found the bug;
- GNU grep 3.11 — full upstream suite: **190 pass, 0 fail**;
- lua 5.4.7 — interpreter runs coroutines/metatables;
- **CPython 3.12.4** — the big one: interpreter + **67 bald-linked
  C-extension .so modules, 0 failed imports**; json/hashlib/zlib/
  ctypes/sqlite3 exercised; upstream test subset (test_grammar,
  test_types, test_dict, test_functools): 561 tests, SUCCESS.

Tarballs cached in /home/user/reference/corpus (GitHub-hosted
projects are unreachable through this container's proxy — fmt and
zstd dropped for that reason, not on merit). corpus-check.sh grew a
`--slow` tier running all four; the fast tier (mold transitive +
sqlite) stays in test-all.sh --full.

The lesson is the same one the differential harness taught in round
68, now at program scale: the shapes real software ships are the test
cases nobody thinks to write. One new program, one latent bug that
byte-identity, three referees, and 79M fuzz executions all missed —
because every prior input lacked the one feature combination zlib
has had since 2003.

## Update — 2026-07-23 (round 90): ICF on aarch64

ICF was x86-64 only. The arch-specific surface turned out to be tiny:
`reloc_width` (which bytes the masked-content digest zeroes) is the
only thing that differs — everything else (partition refinement, FDE
attribution, LSDA identity, merge-fragment tokens) is format-generic.
Made `reloc_width` arch-aware (aarch64: ABS64=8, ABS16/PREL16=2, every
instruction relocation=4 — mirroring the aarch64 apply), threaded
`arch` into `compute`, and opened the gate to
`X86_64 | Aarch64` (riscv64 stays out: its linker relaxation removes
instruction bytes, so a folded section could be relaxed differently
than its representative — unsafe by construction).

Validated structurally, as the rest of the aarch64 suite (no qemu to
run the binaries): byte-identical functions fold to one address across
the leaf, CALL26-bearing, and FDE-carrying cases; a function calling a
DIFFERENT target stays separate (the CALL26 relocation target
discriminates through the same token machinery); the folded output is
a valid AArch64 ELF llvm-objdump fully parses. The FDE/CFI and
merge-reference identity that rounds 85-88 built carry over unchanged
— same code path, different width table.

x86-64 untouched: mold self-link still 23,982 folds, refs
byte-identical, gate green. Suite 256/0.

## Update — 2026-07-23 (round 89): hygiene — ICF parsers fuzzed, standings hold

Two checks after the five-round ICF arc, both clean.

**The ICF parsers fuzzed.** ICF added hand-rolled walkers over
attacker-controlled bytes — `fde_index` (.eh_frame CIE/FDE
traversal), `merge_fragment` (NUL/entsize fragment location), the
SHT_LLVM_ADDRSIG ULEB128 decoder — none touched by round 79's
campaign, which predated the feature. `scripts/fuzz.py` gained three
`--icf=all/safe` link modes and fold-fodder in its corpus (identical
twins + a distinct function + string-literal references), so a mutant
reaches the fold refinement, FDE, and merge walkers. **~63,000 full-
pipeline runs across 6 modes and 3 seeds: 0 crashes, panics, or
hangs.** The defensive coding (`.ok()?`, `checked_*`, offset clamps)
holds under mutation.

**Standings unchanged from round 82.** Instruction gate green across
all six baselines (W6 469.9M, W6-null 1.69M — the ICF arc added zero
cost to the non-ICF path, as designed: folds run only with the flag).
Wall on a mildly-loaded box: bald leads W1 1.72x, W5 1.13x, W8 1.04x,
musl 1.69x; W6 parallel bald 92.2ms vs wild 82.6ms (0.90x) — the
standing round-82 result (bald's ~2x kernel page work loses the
parallel dynamic link under contention; single-core bald still leads).
No regression across seven rounds of feature work.

## Update — 2026-07-23 (round 88): the fold-volume gap closed — bald now out-folds mold

The gap (bald −12.1% text vs mold −18.0%) turned out to be ONE bug,
found by measuring instead of guessing. Section-size accounting
localized it to `.text` (mold's code 2MB smaller; bald's `.rodata`
already smaller). Candidate attrition was near-zero (47,162 of 47,179
survived), so the equivalence RELATION was too fine: refinement
grouped only 20,581 foldable vs mold's 23,023. Diffing the two
linkers' actual fold sets (normalized names) gave 3,049 real misses,
almost all C++ template clones referencing string literals.

**The bug:** a named local symbol (`.LC0`) into a per-function
`str1.1` merge section carries a `-4` PC-correction addend. The
merge-fragment lookup used `st_value + addend` to locate the
fragment — but for a NAMED symbol the fragment is at `st_value` and
the addend is an addressing artifact (only a SECTION symbol's addend
selects the fragment; this is exactly what the real merge-apply does,
round 62). So `0 + (-4)` wrapped huge, the fragment lookup failed,
and the fallback token embedded FILE identity — making two arch
variants' identical `vector<char>::emplace_back` clones (referencing
byte-equal error strings) look different. Fixed to split fragment
locator (st_value for named, st_value+addend for section) from the
addend, carried separately in the token.

**Result: bald folds 23,982 sections, .text 19.91MB — SMALLER than
mold's 20.64MB** (−21% vs bald's own no-ICF; mold −18%). Exceeding
the reference demanded proof, not celebration: a runtime
string-checksum test confirms equal-literal clones fold AND
distinct-literal functions do NOT (exit 254, where a wrong fold gives
67 — the earlier strlen version was a false alarm, constant-folded to
`return 5`). Folded mold runs and links working programs; sqlite +
C++ STL corpus pass under ICF; suite 255/0; refs byte-identical; gate
green.

The ICF arc's final state: correct across code/data/LSDA/CFI/merge-
refs, and now the most aggressive folder of the three linkers on its
own self-link, with every fold backed by exact byte+reloc+target
verification.

## Update — 2026-07-23 (round 87): ICF at scale — the feature earns its keep on real code

Rounds 84-86 proved ICF correct on CONSTRUCTED cases and the mold
self-link. This round proves it delivers AND stays correct on real
programs and its actual reason to exist — template-heavy C++ — with
the round-80 execute-what-you-link discipline.

**Template-heavy C++ (the point of the feature):** a 5-instantiation
STL program (`process<T>` over int/long/unsigned/long long/short,
each pulling in vector/set/map/sort specializations) folds 21
sections and cuts **text 24.3KB → 16.8KB (−31%)** — the redundant
instantiations really are byte-identical bodies, exactly what ICF
exists to collapse — and runs correctly (exit 42). Now a permanent
corpus check with a fold-effectiveness assertion (folded text must be
strictly smaller than unfolded), not just a runs-clean check.

**Every corpus program under --icf=all, all passing:**
- sqlite executable: SQL + integrity_check ok
- sqlite shared library: loaded via dlopen, queries served
- zlib: full make test, static AND shared (the version-script +
  versioned-import shape from round 80, now under fold pressure)
- lua: interpreter runs
- GNU grep: upstream suite 76/0

No breakage anywhere — ICF folds thousands of sections across these
and every output still works through the real loader and passes its
own tests. corpus-check.sh gained the C++ fold test (fast tier) and
ICF variants of zlib + grep (slow tier), so the feature is regression-
guarded on real code, not just unit tests.

The ICF arc closes here as a complete, trustworthy feature: correct
across code/data/LSDA/CFI (rounds 84-86), effective on the C++ it
targets (−31% on the STL case, −12.1% on the mold self-link), and
validated on a spread of real programs. Suite 254/0.

## Update — 2026-07-23 (round 86): adversarial ICF hardening — CFI folded a second hole

Round 85's lesson (output-changing features need exploits written
against their semantics) applied to ICF's remaining attack surface.
Three probes constructed:

**CFI divergence — a real hole, closed.** Two functions with
byte-IDENTICAL machine code but DIFFERENT `.cfi` unwind directives
(hand-written asm) legitimately exist; v2 folded them, and the folded
twin unwound through the representative's FDE with wrong CFA rules —
a legitimate exception `std::terminate`'d (constructed repro: abort
where truth is 42). Fix: each candidate's attributed FDEs and their
CIEs now join the digest and the exact verify. Walking `.eh_frame`
for attribution surfaced a subtle sub-bug immediately: the FDE's
CIE-back-pointer (record bytes 4..8) is the self-relative DISTANCE to
the CIE, so it differs between two identical FDEs at different
offsets — hashing it as content wrongly distinguished every twin and
zeroed folds on ALL unwind-table-bearing functions (the common case;
earlier ICF tests used `-fno-asynchronous-unwind-tables`). Masked
like a relocation site; folds restored. This matches mold's FDE
hashing and is stronger than lld (which refuses to fold
unwind-bearing sections at all).

**Function pointers through data (--icf=all): correct as-is.** Calls
through `.data`-held pointers to folded twins land on the shared
body — verified; the pointer-identity change is the flag's documented
contract.

**Shared-library folded exports via dlopen: correct as-is.** Two
identical exported functions fold; both dynsym entries point at the
one body; `dlsym` of each returns the shared address and both call
correctly.

Two new adversarial regression tests (wrong-CFI must not fold;
unwind-table-bearing twins MUST fold — the regression guard), plus
the round-85 catch-type and rodata tests. Suite 254/0; mold self-link
20,453 folds (FDE identity cost 2 folds net), text −12.1%; refs
byte-identical; gate green. The ICF trust story now covers code,
data, exception tables, AND unwind rules — every dimension where
identical bytes can carry different meaning.

## Update — 2026-07-23 (round 85): ICF v2 — a live correctness bug found by chasing the fold gap

Chasing mold's larger fold volume paid off in an unexpected way. The
fair comparison first (round 84's "61% of mold" compared outputs with
DIFFERENT plain baselines — corrected): mold's own fold delta is
−18.0% text, bald v1's was −12.1%. Three changes this round:

**The correctness bug (v1, shipped one round, caught by adversarial
test construction here):** two byte-identical functions catching
DIFFERENT exception types differ only in their LSDA's typeinfo
reference — the machine code is identical. v1 folded them; the folded
twin then unwound through the representative's LSDA and its exception
ESCAPED its own handler (constructed repro: exit 242 where truth is
65). The LSDA is now part of the fold identity: each candidate's
`.gcc_except_table.<suffix>` joins the digest, the refinement, and
the exact verify (typeinfo targets discriminate through the same
token machinery); a monolithic `.text` in an object with a bare
`.gcc_except_table` is ineligible — unattributable. This is the same
class of bug lld prevents by refusing LSDA-bearing sections and mold
by hashing FDEs; bald now matches mold's stronger form.

**Read-only data folding under `all`:** `.rodata`/`.rodata.*`
(non-MERGE) candidates, with the exec bit partitioning the class
space so a byte-identical function and const table can never alias.

**Merge-reference tokens:** references into SHF_MERGE sections now
compare by fragment CONTENT + intra-fragment delta (fragment start
found by scanning to the previous NUL — suffix references never
falsely equate), not by (file, section, offset) identity — two TUs
referencing the same string literal no longer block a fold. The
relocation addend moved from the structure digest into the target
token where it belongs.

mold self-link: 20,455 folds, text 29.47MB → 25.89MB (**−12.1%**;
mold reaches −18.0% — the remaining gap is mold's more aggressive
equivalence over data and FDE-carrying groups, banked as a known
delta, not a mystery). Suite 252/0 with two new adversarial tests
(catch-type divergence must not fold; identical rodata folds, kind
partitioning holds); refs byte-identical; gate green.

## Update — 2026-07-23 (round 84): --icf — the C++ linker feature bald was missing

Identical code folding, the language-driven feature both mold and
wild ship and bald lacked: C++ template instantiation produces
different-NAMED, byte-identical function bodies across TUs that
COMDAT dedup (same-name, ODR) cannot touch. New `bald-icf` crate:
classic partition refinement — seed class from relocation-masked
content + relocation structure, iterate each class through its
relocation targets' classes to a fixpoint, then verify final classes
by EXACT comparison against the representative (a hash collision can
cost a fold, never correctness). Folded sections ride the existing
discard machinery through binning/scan/eh (no duplicate copy jobs,
GOT demands, or FDEs), then their placements are rewritten to alias
the representative — address assignment and both symtab writers need
zero fold awareness.

`--icf=safe` honors SHT_LLVM_ADDRSIG (clang's address-significance
table): address-taken functions never fold, function-pointer
equality survives; objects without the table (gcc) contribute no
safe folds — lld's contract. `--icf=all` folds everything identical
under the flag's documented pointer-identity caveat.

**Results.** The mold self-link: **20,066 sections folded, text
29.47MB → 26.23MB (−11%)**, and the folded linker WORKS — it runs
and links a working program (transitive test). Calibration against
mold's own --icf=all on the same inputs: mold reaches 24.17MB —
bald v1 captures ~61% of mold's fold volume (mold also folds
read-only data; the honest v2 target). sqlite links and passes its
checks under --icf=all. Default-off is byte-invisible: refs
identical, gate green (after the now-routine PGO retrain — the
first gate run flagged w6null +1.6%, all stale-profile fit).

Two bugs the feature's own tests caught before any user could:
- crtn.o's `.fini` epilogue folded into its `.init` epilogue —
  byte-identical, and both are FRAGMENTS the linker concatenates
  positionally; `_dl_fini` jumped into the void. Candidates are now
  `.text`/`.text.*` only, excluding partial-function sections
  structurally (mold's rule too).
- Overlapping relocation sites in real mold objects inverted a
  masked-content gap slice → panic. Clamped; pathological reloc
  layouts now just hash fewer bytes.

Four regression tests pin: fold-and-keep-distinct (incl. the
recursive case), byte-invisibility when off, safe-mode address
significance, and C++ exceptions unwinding through folded frames
with deduplicated FDEs. Suite 250/0. ICF vetoes the incremental
fast paths (fold classes depend on content the patcher lets drift);
x86-64 only for now.

## Update — 2026-07-23 (round 83): hunting a breakthrough — template linking falsified, cross-output reuse banked

The hypothesis worth chasing: real builds link MANY binaries sharing
most inputs (`cargo test`, `make check` — fifty outputs, 95% common
objects), and no mainstream linker exploits cross-output redundancy.
Two ideas tested:

**Template linking (cross-output patching): falsified with a
mechanism.** The dream: link one test binary fully, produce siblings
through the existing shape-preserving patcher by treating "same line,
different driver object" as one-object drift. Groundwork held —
output bytes are input-path-neutral (a driver renamed to a stable
path links byte-identically), so template swaps are WELL-DEFINED. But
the patcher's shape gate requires an unchanged relocation reference
set, and real sibling drivers differ precisely by which library
functions they call: the swap was silently served by a FULL link (the
verdict marker, not the byte-compare, told the truth — identity holds
trivially when the "patch" is a full link; round 63's lesson about
checking the mechanism, not the outcome, applies to features too).
Widening the shape envelope to changed reference sets means redoing
resolution and layout — that IS a full link. Closed, not deferred.

**Cross-output parse reuse: works TODAY, banked.** `BALD_CACHE=<one
shared path>` across sibling links serves the parse-layer tables
(name hashes, COMDAT signatures, gc edges, merge scans) to every
binary in the build: **~14% wall per sibling at mold scale**
(162.0ms vs 187.7ms cold on the current noisy box; the ratio is the
robust claim). Byte-identical to cache-off links; 4 concurrent
sibling links sharing one cache file verified byte-identical (racing
writers degrade hit rate, never correctness — the round-72
corruption guarantee doing its job). Pinned by a regression test;
README documents the pattern. The null/patch records inside a shared
file describe whichever output linked last and are identity-rejected
by the others — by design, at the cost of thrash; a per-output
sidecar plus shared parse store is the ergonomic upgrade if this
pattern earns real use.

## Update — 2026-07-23 (round 82): reading wild's source — the gap, fully attributed

We have wild's source; this round read it with a measurement in hand
instead of an impression. System-wide page-frame accounting
(/proc/vmstat deltas around each link, quiet box) on W6:

    bald            42.5k pages allocated per link
    bald BALD_CACHE=0    29.9k
    wild            20.7k

Same output file, twice the memory churn — THAT is why bald degrades
more than wild when a host's fault path gets slow (yesterday's
evening batches), and why single-core margins narrow under load. The
gap decomposes exactly:

- **12.6k pages: the .bald-cache write** (15.5MB file + serialization
  in the forked teardown child). A feature wild doesn't have — it
  buys the 1.7M-instruction warm relink (~280x less work than wild's
  every-time cold link). Off the caller's critical path by design,
  but real system work per cold link; on a 1-core CI box it competes
  with whatever runs next. Documented trade, kept.
- **~9.3k pages: structural** (W8: ~10.7k, gc tables added). The
  biggest single piece is resolve's double store: shard-local
  `Vec<Global>` tables plus the dense concatenation both live during
  the merge — the whole global set materialized twice (~16MB
  transient peak). Closing it needs either two-pass resolution
  (double CPU on the hottest phase) or shard-indexed final storage
  (+~2 Ir on every `globals[gidx]` access, millions per link — the
  instruction gate would rightly fail it). Declined with numbers
  rather than deferred vaguely.

What wild's source actually showed, point by point: output written
through a plain MmapMut like ours but with NO populate machinery
(ours measured +11% in round 81 — we keep an advantage there);
inputs mmap'd like our >4KB path; and their `prepopulate_maps`
defaults to FALSE — the wild authors independently reached round
81's conclusion about populate syscalls.

Standing on today's quiet post-restart box, cold W6: bald 78-88ms,
wild 87-91ms — bald ahead again, confirming yesterday's losses were
host-state, not code. The remaining honest statement: bald buys its
warm-relink dominance and instruction-lean hot paths with ~2x wild's
per-link kernel memory work, and that bill only comes due on
degraded hosts. No code changed this round; the map of why is the
deliverable.

## Update — 2026-07-23 (round 81): the fault tax, attacked on its home turf

The premise: a lot of real linking happens on exactly this kind of
box — THP-less, fault-expensive, noisy shared host — so "fastest"
must include fastest HERE. Three experiments, measured with
interleaved A/B batches (alternating configs within each round so
host drift cancels), each landing differently:

- **Arena carve-time MADV_POPULATE_WRITE: catastrophically
  falsified.** One madvise per fresh 2MiB chunk should batch 512
  faults into one syscall. On this host it took the expand phase
  from 16ms to **5,849ms** — the process sat blocked at ×0.05 CPUs,
  and the fault counts didn't even drop. The populate syscall on
  anonymous memory IS the slow path on this host class; natural
  faults are comparatively fine. This also finally explains round
  66's prefaulter failure mechanistically.
- **fallocate on the output file: falsified**, −10% (95.0 → 104.3ms
  interleaved): this container's filesystem batches delayed
  allocation better than upfront extent allocation.
- **The existing output populate thread: confirmed +11%**
  (106.2 vs 119.5ms with it disabled) — file-backed populate
  overlapped with real work still wins even here. It now has the
  documented escape hatch it lacked (`BALD_POPULATE=0`), which is
  also how the A/B was run.

Net code change: one env gate. Net knowledge change: the anon-populate
door is closed with a mechanism, not a shrug; the one fault-tax
mitigation that works on this host class is confirmed and guarded.
Suite 245/0; W5/W6/W8 byte-identical; gate OK across all six
baselines.

## Update — 2026-07-23 (round 80): more programs — and the corpus paid out immediately

The FIRST new program found a shipping bug. zlib's `make test`
failed at runtime: `libz.so.1: undefined symbol: malloc, version
ZLIB_1.2.0`.

**The bug: versym index-space collision.** ELF has ONE index space
shared by `.gnu.version_d` and `.gnu.version_r`. bald numbered
version-script definition nodes from 2 AND needed-version records
from 2. A shared library carrying BOTH — its own version script and
versioned libc imports, zlib's exact shape — emitted colliding
indices (readelf prints the tell: "(*both*)"), and the loader
resolved `free@GLIBC_2.2.5` as `free@ZLIB_1.2.0` and refused to
bind. Why nothing caught it: the 245-test suite and difftest's
version-script shape link freestanding libraries that import no
versioned libc symbols; verdefs and verneeds had never coexisted in
one output. Fix: needed-version indices start after the verdef
range. Second find in the same file: a shared library's UND imports
carried the canonical-PLT st_value (an executable-only convention);
now 0, matching GNU ld.

Both pinned by a regression test (structural: no UND bound to an own
version node, UND st_value 0; functional: dlopen through the real
loader). zlib's full test suite passes.

**The corpus now has seven execute-what-you-link proofs** (three
fast from round 78 + four behind `corpus-check.sh --slow`):
- zlib: configure + full make test (static + shared, the bug's home)
- lua: interpreter runs coroutines/metatables (make, MYLDFLAGS)
- GNU grep: full upstream suite — **190 pass / 0 fail**
- CPython 3.12: `./configure && make` with bald linking the
  interpreter AND its C-extension modules — **67 shared-object
  modules, 0 failed imports**, json/hashlib/zlib round-trips pass
- (sqlite exe, sqlite .so, transitive bald-linked-mold from round 78)

Tarballs cached under /home/user/reference/corpus (survives
container rollbacks). Loud-skip per part, as always.

## Update — 2026-07-22: cache checksum considered and rejected

Post-round-79 the obvious next hardening was a content checksum on
the `.bald-cache` file. Rejected on the numbers, recorded so it isn't
re-litigated without them:

- The W6 cache is **15.5MB**; verifying it at load lands on the
  null-link hot path (1.69M Ir total). At the ledger's fast-hash
  rate (0.24 Ir/byte, the build-id FNV) that is ~3.7M Ir — roughly
  **tripling the null link** and adding ~1ms of memory-bandwidth
  work to a 2.8ms relink, paid on every rebuild forever.
- The class is already triple-guarded: per-entry validators
  (size/mtime/counts/strtab-len/symtab-hash) gate every served
  table; the decoders are hardened with ~79M fuzz executions behind
  them; round 72 proves 13 corruption patterns yield byte-identical
  output. A checksum upgrades "corruption tolerated correctly" to
  "corruption rejected earlier" — the same end state for the user.

If corruption robustness ever needs real strengthening, the design
to reach for is an index-only checksum (a few KB, negligible at
load) — not the full-file hash.

## Update — 2026-07-22 (round 79): coverage-guided fuzzing — two real panics found and fixed

The dumb mutation fuzzers (rounds 51+) never crashed bald. Coverage
guidance did, in minutes. New cargo-fuzz harnesses over the five parser
surfaces (ObjectFile::parse, scan_member, parse_archive,
SharedObject::parse, and the cache decoders via a hidden entry), ASAN
on, seeded from real objects; ~80M total executions at 35-54k/s.

**Finding 1 — the one that matters: a corrupted `.bald-cache` could
PANIC the linker** (`decode_patch_blob`, cache.rs:416: slice OOB on a
truncated blob). The cache file has no content checksum — header
sanity only — so a torn write with plausible length fields reaches
the decoder in production, and a panic there takes down the link
instead of falling back cold. That violates the core invariant
(every fast path degrades to a full link on any doubt). Round 72's
random corruption tests never found it; the per-section length
fields need specific garbage that coverage guidance synthesized
quickly. Fixed: every region read in the decoder is now
bounds-guarded up front; a bad length reads as "no cache".

**Finding 2 — minor: `scan_member`'s >64k-section extension read
`e_shoff + 0x20` unchecked**; a garbage e_shoff near usize::MAX
panics debug builds on the add overflow and would alias a bogus low
offset in release. Now a checked_add with a truncation-style error.

parse_object, parse_archive, and shared_object survived their
campaigns crash-free (their artifacts are all harness-leak OOMs — the
arena APIs leak by design under fork-mode fuzzing). All four crash
inputs are seeded into the committed corpora as regressions; both
fixed targets re-fuzzed clean.

Cost of the fix: zero measurable — gate all-green, w6null (the path
that runs the patched decoder every warm relink) +0.1%, within
noise. Suite 244/0; W5/W6/W8 byte-identical.

One more false-negative lesson for the collection: the first crash
replay after the fix reported "0 panics" — because the build had
FAILED and the grep found no panic lines in compiler errors. Replays
now assert on the runner's success line, not on the absence of
crash lines.

## Update — 2026-07-22 (round 78): W8 surveyed (diffuse) + execute-what-you-link

**The W8 profile pass came up empty, and that emptiness is the
finding.** 546.9M instructions annotated line-by-line: the top 20
functions hold 57% and every one is a known-lean kernel — parse 8.2%
(the biggest single item; W8's parse is ~2× W6's purely from
-ffunction-sections multiplying section count and section-name bytes
~10×), the AVX2 name scans, the gc mark (~34M, bit-packed rank/popcount
dense-index machinery), memcpy at 0.29 Ir/byte. For calibration: W1
before round 62 had a single memset at 12%. Nothing here clears the
gate's ±0.2% resolution floor with a defensible cut, so no code
changed. The +80M over W6 is data volume through lean paths, not
waste.

**The round's second half closed a real validation gap instead: we
had never RUN what bald links.** Byte-identity to refs proves
determinism, not correctness — round 68's auto-export bug produced
byte-stable wrong outputs for weeks. New `scripts/corpus-check.sh`,
three execute-what-you-link proofs, all passing:

1. **Transitive linker test**: bald links mold (47MB C++), the
   resulting linker RUNS, links a C program, that program runs —
   and the binary it produces is byte-identical to what the
   reference mold links. A linker linked by bald is
   indistinguishable from the original.
2. **sqlite as executable** (250k-line amalgamation — one huge
   object, the opposite shape of mold's 700 small ones): linked by
   bald, runs real SQL, `PRAGMA integrity_check` ok.
3. **sqlite as shared library**: bald-linked .so loaded through the
   real dynamic loader (ctypes), serves queries.

The sqlite amalgamation is cached under
`/home/user/reference/corpus/` (survives container rollbacks with the
rest of /home/user/reference). Wired into `test-all.sh --full` before
the perf gate; each part loud-skips when its corpus is missing. One
bug found during scripting — in my SQL, not in bald (`sum(a*b)`
missing its `FROM`): the corpus caught a test bug before it could
cry wolf.

## Update — 2026-07-22 (round 77): accessor diet falsified — PGO already paid that bill

First experiment run THROUGH the new gate, and the gate earned its
keep by killing it cheaply. Round 75's bisect showed the round-70
`sym_shndx` accessor indirection costing +8.9M instructions in plain
builds, smeared across per-symbol loops. The obvious fix: `&Sym`-based
variants (`shndx_of`/`real_shndx_of`) that skip the re-index of
`symbols[i]` — the record is already in the caller's hand — recovering
the index by pointer arithmetic only on the rare SHN_XINDEX path.
Nine hot sites converted (resolve, layout ×2, symtab write ×2,
output-dyn ×2, apply, eh-frame), suite 244/0, refs byte-identical.

Gate verdict: **a wash.** W6 +0.0%, W8 +0.0%, W1/W5 −0.2%,
musl/null +0.2% — all inside rebuild noise. The retrained profile
already absorbs the accessor overhead in the build we actually ship;
the +8.9M only exists in plain builds nobody runs. Reverted rather
than kept: the variants carry an unenforced aliasing contract ("sym
must borrow from THIS object's slice", index recovered by pointer
math) — a real maintenance cost buying an unmeasurable win. Same
policy as the round-66 prefaulter: no measured benefit, no merge.

What the round actually bought: the experiment took under an hour
end-to-end because the gate answers "did it help" per-workload with
±0.1% resolution. That loop — hypothesis, nine edits, gate, verdict,
revert — is the machinery the ledger has needed since round 60.

## Update — 2026-07-22 (round 76): the regression gate — drift now announces itself

Round 75 found 7.1% of instruction regression that had accumulated
silently across seven rounds. This round makes that structurally
impossible to repeat: `scripts/perf-gate.sh` callgrinds all five
workloads under the ledger protocol (cold: cache-off, `--no-fork`)
PLUS the W6 null-link fast path (warm cache, unchanged inputs — the
relink users feel), and compares against baselines checked into
`perf/baselines.txt`. Fails at +1.5%; flags −1.5% so improvements
ratchet the baseline down in the same commit (`--update`).

Checked-in baselines (Ir): W1 37.5M, W5 55.6M, **W6 466.7M**,
W8 546.8M, musl 5.09M, **W6 null-link 1.69M**. Verified properties:
- run-to-run determinism ±0.1% — the 1.5% tolerance has ~15× headroom;
- the gate CAN fail: a planted 2%-lower w6 baseline fails with
  "+1.9% REGRESSION", exit 1 — a gate that can't fail is round 74's
  skip-as-pass wearing a new hat;
- missing corpus or valgrind → loud SKIP with an explicit "nothing
  was checked" line, exit 0;
- **PGO stamp check**: `cargo test --release` silently replaces the
  PGO binary with a plain build (this exact clobber produced phantom
  regressions at the start of BOTH round 75 and this round —
  target/release/bald measured 491.9M until rebuilt). build-pgo.sh
  now stamps its output; the gate refuses a binary newer than its
  stamp instead of measuring the wrong build.

Wired into `test-all.sh --full` after the suite (with a build-pgo.sh
first, precisely because the suite just clobbered the binary).

## Update — 2026-07-22 (round 75): the quiet regression — PGO decay + a Bloom prescreen

A standings re-check after seven rounds of correctness work found W6
instructions at **494.2M against the round-64 ledger's 461.6M** —
a +7.1% regression nobody announced. Where it came from matters more
than the number:

**Attribution by plain-build bisect** (no PGO, so profile noise can't
lie; deltas only):
- round-68 auto-export commit: **+7.6M** (the DSO-name walk itself is
  only ~2.6M of that; the rest is collecting DSO undef lists at parse
  and the 16 extra dynsym entries rippling through hash/versym/write —
  semantic cost of a real bug fix, not waste),
- round-70 SYMTAB_SHNDX commit: **+8.9M** (the `sym_shndx` accessor
  indirection smeared across per-symbol parallel loops; no single
  dominant site),
- rounds 71–74: **±0** (test-only rounds are free, as they should be).

That sums to +16.4M of code. The other **~16M was PGO decay**:
`build-pgo.sh` builds with the COMMITTED profile, and nobody retrained
it after rounds 67-74 reshaped hot paths. At round 64 the profile was
worth 18.1M (479.7 plain → 461.6); by this round it was worth 1.9M
(496.1 plain → 494.2). The round-64 ledger rule — retrain after
reshaping hot functions — was violated by omission seven times.
Retrained (and the corpus script now lives IN the repo as
`scripts/pgo-corpus.sh` instead of tmpfs, where the last one
evaporated): **494.2M → 468.0M (−5.3%)**.

Second find, the measurement trap that keeps giving: the first
standings batch showed bald "7× faster" on W1 — because best-of-N
against a fixed output path lets bald null-link via its own cache from
iteration 2 on. Real cold-link protocol (fresh output path AND cache
file removed per iteration) is now in the ledger as the standard.
First failed-retrain attempt also went unnoticed because `| tail`
masked the exit code — the 11th harness trap, same family as the
grep-pipe one.

**The Bloom prescreen (−1.3M more).** The auto-export walk hashes
every DSO-visible name into the global table; on W6 only 62 of ~11k
unique names hit (0.6%). A 16-256KB Bloom bitmap over the global
names, probed with an O(1) boundary-bytes tag before the full-name
hash, screens the guaranteed misses. False negatives are impossible
(same tag both sides), so the export set — and the output bytes — are
provably unchanged; W5/W6/W8 byte-identical to refs confirm. Gated to
walks big enough to amortize the build (skips it for typical
few-DSO-symbol links). **Final: 466.7M, +1.1% over the ledger best**,
the remainder being the semantic dynsym growth plus accessor smear
that PGO mostly absorbs.

Cold wall standings on this box (best of 7, honest protocol): W1
1.65×, W5 1.37×, musl 1.48× — clear leads. W6/W8 swung between
0.82× and 1.05× ACROSS BATCHES (wild itself varied 71.7→87.2ms on
identical runs); this box's noise floor is wider than the margin, so
no wall claim for W6/W8 this round — the instruction ledger is the
standing metric until a quieter host shows up.

Suite 244/0; differential sweep 40/40 matched; identity pinned on all
three refs.

## Update — 2026-07-22 (round 74): skip census + coverage burn-down

Round 73 left two debts: silently-skipping tests, and the two
worst-covered ELF crates. Both paid down.

**Skip-as-pass is now permanently visible.** `scripts/test-all.sh` is
the single validation entry point: full suite, then a census of every
test body that bailed with "skipping: ..." (passing-test output
suppression hid these entirely). Current census in this container: **34
skip-passing bodies**, dominated by missing cross/osxcross/mingw
toolchains (12 arm64-Mach-O, 8 PE, 4+4 aarch64/riscv64 g++-specific,
plus singletons). A green suite now says exactly what it did NOT run.
`--full` adds the differential sweep, the incremental soak, and the
self-host build.

**bald-gc: 54.5% → 78.8% of lines**, via four targeted tests, each of
which found a genuinely unexercised behavior (not just unexercised
lines):
- `--gc-sections --defsym` — the fused resolve+gc arm is gated off by
  defsyms, so this combination takes the monolithic `gc_sections`
  fallback: ~390 lines (the whole tail of the crate) that NO test had
  ever executed.
- warm-cache relink — the cached gc-precompute decode path. First
  attempt at this test was wrong in an instructive way: relinking
  unchanged inputs null-links away without running gc at all, so the
  test edits one object and byte-compares the warm relink against a
  `BALD_CACHE=0` cold link of the same inputs.
- a hand-rolled `.eh_frame` FDE whose pc_begin reloc binds a GLOBAL
  symbol (no compiler emits this — gcc/clang/gas all use section
  symbols — but the format allows it): exercises the dense
  global-index translation in the FDE walk.
- `SHF_GNU_RETAIN` (`__attribute__((retain))`) plus `.ctors` /
  `.preinit_array` pinning: unreferenced sections that must survive
  collection.

**bald-output-apply: three real dynamic-TLS/PLT behaviors pinned**
(62.3% → 63.9% lines on lib.rs — modest by count, but the misses were
the point):
- TLSLD kept in a shared library (local-dynamic against the module's
  shared DTPMOD64 tls_index entry) — run through the real loader via
  dlopen.
- TLSDESC → IE relaxation for a DSO-defined thread-local. The first
  version of this test silently exercised nothing: without `-fpic`,
  gcc compiles extern-TLS-in-exe straight to initial-exec and never
  emits TLSDESC. Coverage caught the vacuous test; with `-fpic` the
  lea→mov rewrite is now confirmed executed and correct end-to-end.
- aarch64 shared-lib `bl` to a preemptible export must land in .plt
  (decoded from disassembly), with a JUMP_SLOT for the callee.

Overall workspace coverage: **69.0% regions / 69.8% lines** (from
64.3%/66.7%). Suite: **244 tests, 0 failures**. The remaining gc
misses are debug-stats lines and deep branches of the monolithic
fallback; the remaining apply misses are mostly aarch64/riscv64
reloc variants where no execution environment exists here.

The meta-lesson repeats round 63's: instrumentation that watches the
watchers pays for itself. Two of seven new tests were initially
vacuous (they passed while exercising nothing), and only the coverage
counters said so.

## Update — 2026-07-21 (round 73): coverage measured, and bald builds bald

Two firsts, both revealing.

**Code coverage, measured for the first time** (instrument-coverage
over the full suite plus real workloads plus a differential batch):
**64.3% of regions, 66.7% of lines overall** — and the distribution
is the real story. The ELF core sits at 81-98% (resolve 94.5%,
layout-dyn 96.0%, output 93.1%, cache 89.4%), with named weak spots:
bald-gc 54.5%, output-apply 62.3%, lto 62.7%, version-script 73.2%.
But the headline finding is environmental: **all 16 Mach-O tests and
10 of 11 PE tests silently skip in this container** (their toolchains
are absent), so those backends show 0-2% coverage while the suite
reports green — a "passing" suite was executing zero backend code.
Skip-as-pass is now a known hazard: coverage is the only detector we
have for it. The uncovered ELF regions are the standing to-do list.

**bald now builds bald.** scripts/selfhost.sh links the entire
workspace with bald as the linker and proves the self-hosted binary
produces byte-identical outputs. Getting there took three real
lessons: modern rustc links with bundled rust-lld
(-C link-self-contained=-linker opts out, but leaves -fuse-ld=lld, so
the stage dir must answer to BOTH `ld` and `ld.lld`); rustc swallows
the linker's stderr on success (probing blind); and — the dogfood
payoff — rustc passes **--no-undefined-version** on every dylib link,
which bald didn't accept. That flag is now implemented with GNU
semantics (every EXACT version-script name must be defined; globs
exempt), unlocking proc-macro dylib links. The round-72 aarch64 gate
test was also retrofitted to clang cross-targeting so it genuinely
executes here instead of skip-passing.

Suite 237/0; refs identical; the coverage to-do list and the
skip-as-pass hazard are the round's real deliverables.

## Update — 2026-07-21 (round 72): recovery and misuse — the last test tier

Five behaviors that only matter when something goes WRONG, none
previously pinned:

- **Tampered output**: truncated, same-length-corrupted, or deleted
  output files (crashed links, disk trouble) recover byte-identical —
  the output's own stat is part of the null proof and every tamper
  shape forces the full path.
- **Racing identical invocations**: four concurrent links on one
  output, three rounds — identical inputs make interleaved writes
  benign, the atomic cache rename never tears, and the post-race
  relink stays correct.
- **The aarch64 gate**: a patch-shaped aarch64 --incremental edit
  takes the full path, never a patch verdict (skip-guarded on cross
  tools; validates wherever they exist).
- **Escape hatches**: BALD_NULL=0 and BALD_PATCH=0 actually force
  full links, bytes identical.
- **LTO's null veto**: an identical LTO relink never null-links (the
  plugin's output isn't reproducible by a stat sweep).

The soak also gained its two missing regimes: **--gc-sections**
(verdicts turn conservative — 2 patches / 78 fulls — exactly the
sound direction when jobs are a gc'd subset of sections) and
**archive members** (member edits re-pack the .a and correctly force
full links; loose-object edits still patch). Seed 72: 475 cycles
across six targets, all byte-identical. Suite 237/0. README gains the
stated mtime trust boundary (identical size + identical nanosecond
mtime + different bytes is invisible to stat — the blind spot every
mtime-based tool shares).

## Update — 2026-07-21 (round 71): interposition, eager binding, and a second (and third) referee

The differential harness's last planned shapes, plus reference
diversity:

- **LD_PRELOAD interposition**: a preload library (built once by the
  system toolchain, constant across both sides) redefines extern-C
  functions from the generated program. The runtime must interpose
  exactly the references each linker made preemptible — exe-internal
  calls bind direct and keep their original behavior, the shared
  library's cross-boundary calls interpose — and both linkers'
  outputs run under the same preload and must agree on the checksum.
- **-z now**: eager binding on the executable link, flushing out any
  PLT/GOT shape a lazy resolver would paper over.
- **--ref PATH**: the reference side can now be any linker binary,
  staged the same -B way as bald.

**300/300 matched this round: 150 vs GNU ld, 100 vs mold, 50 vs
gold** — three independent referees, so a blind spot shared with any
one of them no longer hides. The generator now covers static,
shared-split, TLS, gc-sections, debug-info, dlopen, version-script,
interposition, and eager-binding shapes.

## Update — 2026-07-21 (round 70): SHT_SYMTAB_SHNDX lands — >64k-section objects link

The round-67 contract ("a clean diagnostic, never a silent mislink")
upgrades to full support. Parse loads the extended-index table as a
validated parallel u32 array; two accessors — sym_shndx(i), and
sym_real_shndx(i) as the XINDEX-aware form of the ubiquitous
"defined in a real section" test — replaced 27 raw st_shndx index
uses across layout, gc, both symtab writers, the apply-phase merge
path, eh-frame, relocatable output, and resolve's comdat masking.
The incremental patch machinery already auto-rejects such objects at
the fingerprint (raw e_shnum reads 0), so no new interaction there.

Landed in three pushed increments (parse table, then consumers) as
container-restart insurance. The 65,400-section test object — entry
path calling a function in one of the LAST sections, unreachable
without the extension — links and runs exit-identical to GNU ld.
Suite 232/0, W5/W6/W8 byte-identical (the refs double as proof the
conversion is a no-op below 64k sections), differential 60/60.

## Update — 2026-07-21 (round 69): the differential harness grows — dlopen and version scripts

Following round 68's find, the generator gained two more shapes: a
dlopen mode (the executable loads the bald-linked .so at runtime with
RTLD_NOW|RTLD_GLOBAL and calls an entry point through dlsym — .gnu.hash
lookups, runtime binding, and the loader scope all under test on both
halves), and a version-script mode (the .so's exports pinned under a
version node with a `local: *` catch-all — export filtering and
versioned binding, differentially).

**390 iterations across two fresh seed ranges: 390/390 matched** (the
only two initial non-matches were a harness bug in the new dlopen
pruning — fixed, re-run clean). The DSO fuzzer re-ran over the
round-68 SharedObject::parse change (undef collection): 8,265 runs,
0 findings. The suite's differential surface now spans static,
shared-split, TLS, gc-sections, debug-info, dlopen, and version-script
shapes against GNU ld.

## Update — 2026-07-21 (round 68): the differential earns its keep — a real dynamic-linking bug

Round 67's audit extended the differential harness with TLS variables
and a SHARED-LIBRARY mode (a random subset of TUs becomes a .so,
linked by each linker under test; weak/strong interposition, TLS
models, and commons all cross the boundary). It found mismatches
within its first 30 iterations — exit codes off by exactly the sum of
the program's common symbols.

The bug: a definition in the EXECUTABLE whose name a participating
shared library also defines or references was never exported to the
executable's dynsym without --export-dynamic. At runtime the library
bound its own interposable copy while the executable used its
internal one — a common written through the .so read as zero in
main. GNU ld and mold auto-export exactly this set (any regular
definition a DSO in the link touches); bald now does too, driven by
newly-recorded DSO undefined-symbol lists plus their defs, with the
same visibility and --exclude-libs gates as --export-dynamic, and
with internal binding untouched (auto-exports are never preemptible
within the executable).

Validated: both failing seeds fixed; 60/60 differential iterations
across static/shared/TLS/gc shapes; a pinned regression test where a
bald-linked .so writes exe data and calls an exe function back with
no --export-dynamic anywhere. Suite 232/0. W6/W8 reference outputs
intentionally changed for the first time in the arc: mold's binary
gains 16 dynsym entries (C++ template instantiations libstdc++ also
defines), zero removed — the GNU-ld set — and the refs were
regenerated and re-verified. Soak seed 68 clean.

The moral for the ledger: the hand-written suite (231 tests at the
time) had every FEATURE covered, and this still lived in the seam
BETWEEN features — randomized differential testing against a
reference implementation is the only harness that looks there.

## Update — 2026-07-21 (round 66): the scaling gap, diagnosed — and its fix falsified

The parallel-scaling arc got its quiet-enough window. Instrumented
decomposition (rusage CPU vs wall, interleaved, --no-fork so nothing
hides in a child):

|            | cpu-ms | wall  | scaling |
|------------|--------|-------|---------|
| bald 1-cpu | 210.2  | 210.9 |         |
| bald 4-cpu | 241.1  |  98.3 | 2.15×   |
| wild 1-cpu | 291.4  | 292.2 |         |
| wild 4-cpu | 288.3  |  96.4 | 3.03×   |

Two facts fall out. bald does **28% less total work** than wild on the
same link — the instruction arc, visible in CPU time. And the scaling
difference is not idle cores but **overhead work**: parallel bald
burns +15% more CPU than serial bald (wild: ±0%). The mechanism is
the ~30k page faults the phase stats have always shown, each
contending on mmap_lock across the pool — and the root cause is
environmental: **this container grants no transparent huge pages at
all** (AnonHugePages pinned at 0 during a link, even in madvise mode
with MADV_HUGEPAGE requested and 2 MiB-aligned regions). Every
one-fault-per-2MiB design assumption in the allocator and arenas
silently degrades to 4 KiB faulting here.

The candidate fix — a background thread chasing the allocator's carve
frontier with MADV_POPULATE_WRITE, mirroring the write phase's output
prefetcher — was built, measured, and **falsified**: interleaved A/B
showed +7.6% CPU and +10% wall with the prefaulter ON. Reverted. The
asymmetry against the output prefetcher (which measurably wins) makes
sense in hindsight: the output map's consumer is sequential bulk
copying that outruns its faults, while allocator pages are consumed
fine-grained and immediately — the populate thread just serializes
zeroing the workers would have parallelized as faults, plus loses the
race and re-walks.

Verdict for the ledger: on THP-less hosts bald's parallel design is
at its practical floor, and the W6/W8 wall lead (~3-6%) rests on the
work-volume advantage. On hosts that actually grant huge pages, the
fault count drops ~500× by design and the +15% parallel overhead
should mostly vanish — re-measure there before touching this again.

## Update — 2026-07-21 (round 64): merge-lookup radix bucket — W5 −4.0%, W6 −2.8%

The W5 profile's named target falls: `map_offset`, the binary search
mapping each merge-section reference (S+A → output fragment
position), ~17 mispredicting probes per lookup with hundreds of
thousands of lookups on debug-heavy links (.debug_* → .debug_str). A
radix bucket index — the last fragment at or below each 64-byte
input window — turns a lookup into one indexed load and a 2-3 step
walk.

Two measurement lessons paid for along the way, both recorded:
built EAGERLY the index cost the mold link +7M instructions, because
its merge references overwhelmingly resolve through the precomputed
value table and never call map_offset — the index is now built
lazily on first lookup. And the first post-change callgrind runs
showed a REGRESSION on both workloads that wasn't real: the PGO
profile predated map_offset's new shape, and its stale inlining
decisions swamped the win until the profile was retrained (add it to
the ledger: after reshaping a hot function, retrain before judging).

Fresh profile vs pre-change baselines: **W5 58.50M → 56.14M Ir
(−4.0%); W6 475.01M → 461.61M (−2.8%, bucket + profile refresh
combined)**. Byte-identity vs refs, suite 228/0, soak seed 64 clean.
The instruction arc's running total: W6 527.3M → 461.6M (**−12.5%**),
W1 −12%, W5 −4%.

## Update — 2026-07-21 (round 63, corrected): the honest standings — bald leads everywhere

**Correction first.** The initial version of this entry reported wild
leading W6/W8 at 4 threads (0.79×/0.73×) and retired bald's claim.
That measurement was WRONG — a new instance of the session's
recurring instrumentation lesson, the tenth in the ledger: the timing
harness used `capture_output`, whose pipes are held open by bald's
forked TEARDOWN CHILD, so bald's wall included post-link teardown
that wild (fork-free) never pays and no build system ever waits for.
The phase stats exposed it: bald's phases summed to ~50 ms against a
"measured" 71.6 ms wall. With output sent to /dev/null (what the
shell harnesses always did — only the direct child is waited on), the
interleaved best-of-12 table, same binary, same box:

| workload | bald full | wild | ratio |
|----------|-----------|------|-------|
| W1 (2000 objects) | 11.7 | 23.6 | **2.02×** |
| W5 (C++ -g)       | 10.6 | 14.9 | **1.40×** |
| W6 (mold link)    | 57.8 | 61.3 | **1.06×** |
| W8 (mold + fs)    | 58.2 | 59.9 | **1.03×** |
| musl static       |  4.4 |  7.4 | **1.68×** |

**bald leads every workload**, decisively on the small/medium regime
and by a nose on the two big C++ links. Single-CPU W6 (fixed harness,
taskset): bald 153.1 vs wild 202.5 — **1.32×**, the rounds 60-62
instruction diet made real. Repeat links: bald's cached W6 null-link
is **2.8 ms** vs wild's ~60 ms full relink (~21×); one-object edits
patch in ~3-12 ms.

The scaling observation survives the correction, with truthful
framing: from 1 to 4 cores wild scales 3.3× on W6 to bald's 2.65×.
bald wins on work volume, not scaling — the W6/W8 leads would widen
from ~5% toward the single-thread 30% if the big-link phases (extract
×1.7, layout ×2.7, write ×2.7, resolve ×3.2) approached ×4. That
remains the named axis for a future arc, now as widening a lead
rather than closing a deficit.

## Update — 2026-07-21 (round 62): the untouched workloads — W1 −12%

Callgrind over the three workloads the W6 arc never profiled. The
find of the round was on the many-objects flagship: **12% of W1's
instructions were one memset**, hiding in the input read path behind
broken caller attribution (`--separate-callers=3` pinned it). Every
staged file read scrubbed its whole recycled probe tail to uphold the
arena's zero-fill guarantee — the round-53 flake fix — but a file
that FITS its probe recycles bytes the read never touched, and every
one of W1's 2000 objects fits (all under 4KB, average 1.6KB). The
link was re-zeroing ~5MB of already-zero memory.

`shrink_last` now takes the caller's dirtied byte count and scrubs
only the written-then-recycled intersection: nothing on the fit path,
exactly the old behavior on the overflow-to-mmap path — which is the
case the flake fix was actually about. **W1: 42.42M → 37.33M Ir
(−12.0%).** The guarantee's original regression test
(glibc_static_hello) run 60 times clean; suite 228/0; W5/W6/W8
byte-identical to refs; soak seed 62 clean.

Also recorded from the profiles: W5 (C++ -g) puts ~20% in
apply_relocations, dominated by per-reloc merge-fragment lookups for
`.debug_str` — real but diffuse, and bald already leads that workload
1.4×; W7's head is the gc mark pass (5.6%) over the same name
machinery W6 shares. Neither has a concentrated cut left of W1's
kind.

## Update — 2026-07-21 (round 61): structural pass — W6 −4.3% more (−9.9% for the arc)

Two finds in the round-60 profile, both the "work that need not
happen" kind:

**The phantom probe (−~7M).** The warm-relink cache key was built
unconditionally for every standalone object, and that key gates a
probe hashing the WHOLE symtab + shstrtab per file. With the cache on
the probe earns its keep (it pins the served name tables to content
and keys the fresh recording); with the cache off — the cache-off
full-link fight this arc measures — it was pure waste. The key now
exists only when the cache does.

**AVX2 for the NUL scan (−~14M).** Round 60's SSE2 length scan,
widened to 32 bytes per compare with a once-cached runtime detection
(SSE2 path kept as fallback). Mangled C++ names average ~100 bytes on
this link — half the loop trips.

**W6: 496.31M → 475.01M Ir (−4.3%); the arc totals 527.30M → 475.01M
(−9.9%)**, `parse_impl` 102.3M → 53.6M (−48%). musl 4.93M — no
regression from the detection branch. W5/W6/W8 byte-identical to the
refs; warm-cache null and content-verified-null verified live; suite
228/0; soak seed 61 clean (335 cycles byte-identical).

Falsified/deferred for the record: reworking the build-id digest
(~12M Ir, 3-lane FNV at 0.24 instructions/byte) — a wider hash can't
vectorize its 64-bit multiplies on AVX2, and swapping the algorithm
changes output bytes (build-id is content), which churns every stored
reference for a bounded ~2% win. The head of the W6 curve after this
round: parse 11.3%, apply_relocations 5.6%, output copy 5.0%,
scan_file 4.6% — all genuinely diffuse now.

## Update — 2026-07-21 (round 60): the name-hash diet — W6 instructions −5.9%

Back to raw speed, on a day too noisy for wall clocks (±15% between
batches), so this round is measured in callgrind instructions — exact
and box-independent. Two changes, both identity-pinned:

**Split scan-then-hash on the symbol-name paths (−5.0%).** Callgrind
on the cache-off mold self-link put 26% of ALL instructions inside
`parse_impl`, dominated by the fused SWAR NUL-scan+hash loops over
global names — this link hashes ~50MB of mangled C++ names, and the
fused loop paid ~11 instructions per 16 bytes just deciding "no NUL
yet". The paths now find the length first (SSE2 compare-to-zero +
movemask, ~5 instructions per 16 bytes, x86-64 baseline) and hash
branch-free over the known length. The word sequence fed to both hash
chains is bit-identical to before, which the reference outputs prove
end to end: routing hash → shard order → intern order → symbol order
→ bytes, all unchanged. `parse_impl` fell 102.3M → 76.0M Ir (−26%).

**PGO retrain (−1.0% W6, −1.4% null-link).** The committed profile
predated rounds 55-59 entirely; retrained on the six workloads plus
the incremental ladder (prime / null / verified-null / patch-grow /
patch-shrink, and a warm W6 null-link) so the fast paths are profiled
for the first time. musl flat (+0.6% — within callgrind's noise floor
for a 5M-instruction run).

Net: **W6 full link 527.30M → 496.31M instructions (−5.9%)**. Suite
228/0, W5/W6/W8 byte-identical to refs, soak seed 99 clean. Remaining
W6 instruction map after this round: parse 15.3%, apply_relocations
5.3%, output copy loop 4.8%, reloc scan 4.4% — the head of the curve
is now genuinely flat.

## Update — 2026-07-21 (round 59): soak — rounds 57-58 under randomized fire

Pure validation, no code changes to the linker. The new repair paths
(eh_frame FDE body-copy, dynsym st_size, the patched[]/pad/zero_to
fixes) went through a randomized differential soak, now committed as
`scripts/soak-incremental.py`: four target types — a static no-libc
executable with default unwind tables (leaf AND non-leaf functions),
a shared library with exported symbols, a gcc-driver dynamic PIE, and
a static C++ binary that throws through an edited middle frame —
each cycled through random body edits (grow and shrink, random
function each time), with EVERY relink byte-compared against a
scratch incremental link of the same inputs and every executable run.

**1,340 cycles across four seeds: ~780 patch-links, the rest full
fallbacks from slot-crossing edits — zero divergence, zero crashes,
every C++ cycle caught its exception.** The verdict mix is the point:
roughly 60% of random real-shaped edits stay on the patch path, and
100% of everything — patch or fallback — matched the scratch link
exactly.

Also re-run for the changed cache format (BALDHC9): the five fuzzers
(~79,000 runs — semantic 15.7k, archive 15.9k, structural 15.1k, DSO
9.2k, text 23.2k), all clean through both cache decoders; and the
W8 mold-link state machine (prime → null → touch-null), output
byte-identical to the stored reference at every step.

## Update — 2026-07-21 (round 58): dynsym st_size repair — the incremental story closes

The one remaining refusal from round 56 is gone: a global symbol's
size drift with a dynsym present no longer forces a full link. The
dynamic writer records an (input symbol → output dynsym entry) slot
for every dynsym entry that is defined by a regular object symbol —
and that completeness doubles as the export test: a drifted global
ABSENT from the map is proven un-exported, so symtab-only repair is
safe; present, and the patch writes the new st_size into both tables.
Synthetic dynsym entries (imports, copy-relocation aliases,
linker-defined) have no object origin and no coupling to `.o` edits;
common symbols still reject at the existing section gate.

Validated: a shared library's exported function edited in place →
patch-link with st_size repaired in `.dynsym` AND `.symtab`,
byte-identical to a scratch incremental link, grow/shrink chain and
null verified, and a live caller of the patched `.so` sees the new
behavior. An `--export-dynamic` executable: same, output correct. A
plain dynamic PIE (the C++ exception binary from round 57, linked
non-static): the un-exported global now patches where round 56
refused — with the throw-through-patched-frame behavior intact.
Suite 228/0; W5/W6/W8 byte-identical to refs.

With this, every repair named when `--incremental` landed is wired:
section bodies (window and resize), rela snapshots, symtab st_size,
eh_frame FDEs, dynsym st_size. What still falls back, falls back by
DESIGN (slot overflow, new/changed relocation identity, GOT/TLS
forms, structural eh_frame or symtab drift, commons) — every fast
path remains gated on proving the output byte-identical to the link
it replaces.

## Update — 2026-07-21 (round 57): eh_frame repair — default-flags C and C++ patch in place

The last round's remaining blocker is gone, and by more than was
planned. The plan was field-level pc_range repair; the first C++ test
showed why that would have been near-useless: any edit to a NON-LEAF
function also moves the FDE's CFI advance deltas (the epilogue row's
DW_CFA_advance_loc), so "everything but pc_range is byte-identical"
only ever holds for leaf functions. The shipped design repairs the
whole record instead: the output's FDE bytes are the input's verbatim
except the CIE pointer and the relocated fields (pc_begin, LSDA
pointer), so the patch copies the NEW FDE body over the recorded
output slot and window-restores just those fields — pc_range, CFI
deltas, and any other body drift ride along, with zero DWARF
interpretation at patch time. Soundness gate: record structure
(boundaries + CIE bytes) and `.rela.eh_frame` byte-identical;
restored fields are position/symbol quantities the stable layout
keeps fixed. `.eh_frame_hdr` needs no touch (pc_begin values and FDE
addresses don't move).

Validated end to end: default-flags `-O1 -ffunction-sections` C body
edit → patch-link, correct exit, byte-identical vs scratch. Static
C++ with default flags: a middle function resized by an edit, then an
exception thrown BENEATH it — the unwinder walked the patched frame
via its repaired FDE, and the binary matches a scratch link byte for
byte. Grow → shrink → null → regrow cycles all verify. Editing the
thrower across a slot boundary falls back to full, as designed.

The shrink-back-to-layout-size cycle flushed out three real bugs in
committed rounds, all fixed: (1) st_size/FDE repair was gated on the
RESIZE path, but a shrink back to the exact layout size takes the
window path — a new `patched[]` (any approved body patch) is the
correct gate; (2) that same window patch left stale tail bytes in the
slot from the earlier, longer content — window patches over padded
sections now re-zero to the slot; (3) the resize path would have
accepted size drift in sections the layout never padded (`.data`),
overwriting the neighbor — a recorded pad-eligibility bit (mirroring
the layout's predicate exactly) now guards it. Also fixed: GCC's
driver passes `-plugin-opt=-fresolution=/tmp/ccXXXXXX.res` with a
fresh temp name every invocation, which silently disabled every fast
path for compiler-driver relinks; it is now masked from the args
hash. Suite 227/0; W5/W6/W8 byte-identical to refs.

Remaining for the incremental story: dynsym st_size repair for
exported symbols (same slot mechanism, recorded from the dynamic
symtab writer) — until then a global's size drift with a dynsym
present still takes the full link.

## Update — 2026-07-21 (round 56): st_size repair — the first C blocker falls

Round 55 named two blockers between the drift patcher and real C
code. The first — st_size — is done: a compiled function's body edit
changes its symbol's size alongside its section's, which used to read
as "symtab drifted, shape broken, full link". The shape check now
proves the symtab changed in NOTHING but st_size (a masked symtab
hash with the size field zeroed per entry, plus stored per-symbol
sizes), requires each changed symbol to be defined in a
resized-approved section, and repairs the output symtab in place
through an (input symbol → output entry) map the write phase records.
Exported symbols with a dynsym present are refused until the matching
dynsym repair is wired.

Measured behavior with `-ffunction-sections
-fno-asynchronous-unwind-tables`: a REAL C body edit — new
arithmetic, new size, new st_size — relinks as a patch, verdict and
exit code and byte-identity vs a scratch incremental link all
verified, chained edits included. A new call appearing falls back to
the full link (which then correctly reports the undefined symbol).
With default flags (unwind tables on), the same edit still takes the
full link: eh_frame pc_range repair is the one remaining blocker, and
the recording machinery it needs (write-phase output-offset capture,
in-place commit repair) now has two worked precedents. Suite 226/0.

## Update — 2026-07-21 (round 55): stage 3 lands — size-drifting edits patch in place

The size-drift patcher is real: under `--incremental`, an edited
function that GROWS or SHRINKS — with its relocations moving — patches
into the existing output in milliseconds, byte-identical to a scratch
incremental relink. The full ladder is integration-tested: grow+move,
a chained second edit across a forced writeback, shrink-restore, and
the fallbacks (slot overflow, a new relocation appearing, GOT types,
symtab drift).

Three design pieces made it sound WITHOUT persisting any layout state:

1. **Quantized slots.** The round-54 slot rule (pure function of size)
   had a flaw for drift: any size change would move the slot and the
   whole layout behind it. The rule is now a 1-1.5-2 ladder (64, 96,
   128, 192, ...) picking the smallest rung ≥ size×1.5+48 — sizes
   within a rung share the EXACT slot, so the patch invariant
   (identity vs a scratch incremental link) holds precisely while
   slot(new) == slot(old), and a first fixed-quantum attempt that left
   a 20-byte function 3 bytes of drift room taught the ladder shape:
   tolerance must be PROPORTIONAL (~22-33% at every size). Cost:
   +48% output size (holes), still zero wall.
2. **The transplant identity.** For a relocation with unchanged
   (type, symbol, addend), the value a full relink would store at the
   new offset equals the OLD stored value plus (old_offset −
   new_offset) for PC-relative forms — same section base on both
   sides — and equals it exactly for absolute forms. So the patcher
   recovers everything from the old output bytes; no symbol values,
   GOT maps, or FragMaps persisted. Restricted to types whose apply
   never rewrites instruction bytes (PC32/PLT32/32/32S/64/PC64).
3. **Rela snapshots, refreshed in place.** The cache stores each
   eligible section's relocation records and rewrites them on every
   patch commit, so chained edits transplant from the true current
   positions. A subtle unification fell out: the stage-2
   window-restore path is valid only while the stored window hash
   matches — after a prior drift, the output's relocation positions
   are the previous content's, and the snapshot path takes over even
   for SAME-size edits.

Two bugs the road surfaced, both worth their ledger entries:
- **The writeback time bomb** (latent in the whole fast-relink
  feature since round 48): mmap writeback updates the output's mtime
  up to ~30 s AFTER the link, so the recorded output stat silently
  expired and every later null check quietly became a full link —
  invisible to fast test loops, which always relinked before
  writeback. The output is now fsync'd (in the teardown child for
  full links) before its stat is recorded; null links survive a
  forced `sync`.
- **The two "olds"**: the transplant bounds-checked snapshot offsets
  (positions in the PREVIOUS content) against the LAYOUT-time size;
  after one drift patch, a second edit was wrongly rejected. The
  readable bound is the slot.

And the instrumentation ledger grew again: argv drift hit the
harnesses twice more (a prime without --stats; a grep pattern that
excluded the verdict lines), bringing the session total to eight.
Every "mystery" in this round's debugging was resolved by adding one
more printed fact, not one more theory.

C-code coverage remains future work, precisely scoped: st_size repair
in the output symtab/dynsym (a compiled function's .size changes with
its body) and eh_frame pc_range repair are the two blockers for the
dominant real-world case; both have designed solutions in round 51's
notes and now a working transplant engine to land on.

## Update — 2026-07-21 (round 54): stage-3 groundwork — the padded layout

Stage 3 (patching SIZE-drifting edits) begins with its foundation:
`--incremental`, a layout mode that gives every .text-class section a
deterministic growth slot (25% + 16 bytes, 16-aligned;
`incremental_slot` is a pure function of the section size, shared
with the future patcher so nothing needs persisting). The invariant
carries over unchanged: patches under `--incremental` must equal a
full `--incremental` relink byte-for-byte — verified already for the
stage-2 (same-size) patches, which compose with the mode as-is.

The safety boundary is a NAME rule, and it is load-bearing: only
executable PROGBITS whose output section is `.text`/`.text.*` get
slack. That excludes `.init`/`.fini` — concatenated code fragments
that FALL THROUGH across objects; padding them breaks every program —
and init/fini arrays and `__start_`/`__stop_`-iterated sections,
where padding injects null entries the runtime would walk or call.
Function sections are self-contained by construction (the same
assumption --gc-sections already relies on), so their tails pad
safely.

Measured on the mold link: **+14.4% file size** (47.3 → 54.1 MB, all
holes) and **zero wall cost** (68.9 vs 68.9 ms median full link — the
slack is never copied, only mapped). Repeated incremental links are
byte-identical; the incrementally-linked mold RUNS; C++ exceptions
unwind through padded text (the eh_frame machinery is untouched — FDE
ranges cover real bytes, pads sit between them); null links and
shape-preserving patches work under the flag. Suite 224/0.

What remains for full stage 3, recorded for the next session: the
size-drift patcher needs (a) fit checks against the recomputed slot,
(b) re-APPLICATION of the changed object's relocations rather than
window restoration — which requires persisted per-file symbol values,
GOT/TLS addresses, and merge FragMaps (or the conservative subset:
text-only edits whose reloc (type, symbol) multiset is unchanged, so
no new GOT/PLT entries are needed and no dynamic relocation moves),
and (c) output-symtab st_size repair for the edited function symbols.
The conservative subset covers the dominant edit — a function body
change under -ffunction-sections — without persisting FragMaps,
because function symbols sit at offset 0 of their own section and
never move while the section stays in its slot.

## Update — 2026-07-21 (round 53): the soak — validating six rounds of churn

Rounds 46–52 replaced the allocator, rewrote the cache format twice,
and taught the linker to skip and to patch its own output. The
historical correctness baseline (~18k fuzzer runs, recorded before any
of that) no longer covered the binary being shipped, so this round is
pure validation — no changes, just evidence:

- **Differential vs GNU ld**: 150/150 randomly generated multi-TU
  programs (COMDAT, weak/strong, commons, archives, gc-sections,
  debug info) linked by both, byte-executed, exit codes identical.
- **Fuzzers, 0 findings across 156,948 runs**: semantic reloc/symbol
  corruption 32,903; archive structure 35,109; DSO 23,434; structural
  34,604; text 30,898. No crashes, panics, or hangs — through the new
  allocator and both cache decoders.
- **Fast-relink state machine**: repeated full → null → touch-null →
  patch → restore-patch cycles on the mold link, with the output
  compared against the stored reference after every step — identical
  every time, including after patch/restore round-trips (a patch that
  puts the original bytes back reproduces the original output
  exactly).

One more instance of the session's recurring instrumentation lesson,
for completeness: the mold rsp files carry their own `-o`, so a
harness placing `-o` BEFORE the @rsp silently links to the rsp's
target. Sixth occurrence; the harnesses now all place -o last.

## Update — 2026-07-21 (round 52): PGO, adopted on its second trial — and the patch path hardened

**Landed: profile-guided optimization.** An earlier round measured PGO
as instructions-down but wall-up and shelved it with a note to retry
on a quiet host. The host went quiet for a window today, the retry
ran, and this time PGO wins everywhere: musl warm 5.62M → **4.90M**
instructions (−13%), W8 warm 431.1M → **424.1M** (−1.6%), and wall
minimums improved on every workload at both 4 threads (musl −0.25,
W5 −0.27, W6 −0.9, W8 −3.5 ms) and 1 thread (musl med −4% at 20/30
wins, W8 min −5.5 ms). What changed since the failed attempt: the
codebase (allocator, cache paths) and the training corpus — profiles
now cover all six workloads plus warm and null flavors. Adopted as
the release build: `pgo/bald.profdata` is committed (3 MB),
`scripts/build-pgo.sh` builds with it (graceful degradation as code
drifts), `scripts/pgo-train.sh` regenerates it against a corpus.
Byte-identity and the 223-test suite hold under the PGO build.

**Hardened: the patch path.** Multi-object patches (4 files × 2 flips
in one relink) and default fork-mode patches both verified
byte-identical to scratch links; a post-patch relink of restored
content correctly patches back. Two measurement notes for the file:
(1) with `--no-fork`, a full relink whose args or inputs changed pays
the cache rewrite INLINE — including fingerprint hashing of every
input (~350M instructions on W8). Fork mode (the default) does this
in the lingering child where it is invisible; `--no-fork` callers on
cold caches see it. (2) The argv-consistency trap struck the
instrumentation twice more — a different -o POSITION is a different
args hash — bringing the session total to five. The ledger rule
stands: every A/B harness must byte-compare its argv strings, not
just its intent.

## Update — 2026-07-21 (round 51): incremental stage 2 — the shape-preserving patch

Stage 2 of incremental relinking landed the same day as stage 1, and
it keeps the invariant that makes it trustworthy: **a patch is only
taken when the result is provably byte-identical to a full relink.**

The observation: a changed object whose link-visible shape is intact —
identical section table, symtab, string tables, relocation sections,
merge/eh-frame/note content — feeds the link the exact same decisions.
Only its raw section bytes differ, and a full relink would place them
in the same slots and apply the same relocation values over them. So
the patch is: copy the new section bytes into the recorded output
slots, restore the previously-applied bytes over every relocation
window (±8/+16 around each r_offset — wide enough for every TLS/GOT
relax rewrite), and recompute the content-hash build-id with the
descriptor zeroed, replicating the full link's hash-then-write order.
Identity holds BY CONSTRUCTION: relax decisions read only window bytes
(a window hash proves them unchanged), applied values read only
unchanged state, non-window bytes are the raw copy.

Machinery: per-entry patch blobs in the cache (per-section content
hashes, window hashes, eligibility flags, and the write phase's
recorded placements), fingerprinted by the lingering teardown child;
`fast_relink()` returns Full/Null/Patch, and a content-mismatched
input is shape-checked instead of failing. Every doubt — window
drift, merge/eh/symtab/strtab/shdr drift, size change, riscv
(deletion-based relaxation breaks fixed slots), missing state — is a
full link. `BALD_PATCH=0` is the escape hatch.

Measured: one object changed in the 700-file mold link relinks in
**10 ms** (patch phase 5.4 ms) instead of ~90 — verified bit-identical
to a scratch full link, twice (a byte flipped outside windows in a
real mold object; a C constant edit that runs and returns the new
value). The adversarial battery all falls back correctly: a byte
flipped INSIDE a reloc window, a merge-section string edit, a symbol
rename, a size-changing edit. One measurement lesson recorded: the
first patch attempt took 416 ms because `patch_output` called msync —
synchronous writeback of the whole 47 MB output; the full link never
flushes (page-cache coherence is the contract), and now neither does
the patch. And one test-harness lesson, learned twice this session:
a verdict helper that invokes the linker more than once reports the
SECOND invocation's verdict; every earlier \"anomaly\" in the battery
was the harness, not the linker.

The relink cost ladder is now: nothing changed → ~4-8 ms (stat sweep);
timestamp churn only → +content re-hash of churned files; same-shape
edits → ~10 ms patch; anything else → full link (~70-90 ms W8 on this
host), with wild's full relink at ~75 ms and no incremental mode
enabled by default. Stage 3 (slack-padded layout tolerating size
drift) stays deferred per round 50's note.

## Update — 2026-07-21 (round 50): incremental stage 1 — the identity patch

Incremental relinking begins with its degenerate-but-dominant case:
the rebuilt input whose bytes didn't change. Touched headers recompile
whole directories of TUs to byte-identical objects; build systems
restore files; timestamps churn — and every one of those used to be a
full relink because the null link's validators keyed on mtime.

**Landed: content-verified null links** (cache format BALDHC3). The
teardown child — already off every critical path — now records a
3-lane-FNV content hash per input alongside the stat identity. At null
check, "stat moved but same size" is no longer a failure but a
candidate: re-hash just the churned files (bounded, 64 MB total), and
when the bytes are exactly the ones the output was linked from,
null-link and REPAIR the stored mtimes in place (one batched write to
the cache) so the next check is a pure stat sweep again. Measured:
`touch` of all 2000 W1 objects → **16 ms** (8 ms once repaired); one
touched object on W8 → **5 ms** instead of ~90. A one-byte flip at
unchanged size forces a full link (hash catches it), as do size
changes; a content RESTORE re-nulls (the hash matches again). A failed
link never persists, so the recorded state always describes an output
that actually exists. Suite 220/0; byte-identity across all workloads.

Stage 2 — the true one-object patch (changed bytes, unchanged shape:
copy the object's sections into their slots, re-apply only its
relocations) — needs a persisted per-file layout snapshot (placements,
symbol values, job addresses) and a shape-compatibility check
(sizes, symtab, reloc structure, no merge/eh-frame drift). The
architecture now has everywhere for that state to live (the cache's
per-entry blobs); recorded here as the designed next step. Stage 3
(slack-padded layout tolerating size drift, wild-style) would break
byte-identity with the unpadded link and is deliberately deferred —
if built, it becomes an opt-in mode whose invariant is byte-identity
against a full PADDED relink.

## Update — 2026-07-21 (round 49): the apply loop is at its codegen floor

The top warm-profile item everywhere is `apply_relocations` (~54
instructions per relocation on W8, ~28% of warm W5 with inlined
helpers), so it got the restructure treatment: slice-cursor loop
instead of the indexed `while` (kill the apparent re-check of
`&relas[i]`), the three dominant types (PC32/PLT32, 64, 32) hoisted to
predicted branches ahead of the match's jump table, and the widened
bounds limit precomputed. **Falsified.** Byte-identity held, the
function's SELF attribution dropped 33.8M → 22.1M — and the program
total moved −0.4M, inside W8's run-to-run scatter. The line profile's
apparent per-check costs were the loop's irreducible work: LLVM had
already elided the indexed load's bounds check (the loop guard
dominates it), and the dispatch hoist moved attribution between
inlining contexts, not instructions out of the binary. Reverted.
Lesson worth the round: function-level callgrind attribution SHIFTS
when inlining decisions change — only the program total decides, and
a hot loop whose per-line costs look like bookkeeping may already be
at its codegen floor.

Second falsification, cheaper: the build-id digest (12M instructions,
2.8% of W8) looked like a serial-pass parallelization target — it is
already parallel (`digest_partials` runs `par_chunks` under the hood
on every path) and at 0.26 instructions/byte it is memory-bandwidth
bound. Nothing to take.

**Landed: the null link's stat sweep is parallel** (64+ files; small
lists stay serial). 2000 serial statx calls were most of a
2000-object null relink: W1 11 → 8 ms; the floor there is now argv
parsing + process startup, not validation. Tamper battery re-verified
identical failure behavior; suite 220/0.

The full-link instruction budget on this suite is now genuinely near
its floor: what remains at the top is memcpy (the product itself),
scan at its measured ~5 cycles/reloc, the bandwidth-bound digest, and
the warm parse already served from cache. The next real levers are
structural (incremental patching of a 1-object change) or environmental
(PGO on a quiet host, THP-enabled kernels), both recorded for future
rounds.

## Update — 2026-07-21 (round 48): the null link, and the flake that was never environmental

**Landed: the null-link fast path.** The strongest warm relink is the
one where nothing changed — and build systems re-invoke the linker on
timestamp churn constantly. The cache (format bumped to BALDHC2) now
stores the proof that the output on disk is already correct: a hash of
the expanded command line (version-script CONTENT folded in, so a
same-path edit re-links), the (path, size, mtime_ns) of every file the
link opened — objects, archives, thin members, DSOs, GROUP stub
scripts — every library-search probe that found NOTHING (a libfoo.so
appearing at an earlier-probed path must re-route -lfoo), and the
output's own size/mtime/inode/device as we left it. When every check
passes, the link bumps the output's mtime and exits. Measured relinks:
W8 **~6 ms** (from ~90), W6 ~6, W5 ~5, W7 ~5, musl ~4, W1 ~11 (2000
stats). Tamper battery: input touch, output edit, args change, .so
materializing on the search path, version-script content edit,
corrupted cache — every one forces a full, byte-correct relink; -Map/
-M and LTO-plugin links never store a null key; BALD_NULL=0 is the
runtime escape hatch. wild's headline feature is incremental linking;
bald's answer for the no-op case is O(inputs) stats with a stricter
validation story than make's.

Head-to-head on the repeat-link scenario (same command re-run, no
inputs changed — what an edit-compile-link loop does on every file
that DIDN'T change), both linkers in default modes, paired
alternating: musl 2.2 vs 9.3 ms (4.3x), W5 2.5 vs 18.4 (7.5x), W6 3.5
vs 72.5 (**20.8x**), W8 3.7 vs 75.3 (**20.6x**). Benchmarking caveat
for future rounds: any harness that loops the same link (hyperfine)
now measures bald's null path — for FULL-link comparisons, remove the
output + .bald-cache between runs or set BALD_NULL=0. Full-link cost
of the ledger itself is noise: musl +0.02M instructions (+0.4%), W8
inside its 426–430M run-to-run scatter.

**Fixed: the 'environmental' suite flake was a real bug — ours.**
Rounds 25/33/34 filed the intermittent glibc_static_hello failure as
environmental. It reproduced standalone at ~13% (8/60), always as
`crtbeginT.o: relocation R_X86_64_32 against `` out of range`.
Instrumenting the error path showed values[] for crtbeginT.o's
.eh_frame SECTION symbol holding garbage (0x1780041808413420 — file
bytes). Root cause: `arena_slice_zeroed` is sound only because "the
bump pointer never moves backwards", and `shrink_last` — used by the
staged small-file read — moved it backwards over a buffer just filled
with FILE BYTES, recycling a dirty tail into later "zeroed"
allocations. The only consumers that never overwrite their zeros are
exactly the dropped/eh-frame section-symbol slots of the per-file
value table, which is why the corruption always wore that disguise;
rayon scheduling decided which thread's arena got dirtied, which made
it look environmental. Fix: shrink_last scrubs the tail it returns
(≤ one 4 KB probe, cache-hot). Reproducer 8/60 → 0/100; suite three
consecutive 220/0 runs; all outputs byte-identical. Lesson for the
file: an invariant a comment calls load-bearing ("never moves
backwards") deserves an assert or a scrub at the one place it bends —
and a flake that only ever fails one way is not environmental.

## Update — 2026-07-21 (round 47): the quadratic name cache, and apply-loop shavings

Profiling the C++ -g workload (W5) after round 46 exposed a quadratic
hiding in plain sight: the bin fold's chunk-name → output-section
cache was a growing Vec with a linear `find`. Canonical names
(`.text`, `.data`, ...) hit in the first dozen entries, but every
NON-canonical section name — `.debug_info`, `.debug_str`, `.comment`,
each with a distinct per-file pointer that never recurs — appended a
dead entry, so the scan length grew with file count: 8.2M instructions,
**15% of W5's warm relink**, invisible on the all-canonical C
workloads. A fixed 64-slot direct-mapped pointer table (miss = one
get_sec hash lookup, no growth) kills it: W5 warm 55.4M → **47.2M**,
wall median −7% (21/30 paired wins). The lesson generalizes: a cache
that grows on every miss is a list, and a list keyed by
never-recurring keys is a time bomb that only the right workload
detonates.

Two apply-loop shavings on top, worth ~5 instructions per relocation
everywhere: the per-type width-table load in the bounds check is
replaced by a widened constant check (`off + 8 <= len` admits every
x86-64 arm; only relocations within 8 bytes of a section's end take
the precise per-type check — semantics identical), and the
PC32/PLT32 + CALL26/JUMP26 arms' `layout.dynamic` + `d.shared` probe
is hoisted to one `Option::filter` before the loop. W5 warm → 46.2M,
W8 warm 429.5M → **426.2M**.

Standings spot-check on this (degraded) boot, bald default fork mode
vs wild, paired alternating: musl 6.3 vs 12.5 ms median (29/30 wins),
W5 22.1 vs 30.9 (21/24), W6 106.7 vs 108.6 (10/14), W8 91.0 vs 92.1
(8/14). bald leads every workload; the W6/W8 margins are compressed by
this boot's noise, not by regression — instruction counts (which the
noise cannot touch) improved again this round. Suite 220/0;
byte-identity on musl/W1/W5/W6/W7/W8 throughout.

## Update — 2026-07-21 (round 46): the small-regime allocation diet — archive bytes and a magazine allocator

The floor map's standing entry — "musl link spends ~16% in malloc" —
got its round, and grew a second target on the way in: the callgrind
caller tree showed the archive member walk spending ~6% of the whole
musl link in *string plumbing* (`from_utf8` + `trim_end` + `str::parse`
on 10-byte ASCII decimal header fields, ~250 instructions per call, and
`from_utf8_lossy`'s chunk machinery on every member name).

**Landed 1: byte-wise ar header parsing.** A ~15-instruction decimal
scanner and an `is_ascii` borrow fast path replace the str machinery.
musl link: 7.35M → 6.78M instructions (−7.7%). Byte-identical.

**Landed 2: a magazine global allocator** (`crates/bald/src/bumpalloc.rs`,
feature `bump-alloc`, default on; `--no-default-features` restores the
system allocator for A/B). Per-thread intrusive LIFO free lists over
16-byte size classes (2 KiB step limit, then powers of two to 128 KiB),
carved from per-thread 2 MiB chunks off one MAP_NORESERVE reservation;
`dealloc` is a push, `realloc` is free within a class and extends in
place when the block is the thread's newest carve (the Vec-growth
pattern); allocations ≥ 128 KiB stay on the system allocator for its
page-level reuse. musl: 6.78M → **5.60M** instructions (round total
−23.9%); W8 warm: 436.1M → **429.5M**. Max RSS within 2% on every
workload. Wall (paired alternating, noisy host): ≥ system allocator on
every workload at 4T and 1T — W8 4T flipped to winning 10/16 pairs
(med −1.3 ms), the rest inside noise with favorable medians. Suite
220/0; byte-identity held on musl/W1/W5/W6/W7/W8, cold and warm cache,
fork and no-fork.

The design walked through two falsified variants worth recording:
- **Pure bump (no reuse at all)** kept a bigger instruction win (W8
  427.5M) but LOST wall on W6/W8 at 4T across three paired sessions
  (+3–5 ms median, 5/16 wins) and was +11 ms on 1T W8 min: never
  reusing memory marches linearly through the address space, so every
  allocation lands on cold pages while glibc's recycled chunks stay in
  cache. Instruction counts do not see cache temperature.
- **MADV_POPULATE_WRITE on chunk carves** to batch the fault traps made
  the small link WORSE (musl med +1.8 ms): populating a speculative
  2 MiB chunk tail the link never touches is pure waste. (Populating
  exactly-sized big carves was fine but moot once big allocations went
  back to the system allocator.)

The magazine shape — recycle small blocks LIFO per thread, let the
system allocator keep the big buffers on reused pages — is the one
variant that kept the instruction win AND cache heat. A measurement
footnote now on record: every callgrind number in this round is the
warm-relink path (the A/B harness reuses one output path, so its
`.bald-cache` stays live); both sides of every comparison were warm, so
the deltas stand.

## Update — 2026-07-21 (round 45): the cross-section SIMD stream — round 44's own prescription, built and falsified

Round 44 ended with a prescription: SIMD viability in the scan is
granularity-bound, so batch across sections. This round built exactly
that. During the scan's section walk, each file now appended the
absolute address of every relocation's r_info word to one flat per-file
i64 stream (~3 instructions per relocation to build), then a single
AVX-512 pass — 8-address `vmovdqu` loads feeding null-base
`_mm512_i64gather_epi64`, class lookup via vpermb over the 64-byte
RCLASS table, interposability probe via two masked `vpgatherdd`s —
produced one boring-lane bitmask for the whole file. The scalar loop
consumed the mask as a skip test. No per-section setup, no 10-element
arrays: W8's ~627k scanned relocations became one contiguous stream per
file, the exact shape the 3.83× microbench modeled.

**Result: a wash, again.** Paired alternating A/B, same boot:
1-thread layout median 33.9 ms scalar vs 35.8 ms stream (stream won
4 of 8 pairs); 4-thread 15.8 vs 14.7 (7 of 14). End-to-end totals
inside the ±20 ms host noise both ways. W6/W8 outputs byte-identical
before revert, byte-identical after revert, suite 219/0.

The diagnosis closes the SIMD chapter: **the microbench's scalar
baseline was the artifact, not the production loop.** In situ, the
scalar fast path runs at roughly 5 cycles per relocation — the RCLASS
row, file_globals, and gflags tables are cache-hot from the surrounding
walk and the branches are well-predicted, so the "11-cycle scalar"
the microbench measured (cold flag tables, no surrounding context) never
existed in the real link. Against a ~5-cycle scalar, the stream pass
must pay for building the address stream, the gathers (which are
µcoded and serialize on this core), and a second pass over r_info it
already touched — and it nets zero. There is no residual SIMD headroom
in the scan on this microarchitecture; the entry is closed unless a
future host has single-cycle gathers.

## Update — 2026-07-21 (round 44): SIMD, measured to the end — a validated ceiling that dissolved at real granularity

Challenged on SIMD ("there are levels beyond leetcode"), the scan's
fast path got the full treatment. This host has complete AVX-512
(F/BW/DQ/VL/VBMI), so a microbenchmark modeled the fast path — class
lookup via one vpermb over the 64-byte table (every R_X86_64_* type is
< 64), then the interposability probe as two masked gathers — against
the scalar loop on 627k modeled relocations: **3.83× faster, verdicts
bit-identical** (5.2 → 1.35 ns/reloc). The ceiling is real.

The production integration — a verdict-only "boring lane" prefilter
whose bitmask lets the untouched scalar loop skip provably-inert
relocations (81% of W8's relocations filtered, 49% skipped) — measured
a WASH: 1-thread layout 26.4 → 27.3 ms median, 4-thread 12.5 → 11.4,
totals inside noise both ways. The microbench modeled one 627k-element
array; the real scan sees ~59k per-section arrays averaging TEN
relocations — one 8-lane block plus a scalar tail per section, with
per-section setup (table load, mask zeroing, a non-inlinable
target_feature call, vzeroupper) eating exactly the margin the wide
lanes won. Reverted; byte-identity held throughout.

Two lessons worth the price of the round: (1) SIMD viability here is
GRANULARITY-bound, not width-bound — any future attempt must batch
across sections (concatenated per-file relocation streams), not within
them; (2) an instrumentation trap for the file: std::env::var_os in a
hot path costs a full environ scan per call — the first A/B showed the
filter "2.5× slower" purely because debug counters called it per lane.
And a measurement caveat now on record: valgrind masks AVX-512 from
CPUID, so callgrind numbers silently measure the scalar fallback of
any feature-dispatched code.

## Update — 2026-07-20 (round 43): the hot-loop audit — one algorithmic cut, the floor mapped

Challenged on "hot loops and difficult algorithms usually hold juice",
the loops were audited with per-iteration instruction counts. The
keeper: **write_dynamic classified every abs64 site TWICE** — the
RELATIVE and symbolic .rela.dyn passes each walked the full site list,
each re-loading the relocation and placement, each re-deriving
interposability. One classification walk now feeds both emissions
(order preserved exactly; non-PIE dynamic executables keep their own
single walk). Warm W8 442.1M → 435.8M (−6.3M — double the estimate;
the duplicate loads mattered as much as the duplicate derivation).
Verified byte-identical, suite green, 50 differential programs and
4,332 DSO-fuzzer runs clean.

The floor, as measured, for whoever hunts next — per-iteration costs
of every hot loop, after 43 rounds of algorithmic replacement (sharded
interning, counting sorts, class tables, dense gc tables, hybrid BFS,
fused single-pass hashing, and the warm-relink cache):

  apply_relocations   ~70 inst/reloc × 485k   bounds+dispatch+write, real work
  scan_file           ~37 inst/reloc × 627k   class-table load + resolution loads
  gc drain            ~20 inst/edge           atomic mark + dense-table load
  parse (warm)        ~20 inst/symbol         header walks, tables cache-served
  symtab scatter      ~30 inst/symbol         inline word-copy + prefix-sum bases

Remaining sized-but-unbuilt candidates: copy-job coalescing (~1% on
W8's 59k jobs, conflicts with the copy+apply cache fusion that is
load-bearing; only worth it on -ffunction-sections regimes), and
threading the scan's abs64 gidx into the site list (couples scan
output to resolution state — deferred).

## Update — 2026-07-20 (round 42): runtime work moved to compile time — and PGO falsified

An audit of "what do we compute at runtime that is actually constant"
turned up one keeper and one heavyweight negative:

- **scan_file's relocation-class table is now const-evaluated** — it
  was rebuilt on every call (once per input file per link) though it
  depends only on (pie, shared); all four variants are baked into a
  static. Warm W8 442.6M → 442.1M, byte-identical. Small, but strictly
  the right direction, and the audit confirms the rest of the constant
  surface (reloc widths, digest seeds, linker-defined name sets,
  shard constants) was already compile-time.
- **Profile-guided optimization: measured SLOWER, not adopted.** Full
  PGO cycle with matching LLVM-21 llvm-profdata (rustup llvm-tools),
  profiles from all six workloads cold+warm: instructions dropped
  442.1M → 430.2M (inlining), but wall REGRESSED on both pool widths
  — 1-thread median 167.7 → 172.6 ms, 4-thread 63.4 → 65.1 (PGO won
  only 6/14 pairs). The layout/inlining choices lose more in locality
  than the retired instructions gain. With the build-pipeline
  complexity it would add, that is a clear no. (Worth ONE retry on a
  quiet host someday — profiles collected on a degraded VM are a
  possible confound — but the burden of proof is on PGO now.)

Byte-identical on W5/W6/W8 cold and warm; suite green (the recurring
flake fired once and passed on rerun).

## Update — 2026-07-20 (round 41): the merge scan joins the cache; apply sheds two dispatches

Instruction counts stay trustworthy on a host whose wall clock is not,
so the diet continued by callgrind. Warm W8: **455.8M → 442.6M**; the
warm relink now runs **−29.2%** below the session's 625.5M start, and
warm-vs-disabled at one thread is 205 vs 244 ms median (−16%) on the
current (further degraded) boot.

- **The SHF_MERGE fragment scan joined the warm-relink cache** — the
  fourth per-file-pure table family (fragment boundaries, FxHash
  fragment hashes, shard counting-sort; ~11M instructions on W8). Same
  validated-this-run gate as the gc tables; the cross-file
  first-occurrence dedup stays live per link, since it depends on the
  file set.
- **apply_relocations monomorphized over the architecture**: the arch
  test ran once per RELOCATION — half a million wasted tests per large
  link — and the compile-time split also drops the entire aarch64
  block out of the x86-64 instantiation's hot loop. reloc_width became
  a 256-entry table instead of a second match per relocation.
- **The symtab/strtab name scatter** copies names with an inline word
  loop instead of a memcpy call per name (~100k dispatch-dominated
  calls at ~40 instructions each; the word loop is ~14).
- **A latent staleness bug fixed while wiring the third cache client**:
  record_gcpre marked the cache stale before checking the file was
  cacheable at all, so a gc link with archive members would have
  rewritten the cache on every warm run.

Verified: byte-identical cold/warm on W5/W6/W8; suite green (219); 60
more warm-relink differential programs against GNU ld and 6,468
semantic-fuzzer runs, all clean.

## Update — 2026-07-20 (round 40): consolidation on a degrading host

The container VM restarted three times during rounds 35-39, each boot
slower and noisier than the last (the current one runs every linker
~50% slower than the session's first boot, with 150-220 ms outliers
hitting bald and wild alike). Numbers across boots are NOT comparable;
the quiet-window paired measurements recorded in rounds 37-39 are the
standings of record. What this round did:

- Re-verified the full battery on the fresh boot: W5/W6/W8 outputs
  byte-identical to the references (cold and warm), all workloads
  execute, suite green 219/219.
- Same-boot mins, for what they are worth on this hardware: W1 17.0 vs
  wild 37.8, W5 14.3 vs 18.8, W7 15.8 vs 21.7, musl 5.2 vs 9.0 — the
  ratios track the quiet-window numbers even where the absolutes are
  inflated.
- README's performance section was still describing the pre-round-19
  world ("within ~1.3-1.7× of wild ... the remaining gap is the output
  write") — rewritten to the current truth with pointers here.

The cache also went through differential validation beyond the suite:
120 random multi-TU programs (COMDAT, weak/strong/common, archives,
gc-sections) linked TWICE each — the second link warm through the
cache — and the WARM output's runtime behavior compared against GNU
ld's: 120/120 matched. Another 80 single-link programs matched (cold +
persist paths), and 11,268 semantic-fuzzer runs (corrupted relocations
and symbols against the cache-enabled binary) found nothing.

Two cache extensions were sized up and priced OUT, so nobody re-treads
them without new evidence:

- **Archive-member summary caching**: the whole musl archive link is
  7.4M instructions; `scan_member` is 438k (~0.15 ms) and the fixpoint's
  name hashing ~570k. A per-archive blob (member-offset-indexed
  summaries) would save well under half a millisecond on a workload
  bald already leads 1.7× — not worth the correctness surface. The
  measured curiosity there: the malloc family is 16% of that tiny
  link (per-member `Vec<LazySym>` churn) — a future small-regime
  arena candidate, worth ~0.3 ms at most.
- **A cached per-relocation class stream for scan_file**: the x86-64
  scan already runs ~37 instructions/reloc through the round-33 class
  table, and the remaining per-reloc work (file_globals + gflags
  loads) is resolution-dependent — a cache could only remove the
  record decode, ~10M instructions ≈ well under 1 ms of wall at 4
  threads for a per-file blob keyed like the gc tables. Parked.

Methodology note for whoever continues: on this class of host, trust
(1) callgrind instruction counts (immune to noise), (2) alternating
paired runs with medians, (3) single-boot mins — in that order. Plain
hyperfine means across sessions have been misleading every time the VM
migrated.

## Update — 2026-07-20 (round 39): the cache grows — section names and the gc precompute

Round 38's cache architecture paying out, two extensions in one
session, each verified byte-identical cold/warm and across every
crossing:

- **`sec_name_lens` joins the cache** (the per-section NUL scans that
  were most of parse's remaining warm cost), and the content probe now
  folds in a hash of shstrtab so the cached lengths are pinned by
  content: warm W8 537.3M → 496.3M instructions.
- **The whole gc precompute joins the cache.** Prerequisite: direct
  edges dropped their embedded file index (a local symbol's section is
  always in the owning file, which every expander already knows), and
  the FDE skeleton flattened to a u32 stream — making every per-file
  table a pure function of one input file. One blob per object, served
  as slices from the cache mmap, double-gated: the entry must pass all
  parse-time validators THIS run (Acquire/Release flag), and the
  blob's shape must match the parsed file. gc links reading a cache
  written by non-gc links compute fresh and attach tables on the next
  rewrite; non-gc links carry blobs forward untouched. Warm W8:
  496.3M → **455.8M instructions — the warm relink now runs −27.1%
  below the session's 625.5M start.**

Wall, same-boot paired runs (warm vs BALD_CACHE=0): 4-thread median
**54.4 vs 62.1 ms** (10/12 pairs), 1-thread **137.7 vs 161.8**. Against
wild in the same quiet window: W6 bald 51.0 min / 63.7 mean vs wild
63.6 / 76.6 (**1.20-1.25×**); W8 min 57.6 vs 63.6. Suite green (219).

The relocation-derived gc tables ride on mtime_ns + size (+ the
symtab/shstrtab probes pinning everything name-related); relocations
themselves are not content-hashed — probing them would cost ~half the
saving. Still at-or-above the build system's own trust model, noted
honestly.

## Update — 2026-07-20 (round 38): stop recomputing — the warm-relink hash cache

The strategic read that led here: at 4 cores the wall is already
CPU-total divided by four (parallel efficiency is near-perfect), so
beating wild by a margin, not a whisker, means CUTTING CPU — and the
largest block left, name hashing at parse, is recomputed every link
despite being a pure function of input files that a dev loop barely
changes. So bald now has its first cross-run state: a cache beside the
output holding every object's per-global hash table and COMDAT
signature-hash table, served zero-copy (mmap) on the next link.

The details that made it correct rather than merely fast:

- **The NH keys ride in the cache.** The confirm hash is keyed with
  per-process random material — the first warm attempt linked garbage
  (undefined blake3_* symbols: cached confirms under key K1, fresh
  archive-member hashes under K2, resolution never matched). The keys
  the tables were hashed under are persisted and installed before any
  name is hashed. No new trust surface: tampering with the cache could
  already forge the hashes themselves — cache integrity was always the
  boundary. A deliberately flipped meta byte makes the link fail
  LOUDLY (undefined symbol), not silently mislink — tested.
- **Validation is stricter than the build system that invokes us**:
  path, size, mtime_ns, symbol count, first-global index, strtab
  length, and a content hash over the entire symtab must all match;
  torn/truncated/mis-versioned caches read as absent. make/ninja
  re-link on mtime alone.
- **No link pays for the cache on its critical path**: the write
  happens in the lingering teardown child after the parent is
  released (the deferred-unlink pattern), and is skipped when every
  file hit. Cold links pay only the symtab probe (~2 ms CPU).

Numbers (W8): instructions 608.4M cold → **537.3M warm (−11.7%)**;
warm vs cache-disabled, 12 alternating pairs: median 68.7 → 65.7,
min 62.0 → 57.3, 10/12; single-threaded 166-180 → 157-173 ms. In the
same session's hyperfine (noise band shifting mid-run, mins the
honest stat): W8 bald 56.6 vs wild 61.2, W6 bald 54.6 vs wild 63.7.
Byte-identical cold and warm on W5/W6/W8; all workloads execute warm;
suite green (219). `BALD_CACHE=0` restores the old behavior exactly.

Honest scope note: warm numbers describe the relink case — same
inputs, or nearly so, exactly what hyperfine measures after warmups
and what an edit-compile-link loop does all day. First-ever links are
unchanged. The cache currently covers standalone objects only;
archive members and the extraction fixpoint's summaries are the next
candidates if their share ever grows.

## Update — 2026-07-20 (round 37): the precompute joins dedup; the handoff channel dies

Two structural changes, both verified with 15-25 alternating paired runs
(hyperfine blocks are useless at this VM's ±10 ms noise; pairing is the
only reliable instrument here).

- **The gc precompute moved into the dedup+phase1 join.** It reads
  parsed relocations — not comdat verdicts, not resolution — so it
  belongs beside the serial COMDAT group walk and phase 1, which left
  the pool underused. It now finishes before the resolve/classify join
  starts: the resolve arm takes it from a plain slot after phase 2
  (the round-35 mpsc channel and its 1-thread yield loop are deleted),
  and the classify arm starts on classify immediately instead of
  carrying the precompute in front of its own work. W8, 20 pairs:
  median 69.2 → 66.5 ms, min 60.6 → 58.9, 14/20 pairs. Matched stats
  runs put the resolve span 21.5 → 18.5 ms. W6 unchanged.
- **The build-id digest became spliceable** — per-chunk partials seeded
  by absolute chunk index plus an ordered fold — and pools of 8+
  threads pre-hash the finished middle of the content region (all but
  chunk 0, where the headers land post-join, and the chunk straddling
  the metadata tail) while the tail arm is still assembling. At 4
  threads this measured a ~1 ms net LOSS (18/25 pairs against): the
  pre-hash competes with the tail arm's parallel scatter, which is the
  join's critical path — so narrow pools keep the whole digest at the
  end. The gate is a scheduling choice only; ids come out bit-identical
  on both paths (outputs verified byte-identical at 4 and 8 threads).
  This is the first hardware-conditional decision in the tree, and the
  shape to copy: never lose on small hosts, take the free win on wide
  ones.

Also checked: `dedup_comdats` is already sharded and parallel (the
"serial" note in main.rs was stale — 66k groups, ~10 ms serial once,
~3.8 ms now); no further overlap available in the pre-stage.

Standings after (same session, 25-40 runs each, min/mean): W1 11.4/12.6
vs wild 26.5/29.4; W5 10.0/11.9 vs 15.7/26.2; W7 11.4/13.4 vs
13.6/22.3; musl 4.4/5.0 vs 7.1/8.0; W6 53.6/61.2 vs 58.2/67.8; W8
58.5/68.4 vs 59.9/67.9. Every workload led on min; W8's mean inside the
noise band — the paired runs above are the honest measure of its
margin.

## Update — 2026-07-20 (round 36): the 1-thread regime, and three write-phase hypotheses killed

The round's one keeper is an instruction cut aimed at small hosts: the
gc precompute's per-section edge dedup — a 16-entry sliding-window scan,
up to 16 compares per relocation — became a **32-slot direct-mapped
filter** (one multiply-hash, one compare, one store, reset per section
since a target referenced by two sections must stay in both lists). It
also catches far-apart repeats the window missed; a collision merely
lets a duplicate through, which costs the drain an idempotent no-op
mark. W8 instructions **625.5M → 608.4M (−2.7%)**, byte-identical.

Why that matters even though 4-core wall is neutral (the precompute is
memory-bound there): on a **1-thread pool — the small-CI-runner shape —
instructions ARE wall.** W8 single-threaded: bald median 219.6 →
204.1 ms with the filter, and head-to-head at one thread bald beats wild
**175.8 vs 220.8 ms min (1.17×)** — consistent with the instruction
ratio (bald 608M, wild 954M). The multi-thread suite standings hold
(same-session W8, 40 runs: bald 69.3 min / 82.1 mean vs wild 73.0 /
94.0).

Three falsified hypotheses, so nobody re-treads them:

- **Moving collect_symtab into the copy join** (size the file by an
  upper bound on symtab/strtab from the input sums, mmap immediately,
  collect on the join's tail arm, trim with a final set_len): ~4 ms
  WORSE on W6 and W8 (15 alternating pairs each; write med 21.6 → 25.4,
  20.4 → 23.8). The old shape got the collection for free alongside the
  serial job build on an otherwise idle pool; the new shape put it on
  the join's critical path competing with the copy for workers, and the
  metadata tail now faulted unpopulated pages (the populate thread
  can't walk a tail whose extent isn't known yet). Reverted.
- **Parallel build_jobs** (per-file job lists, serial bucket merge):
  neutral (write med 20.4 → 20.7) — the job build runs concurrently
  with the symbol collection, which is the longer arm, so making it
  faster moves nothing. The serial-on-purpose comment in build_jobs
  was right at every scale tested. Reverted.
- **Software prefetch in the gc drain** (target-slot lookahead at
  distance 8, with and without a second-stage liveness-word ladder):
  drain med 5.6 → 5.8-7.1 ms — the dense target table was designed
  cache-resident, so there is no miss chain to hide, and the ladder's
  double resolution only added work. Reverted.

Also measured: apply_relocations runs at ~40-70 instructions per
relocation over ~485k relocations — the checks that remain (bounds,
deferred, merge ownership, type dispatch through the class table) are
each a compare-and-branch; no safe cut visible. Anonymous RSS is ~69MB
(≈17k faults); another memory-diet round would buy ~0.3 ms/MB and was
not attempted.

## Update — 2026-07-20 (round 35): the gc precompute crosses the join — W8 falls

The container image moved to a fresh VM mid-session (absolute numbers
below are NOT comparable with round 34's; every comparison in this entry
is same-boot A/B). Callgrind first, to pick the target: W6 524.8M
instructions, W8 624.8M — **--gc-sections costs almost exactly 100M
instructions (19%)**, while wild pays roughly nothing for the flag. Also
measured: wild spends **954M instructions on W8 to bald's 625M** — bald
already does 35% less work; wild's lead was overlap and memory behavior,
not algorithm. So the round attacked exposure, not instruction count.

The structural fix: the staged gc waited for the ENTIRE resolve/classify
join before building its target table, even though its only inputs — the
phase-2 shard view (~8 ms in) and the gc precompute (~4-6 ms in, first
thing on the classify arm) — are both ready about half-way through that
join. The precompute now crosses from the classify arm to the resolve arm
through a channel the moment it exists; the resolve arm runs `gc_early`,
then a nested join of `resolve_finish` against the drain, all while the
other arm is still classifying and prescanning. The receive loop runs
pending pool jobs while it waits (`rayon::yield_now`), so a 1-thread pool
executes the queued classify arm instead of deadlocking — verified
byte-identical at RAYON_NUM_THREADS=1 and 2. Two list-shaped cleanups
rode along: `GcEarly` owns its `GcPre` (the handoff transfers ownership),
and resolve records `__start_/__stop_` LinkerDefined globals at
assignment, so both gc paths read a short list for their late roots
instead of scanning every global.

Same-boot A/B, five alternating internal-total pairs on W8: old
75.1-86.9 ms, new 67.3-74.1 — every pair favors the new shape by 6-9 ms.
hyperfine min 77.0 → 68.7. W5/W6 unchanged; suite green; outputs
byte-identical on W5/W6/W8.

Where that leaves the suite against wild (same box, same session,
60-run distributions for W8): **bald now leads or ties every workload** —
W1 min 14.1 vs 30.5, W5 13.2 vs 17.6, W6 71.0 vs 72.6, W7 median 16.0 vs
18.0, musl 5.6 vs 9.0, and W8 min 70.2 vs 75.0 / p25 77.8 vs 80.1 /
median 82.5 vs 82.7. W8 was the last workload wild held.

Two negative results, recorded so nobody re-treads them:

- **Arena block pre-faulting** (a helper thread walking each fresh 2 MiB
  arena block with chunked MADV_POPULATE_WRITE, mirroring the output
  prefetcher): consistently 4-12 ms SLOWER on W8. Arena blocks are
  allocated exactly when the pool is busiest (expand ×3.6, resolve ×3.0),
  so the populate steals hot cycles rather than soaking idle ones, and it
  zeroes block tails the link never touches. The output prefetcher's win
  does not generalize; reverted.
- **W7's tail outliers are the machine, not the linker.** The 130-150 ms
  spikes reproduce for wild (114 ms) and bald --no-fork (134 ms) alike in
  the same hyperfine session, and never in 30 back-to-back --no-fork runs
  with per-phase stats (worst internal total: 20 ms). Forking bald showed
  the TIGHTEST distribution of the three. Neighbor-VM noise; nothing to
  fix.

Also checked: this VM boot exposes THP in madvise mode
(`hugepages-2048kB: inherit` → global `[madvise]`), but a minimal
MADV_HUGEPAGE + memset test allocates zero huge pages
(`thp_fault_alloc` stays 0 machine-wide) — the dormant MADV_HUGEPAGE
arena path stays dormant here, as in every container so far. And the
output-size theory of wild's write advantage is dead: wild's W8 output
is 46.6 MB to bald's 47.3 (1.5%), nowhere near enough to matter.

## Update — 2026-07-20 (round 34): the name hash is at its floor — two hypotheses killed

The largest remaining block (the fused name hash, ~60M instructions)
got a dedicated single-threaded microbenchmark
(`cargo run --release -p bald-input --example hashbench`; tight loop,
±1% run-to-run even on this box) and two optimization hypotheses,
both falsified in minutes:

- **Two-lane route hash** (split the serial multiply-fold chain into
  even/odd-word lanes to halve its latency): measured **3.23–3.30
  GB/s vs the 3.30 baseline — nil.** The loop is not bound by the
  route multiply chain; it runs at ~1.4 IPC limited by the combined
  op mix. Reverted — which also preserves byte-identity with every
  existing reference (the lane split would have changed shard
  assignment and output symbol order for nothing).
- **32-byte unroll** (quad words per iteration, two independent NH
  products, hash values unchanged by associativity): **3.04 GB/s —
  SLOWER.** Typical names are short enough that the extra entry
  checks and chunk-boundary handling cost more than the saved
  bookkeeping; the compiler's 16-byte loop was already optimal.

Verdict: ~3.3 GB/s single-threaded is this hash's floor in its
current structure, and the work it does (route + keyed confirm over
every global name, once) is all load-bearing. The microbench stays in
the tree so the next idea gets its answer in seconds.

## Update — 2026-07-20 (round 33): the scan gets a class table — and a lesson about "static"

The follow-on to round 32: the scan itself still dispatched every
relocation through the full match. A 256-entry class table (built per
scan from `pie`/`shared`, one byte per type) now settles the common
types in a handful of instructions. Two stages, honestly recorded:

- Stage 1 gated the fast path on "no interposable symbols in the
  link" — and MEASURED SLOWER (+4M): the mold "self-link" links
  libz.so/-lstdc++/-lm, so it is a dynamic PIE link like nearly every
  real desktop binary, `has_interposable` is true, and the gate never
  fired. Assumption checked, assumption wrong.
- Stage 2 bakes the interposable IMPORT KIND into the class byte's
  high nibble (Direct/AbsRef/PltCall/TLS-error/DTPOFF-shared, resolved
  per (type, shared) at table build), so the fast path works WITH
  interposable symbols: derive the target, one flag byte, one baked
  kind — every match arm's exact outcome, none of its dispatch.

scan_file: 27.3M → 23.2M instructions; whole link **635.7 → 627.0M**,
the lowest measured (716M at the start of the callgrind era, −12.4%).
Byte-identical on W5/W6/W8; all workloads execute; 219/219; 70 more
differential seeds (2,360 total).

Also: the one-off suite flake fired a THIRD time (same "149 passed"
fail-fast signature, passed on immediate full rerun, ~90 clean runs
between sightings) — and for the third time the failing run's output
went through a name-discarding tally pipe. Suite invocations in this
work now keep the full log; scripts/soak.sh remains the durable trap.

## Update — 2026-07-20 (round 32): three relocation walks become one list

All-weather round (pays on every machine): on a PIE link — which is
what virtually every modern default link is — bald was streaming the
ENTIRE relocation set three extra times hunting absolute-64 sites:
once in layout's RELATIVE/symbolic counting pass and twice in the
write phase's dynamic-relocation emitters (~965k relocations walked
per pass on the mold link to find ~60k abs64s). The relocation scan
already streams every one of those relocations under the identical
section filter, so it now emits the abs64 sites as a byproduct —
(section, index) pairs, ~0.5MB — and all three passes walk the short
list instead. Selection is purely by relocation type, so the list is
resolution-independent and the predicates each consumer applies are
unchanged.

Whole-link instructions: 648.9M → 635.7M (−13.2M), and ~70MB of
repeat rela streaming replaced by list walks — an instruction AND
locality win, largest in the write phase's serial stretches. Outputs
byte-identical on W5/W6/W8; every workload executes; 219/219 tests;
30 more differential seeds (2,290 total).

## Update — 2026-07-20 (round 31): the container IS the target

Reframe, on the correct observation that a beefy machine makes linker
time insignificant anyway: the 4-core, THP-less, memory-tight
container is the REPRESENTATIVE deployment — CI runners, containers,
loaded laptops — and is the primary optimization target from here.
Constrained-machine behavior (page faults, working set, locality) is
the main line, not a caveat to explain away.

Ledger items closed under that lens: COMDAT shard-sort copies hold
u32 indices into the parse-time group table instead of 32-byte tuples
(a quarter of the pages); SecClass packs 16 → 8 bytes (u32
chunk-relative offset, with a clear pack-time error if one object's
sections of one output name exceed 4GiB — beyond any real toolchain
output). Arena: 53.8 → 49.9 MB handed out; peak RssAnon 70.8 → 66 MB.
Day totals: RssAnon 88 → 66 MB (−25%), arena 70 → 50 MB, faults ~36k
→ ~26k same-window. All byte-identical; 219/219; 2,260 seeds.

Remaining anonymous working set is dominated by genuinely-live data
(values, gsym_meta, placements, shard maps, frag maps, relas table).
The next constrained-machine lever is locality: precompute compacts a
GOT-relevant relocation subset during the classify window so the
layout scan streams a fraction of the rela bytes — the wild-style
move that fits bald's phase structure.

## Update — 2026-07-20 (round 30): per-global flag bytes; the miss floor named

Head-to-head cache profile answered "what is wild doing better" with
numbers: bald 648M instructions / 241M data refs / 13.5M D1 misses
(5.6%) / 7.4M LL misses; wild 947M / ~395M / 8.7M (2.2%) / 5.1M. wild
executes 46% MORE instructions but stalls far less per instruction —
their demand-driven single walk streams each live section's
relocations once against one flat symbol array, where bald's
phase-decoupled passes re-stream data and random-probe separate
tables. bald's architecture buys cross-core overlap with memory and
passes; wild's buys locality with serialization. On 4 THP-less cores
their bet wins W8 by ~5 ms; with more cores and working THP the trade
flips.

The one lever that analysis exposed inside bald's architecture landed:
**per-global flag bytes**. One ~100KB dense array (interposable /
gotpcrel-relaxable / base-relative / dynamic / ifunc bits, built in a
single parallel pass after resolve) now answers every per-relocation
predicate in the scan across all three architectures, replacing
three-dependent-load chains into megabytes of scattered tables.
Byte-identical everywhere; suite green; 30 more seeds (2,230 total).

Honest measurement: on the STATIC W8 link the effect is ~nil (LLd
7.35M → 7.20M) — a static link's interposable probes never fire, so
the chains it replaces were cold there. The beneficiaries are dynamic
links (PIE, shared, DSO-heavy — the W3 shape), where those predicates
run for every relocation. The per-function miss map after this change
shows no dominating block left: what remains is COMPULSORY streaming
(parse reading every input byte once, the 41MB output copy, name
hashing) — the memory-bound floor of the current architecture.

## Update — 2026-07-20 (round 29): two memory-diet rounds, one falsified hypothesis

Rounds one and two of the anonymous-memory diet landed (committed):
shard tables sized to 9/16 of occurrences, sec_names as u32 lengths,
phase-1 occurrence entries 40 → 24 bytes (strtab-derived names, --wrap
side list), interning entries 40 → 24 bytes (probes never read name
bytes), PreSec 16 → 2 bytes (u8 per-file name index, graceful
overflow). Same-window measurements: minor faults 36k → 27.2k, arena
70.3 → 53.8 MB, peak RssAnon 88 → 70.8 MB — roughly 12 ms of kernel
time off every mold-scale link.

Then the "just do the resettable-arena endgame" question got an
empirical answer. The sound version of that design — transient tables
on the recycling HEAP, persistent tables in the arena — was built for
the gc precompute (edges/referenced/rank/targets, ~10 MB) and phase
1's occurrence lists: **falsified.** RssAnon stayed flat (70.7 MB) and
in-window faults went UP ~2k: glibc's per-thread arenas return freed
pages to the kernel on these paths regardless of the trim settings, so
later phases re-fault what "recycling" was supposed to save, and the
migrated tables are all CONCURRENTLY live across files — so explicit
per-file buffer reuse (the trick that worked for phase-1 scratch)
cannot apply either. The bump arena's exactly-one-touch is optimal for
them. Reverted; byte-identity held throughout.

A measurement caveat now on record: the fault counter itself has an
environmental component (kernel fault-around for FILE pages varies
with memory pressure — the same build read 27.2k, then 29.7k, an hour
apart). Anonymous high-water (RssAnon) is the drift-free judge;
cross-window minflt comparisons are as invalid as cross-window wall
clock.

Remaining ledger, honestly priced: relas fat-pointer table (~4.8 MB,
packable), SecClass 16 → 8 bytes (~2.4 MB), comdat scratch explicit
reuse (~1.6 MB) — ~1.8k faults ≈ under 1 ms of wall combined. Beyond
that, bald's ~44 MB arena is genuinely-live data; the gap to wild's
31 MB total is their tighter working set, not recyclable waste.

## Update — 2026-07-20 (round 28): the gap has a name — anonymous page faults

Challenged on "why do we need a different machine to win on this
machine", this round went after the physical cause of wild's W8 lead
here — and found it. The chain of measurements, each deterministic:

1. **Sys-time split**: bald burned ~60–86 ms of KERNEL CPU per W8 link
   to wild's ~32–69 — user time is now BELOW wild's (137–152 vs
   155–177 ms after this week's diets).
2. **Fault counts** (rock-stable run to run): bald ~36k minor faults,
   wild ~20.4k.
3. **THP reality**: this container NEVER grants huge pages —
   AnonHugePages stays 0 through the whole link, so the arena's
   MADV_HUGEPAGE has been a silent no-op and every fresh arena page is
   a 4KB fault + clear. The per-phase fault counter (now in --stats)
   put 12–13k in resolve alone.
4. **RSS decomposition**: file-backed RSS is identical for both
   linkers (158–159 MB — and file faults batch 16 pages at a time via
   kernel fault-around). The entire difference is ANONYMOUS memory:
   bald 86–88 MB peak vs wild 31 MB. At ~256 fault+clears per MB,
   the ~55 MB delta is ~14k faults ≈ ~20 ms kernel ≈ ~5 ms wall on
   this pool — precisely the W8 gap that remains.

What landed: resolve's interning shards moved onto an allocator-api2
arena allocator (ArenaAlloc; heap→arena, one code path for the
tables' lifetime story), phase1's per-file scratch became a reused
thread-local buffer, and MADV_POPULATE_WRITE slab-populating was
tried and REVERTED — batching the faults does not cut their in-kernel
cost, only the trap, and it measured flat. Wall standings after:
**W6 now wins outright** (median 62.5 vs 64, min 58 vs 61); W8 median
gap narrowed to ~5 ms (72 vs 67).

What remains is a memory diet, not a mystery: the arena hands out
~70 MB/link across ~15 medium tables (shard maps ~11 MB, PreSec +
classes ~10 MB, per-symbol values ~7 MB, symtab chunks ~8 MB, merge
frag tables, relas copies...). Each MB reclaimed is ~256 faults —
provable with the fault counter regardless of wall noise. That is the
W8 endgame on this machine.

## Update — 2026-07-19 (round 27): unambiguous cuts — extraction inverted, zero-fills dropped

With wall clock drowned in container noise, this round used only
deterministic judges: callgrind instruction counts and phase stats.

- **Archive extraction inverted.** The definition-state map only ever
  answers queries about names some archive member DEFINES — a member
  lookup for any other name no-ops regardless of state. Yet the seed
  pass ingested every eager global (~2M symbols on the mold relink)
  into a sharded map to serve queries about a few thousand lazy names.
  Now the LAZY name space is hashed into a table first (64KB Bloom
  prescreen on its hash bits), and the eager pass probes it — almost
  every symbol misses in a few instructions; definition state tracks
  only lazy-defined names plus mid-drain ingests, preserving every
  pop's semantics exactly. **Extract: 4.5–5.3 → 2.2–2.4 ms** on the
  mold self-link; musl's occasional 8–11 ms outliers flattened to a
  steady 6 ms.
- **Redundant arena zero-fills dropped** workspace-wide (gsym_meta,
  per-file value tables, gc edge/offset arrays, file_globals, binning
  scratch): arena memory is virgin-zero by construction, so the
  element-wise fills were pure waste. memset: 12.5M → 3.3M
  instructions.

Whole-link instruction count now **633.4M** — the lowest measured
(716M when the callgrind rounds began; every step byte-identical).
The remaining top blocks (name hashing 71M, parse 53M, reloc apply
36M, reloc scan 27M, gc precompute 28M, output memcpy 18M) have each
been line-audited to within ~1.5x of their arithmetic floors; what
remains there is memory-system behavior this container cannot measure.

## Update — 2026-07-19 (round 26): wild's gc read first-hand; dense targets; window experiments

Read wild's actual gc implementation (layout.rs): a demand-driven
work-queue where sections start Unloaded and LOADING a section walks
its relocations once — computing sizes/GOT counts AND enqueuing
referenced sections in the same pass. Liveness = "ever loaded"; dead
sections' relocations are never walked at all. That single-walk fusion
is why wild's W8 wall equals its W6. bald can't adopt it wholesale —
our shape scan needs final resolution (preemptibility), wild's design
accepts resolving it inside the walk — but two pieces transferred:

- **Dense target table**: precompute now renumbers referenced globals
  to dense per-file indices (rank over the referenced bitmap; edge
  words carry the dense index). The drain's target table shrinks from
  one slot per SYMBOL (16MB, sparse, fault-heavy) to one per
  referenced global (~2MB, contiguous). Measured **neutral on this
  4-core container** (interleaved medians 77 vs 78 in a degraded
  window) — kept for the working-set and RSS win, which grows with
  core count and LLC pressure.
- **Dedup window resize, tried and rejected**: windows 2 and 4 cut the
  precompute walk ~0.5 ms but the surviving duplicates cost the drain
  ~1 ms in its exposed window — net loss both times. 16 stays, with
  the measurement recorded at the site.

All outputs byte-identical (W8 twice, W7 executes); 219/219 tests; 30
more differential seeds (1,910 total). Honest bottom line for W8 on
this box: bald ~70 ms vs wild ~62.5 median, everything cheaper than a
resolve-phase2-fused mark has been taken, and the container's ±10%
noise now exceeds any single remaining candidate's expected gain.

## Update — 2026-07-19 (round 25): gc CPU cuts, and where W8's premium actually lives

Post-fusion decomposition answered why W8 still trails wild by ~10 ms
while W6 sits at parity: the whole resolve window is CPU-bound (join
wall ≈ total CPU ÷ 3.2 on this 4-core box), so W8's premium over W6 is
simply gc's TOTAL CPU — precompute ~12–20 core-ms, drain ~10–14, table
~3–4, sweep ~2–3 — regardless of arrangement. wild's W8 equals its W6
because their liveness rides the relocation walk they already do;
overlap games cannot close a CPU gap on a saturated pool. Two cuts
landed:

- **Alloc-only edges**: a non-alloc section is never a gc root and no
  alloc section references one, so debug-reloc edges can never fire;
  precompute now skips non-alloc sections' relocations. Small on the
  mold self-link (it carries few debug relocs: 641.3M → 637.9M
  instructions) but the dominant reloc population on true -g links.
- **Bit-packed Live bitmap**: the mark is the drain's hottest op with
  a random access pattern; 500KB of AtomicBool bytes became ~60KB of
  bits (fetch_or, still monotone). Drain wall unchanged within noise
  this window (it shares its window with resolve's tail, so its wall
  is contention-bound).

Both byte-identical on W8; correctness suite green. The honest state:
the remaining W8 gap is gc's residual CPU plus memory-stall density,
and further progress needs either cheaper edge structure or accepting
wild's fused-walk design point (marking during the reloc scan wild
already shares with dynamic-shape counting — bald's equivalent walk
happens post-layout, an architectural difference, not a tuning knob).

Also: the one-off test flake FIRED AGAIN this round — and escaped
again (the run's output went through a `grep | awk` tally that
discarded the failing test's name; same trap as its first sighting).
Same signature: fail-fast run, "149 passed" = the integration binary.
An immediate full re-run passed. A 25-iteration archiving soak now
runs; any recurrence lands in target/soak/FAILURE-*.log with full
output.

## Update — 2026-07-19 (round 24): the gc mark moves inside resolve

The committed structural step landed: gc-sections' mark no longer has
its own phase. `resolve()` split at the phase2/merge boundary
(`resolve_mid` / `resolve_finish`), because every OBJECT-file section
definition is final at phase-2 end — the finish tail only refines
undefined names into DSO imports, linker-defined values, or --defsym
forms, none of which is a section definition. The staged gc exploits
that: `gc_early` builds the packed target table from the phase-2 shard
view (~1 ms, parallel), `gc_drain` runs the mark fixpoint CONCURRENTLY
with resolve's merge+classify tail (the BFS frontier parallelizes
poorly, so it fills the tail's spare capacity), and `gc_finish` applies
only what needs full resolution — `__start_/__stop_` roots and an
entry-via-alias re-check, both applied late and re-drained, which is
sound because marking is monotone (late roots converge to the same
fixpoint) — then sweeps. Links carrying --defsym take the old
monolithic path: a defsym can override a section definition after
phase 2, which would invalidate the early table. The merge-fragment
scan+dedup moved again too, onto resolve's OTHER overlap arm
(classify's), leaving the mark alone in its window.

Measured (phase stats, W8): the exposed gc phase drops **5.7–7.9 →
0.6–1.2 ms** (just the sweep); the drain (3.5–4.4 ms) hides inside the
resolve window whose wall grows by only part of that. Same-window
interleaved wall vs the pre-fusion build over three batches: +4.5 ms,
≈0, −2 ms on medians — **neutral-to-slightly-positive under this
container's ±10% noise**, recorded honestly. The structural claim is
what the phase stats show: no separate gc phase remains, and the
residual W8-vs-W6 overhead is now ~1 ms of sweep plus whatever the
drain fails to hide. On wider machines (more idle capacity in
resolve's tail) the overlap should pay more than it can here.

All outputs byte-identical (W5/W6/W8, two consecutive W8 runs);
219/219 tests; 90 more differential seeds match (1,800 total) —
including gc+defsym seeds exercising the monolithic fallback.

## Update — 2026-07-19 (round 23): instruction diet + merge dedup off the critical path

Callgrind became the measurement of record this round (the container's
wall noise was ±15%; instruction counts are deterministic). W8 baseline:
716M instructions. Three cuts landed, ending at 641M (−10.5%):

- **NH pair unroll in `c_str_hash2`**: NH consumes words in pairs, so a
  two-word fast path does the widening multiply directly and never
  touches the `Option` half-pair state — which the profile showed
  costing as much as the hashing itself. 99M → 76M.
- **`sec_names` cache**: classification, gc precompute, and binning
  each re-ran the NUL scan over ~300k long `.text._Z...` names;
  parse now scans each section name exactly once and `section_name`
  serves an index load. −49M, the largest single cut.
- **`is_pinned` second-byte dispatch**: nine prefix scans per section
  name became one or two byte compares. −12M.

Then the structural piece: **SHF_MERGE dedup moved off the layout
critical path entirely.** The dedup's only tie to layout state was the
output-section index from `get_sec` — which interns purely by name, so
keying the dedup groups by canonical output name partitions fragments
identically (offsets come out bit-identical, verified byte-for-byte).
`dedup_frags` now runs during resolve's window on non-gc links (inside
bin_core on the overlap arm) and during the gc mark on gc links (in
prescan_merge); binning's tail only interns outsecs and rebases
shard-local offsets. Measured: W8 `layout.bin` 6.6–8.4 → 4.7–6.2 ms
(scan+dedup+intern now ~0.02 ms in the tail); W6 `layout.bin` → 2.5–2.8
ms with the resolve+bin_core join unchanged at 14.5–16.3 ms — the dedup
fit the window's spare capacity.

Cross-check against wild: wild executes **947M** instructions on W8 to
bald's 641M — a third more — yet holds ~207–213 ms CPU to bald's
~210–230. bald's remaining deficit is memory stalls, not instruction
count (cache sim: the misses concentrate in the 41MB output copy and
cold input parse — both bandwidth floors). Same-window wall this round:
W6 parity (bald median 64.5 = wild 64.5, bald min lower), W8 ratio
~1.13 (72.5 vs 64 median) in a noisy window.

All outputs byte-identical (W5/W6/W8, fresh and relink); 219/219
tests; 100 more differential seeds match (1,710 total).

## Update — 2026-07-19 (round 22): one pass per name at parse

Parse computed three things from every global's name bytes: the length
(SWAR NUL scan), the routing hash (fused with the scan since round 3),
and the keyed NH confirmation hash (round 17) — but the NH lane was a
second full read of the bytes just scanned. `c_str_hash2` now feeds the
same 8-byte word the NUL scan loads into both hash lanes, so parse
touches each name byte exactly once. The hard constraint is that the
fused confirm be **bit-identical** to `name_confirm` (probe-time
equality compares values from both producers), so the NH pair
accumulation was extracted into a shared `nh_push` used by both paths,
names past one NH chunk (8KB) fall back to the recursive path
unchanged, and a unit test asserts equality across every length through
the word/pair/chunk boundaries (0..64, 4095–4097, 8185–8200, 40000)
plus the near-end-of-strtab scalar tail.

Wall clock could not resolve the effect this window (±20% drift), so
the measurement is total CPU under `--no-fork`, interleaved old/new:
W6 median **226 → 216 ms** (pairwise per-round mean +6 ms saved, 8 of
10 rounds positive), W8 median **228 → 225 ms** (pairwise mean +6 ms).
A CPU saving in parse's parallel region mostly narrows the busiest
window rather than the critical path, which is why wall stays in the
noise; it is real headroom under contention. All outputs
byte-identical (W5/W6/W8), 219/219 tests, 50 fresh differential seeds
match (1,580 total).

Also this round: the 40-iteration soak was cut short externally at 14
iterations — all 14 clean, no failure archived. Combined tally for the
one-off flake hunt: 51+ consecutive clean suite runs across plain,
loaded, taskset-restricted, and single-core configurations; the flake
has not reproduced since its single occurrence.

## Update — 2026-07-19 (rounds 20–21): gc edge structure precomputed during resolve

The decisive gc round: the mark fixpoint's edge STRUCTURE — which
sections reference which symbols — is fixed at parse; only the final
symbol→section mapping needs resolution. gc links now build, on
resolve's join arm: deduplicated per-section edge lists (locals resolve
outright to (file, shndx); globals ride as symbol indices for one
target-table load at drain time), the parsed .eh_frame FDE skeleton,
and the pinned-root list. The gc phase collapses to the target-table
build plus a compact-edge drain: **gc 12.7–13.4 → 6.7–7.5 ms** (drain
arm 7.6–8.8 → 3.7–4.1 ms, FDE arm 3.5 → 0.15 ms, roots scan → ~0).
Round 21 additionally moved the SHF_MERGE fragment prescan (also
gc-invariant) onto a join with the gc mark itself.

Same-window A/B (the only valid comparison — the container degraded
~40% through the evening, wild's own W8 min drifting 68 → 92 ms):
edge-precompute new 101.5 vs old 104.2 min, ratios vs wild 1.15 vs
1.18; the prescan round measured neutral under the same load and is
kept for structure. W8 gc-round trajectory in ratio terms:
**1.27 → 1.19 → 1.13 → ~1.10–1.13**. All outputs byte-identical;
suite green; 60 more differential seeds match (1,340 total).

**What beating wild on W8 now requires:** the residual gap is wild's
architectural fusion — liveness computed inside section resolution.
bald's equivalent would drain reachability DURING resolve's window,
which needs the target mapping mid-resolution — a genuine redesign of
the resolve/gc boundary (shard-completion-driven incremental marking),
not another overlap. Everything cheaper has now been taken: the gc
phase is at its CPU floor (~15 ms of edge-walk CPU across the pool),
and every gc-independent computation already runs inside resolve or
the gc window. Recorded as the committed next step.

## Update — 2026-07-19 (round 19): classification pre-pass overlaps resolve on gc links too

The gc gate on the resolve/binning overlap turned out to be half
removable. Classification has two halves with different dependencies:

- the NAME-HEAVY half (section-name decode, output_name prefix
  mapping, mergeability probe — most of classify's ~11 ms CPU) reads
  only parsed sections and the COMDAT masks, which are final BEFORE
  resolution on every link;
- only the cheap chunk PACKING (pointer-keyed, no name work) needs the
  final masks that gc-sections rewrites.

classify_file split accordingly (`PreSec` pre-pass + `pack_file`), and
main now hands layout either a whole precomputed BinCore (non-gc, as
before) or the pre-pass alone (gc links — packing runs after the sweep
against the final masks, re-dropping gc's additions exactly as
classify-after-gc would). gc sub-phase instrumentation added
(`BALD_GC_STATS`): target table ~1.2, roots ~2.2, FDE+drain join
7.6–8.8 (drain is the critical arm), sweep ~0.9.

W8 interleaved min ratio vs wild across today's gc rounds:
**1.27 → 1.19 (parallel mark) → 1.13 (this round)**; W6 unchanged at
0.95 (winning). Outputs byte-identical on W6 and W8; W7/W1-gc execute;
suite green. The remaining W8 gap (~10 ms) is the architectural
difference recorded in round 18 — wild computes liveness during its
section resolution — plus gc's ~12 ms of inherent edge-walking, whose
CPU floor (600k edges × two dependent loads) is close.

## Update — 2026-07-19 (round 18): the gc-sections blind spot, found and half-fixed

Two investigations closed out the day:

**The suspected -ffunction-sections blind spot doesn't exist.** mold's
own CMakeLists already builds with `-ffunction-sections` — W6 has been
the function-sections regime all along (hence its 570-byte average copy
job). A rebuilt-from-scratch function-sections mold tree produced
identical section counts. A mid-scale generated variant (W7: 25k
sections, -g, --gc-sections) confirms the win holds there too: **bald
15.4 / 23.7 vs wild 20.6 / 30.3 (min ratio 0.75)**.

**--gc-sections at mold scale (W8) is a real loss: bald ~85 vs wild
~69 ms.** Two causes, one fixed:

- The gc mark fixpoint was a serial chase over ~600k relocation edges.
  Now a hybrid frontier BFS: atomic test-and-set liveness on a flat
  bitmap, parallel chunk-expanded rounds for wide frontiers, serial
  chase below 128 entries (deep single chains — the shape that sank an
  earlier parallel-mark attempt — never pay a per-hop barrier). Plus a
  parallel-precomputed per-symbol target table replacing three
  dependent cache misses per edge. gc 14.6–17.2 ×1.9 → 11.7–13.4 ×3.3.
  Discard masks verified identical (byte-identical W8 output).
- The remaining gap is architectural: gc-sections REWRITES the discard
  masks after resolve, which forces the classify/bin_core-during-
  resolve overlap off (layout pays ~5 ms more), and wild's design
  computes liveness as part of its section resolution, making gc nearly
  free for it. Fusing liveness into extraction/resolution is the real
  fix and a larger redesign — recorded here as the top candidate for a
  future round, not attempted today.

**Differential fuzzing harness added** (`scripts/difftest.py`): random
multi-TU programs stressing COMDAT groups, weak/strong pairs, commons,
partially-referenced archives, function/data-sections, gc-sections, and
debug info; bald-linked and GNU-ld-linked binaries must exit
identically. **1,280 seeds, zero mismatches** across today's final
code, including the keyed-hash identity and the parallel gc.

## Update — 2026-07-19 (round 17): keyed universal hash replaces name memcmp

The last named profile item: ~500k memcmp confirmations of hash-
prescreened symbol-name matches (almost all TRUE matches — the same
mangled name defined across hundreds of objects — so the compare must
scan every byte). Replaced by equality of an NH (UMAC/VMAC core)
universal hash under a per-process random key from getrandom:

- Soundness: for ANY two distinct names, over the key draw, the
  confirm values collide with probability ~2^-63 (NH's proven 2^-64
  almost-universality plus the 128→64 fold). An attacker cannot craft
  collisions without predicting the key — unlike the fixed-constant
  routing hash, whose invertible mix makes offline collisions easy.
  Combined with the independent routing hash + length check, an
  accidental false match is ~2^-127 per pair, ~10^-27 per link summed.
- Reproducibility: the ROUTING hash stays keyless — shard assignment
  decides interning order and thus output symbol order, so a random
  key there would break reproducible builds. The confirm lane only
  answers "equal or not", key-independent up to the bound. Verified:
  outputs bit-identical to the reference AND stable across five runs
  with fresh keys.
- Long names (>8KB — pathological templates) hash chunkwise with a
  recursive digest level; a freestanding test with 9,001- and
  8,192-character identifiers links and runs correctly.

Cost/benefit on W6: name memcmp 5.4% → 0.9% of CPU (the remainder is
SHF_MERGE fragment dedup, which keeps byte confirmation — its data is
attacker-visible content where a keyed-hash argument would need more
care, and it's off the hot path); the NH lane adds ~1.5% at parse
where utilization is highest. Same-window task-clock: bald 212–253 ms
vs wild 244–262 ms — bald's total CPU is now decisively lower. The
wall-clock window for this round was too noisy to size (container
medians doubled under external load); ratios still favored bald at
min/p25.

## Update — 2026-07-19 (rounds 15–16): bald beats wild on every workload

Round 15 removed the last big self-inflicted cost in the write phase.
The reuse path's whole-content zero sweep rewrote 30MB to refresh the
~2MB that copy jobs don't cover; the complement is now partitioned
exactly:

- regions OUTSIDE job-bearing output sections (synthetic sections,
  merge-only sections, inter-section padding, header slack) are zeroed
  up front as a few dozen coalesced ranges — they must be zero before
  the concurrent dynamic/eh writers run;
- padding INSIDE a job-bearing section belongs to its copy jobs: each
  job zeroes its leading gap and a section's last job takes the tail,
  inline in the copy loop, cache-hot. (Merge fragments overwrite parts
  of those tails afterwards — ordered, same closure.)

The write phase: 21–27 → 17.8–22.8 ms, and the arm that held the sweep
fell from ~8–9.6 to ~4–5 ms. Round 16 moved COMDAT group decoding
(signature hash + content slices) to parse, next to `gsym_meta`;
dedup's phase A became a counting sort (4–5 → 3.3–3.9 ms).

Correctness at each step: byte-identical on fresh links, same-size
relinks, and cross-size relinks in both directions; musl reuse-relink
executes; 218/218 tests.

**Standings — same-window interleaved min/median, ratio = bald/wild:**

| Workload            | bald        | wild        | min ratio |
|---------------------|-------------|-------------|-----------|
| W1 (2000 C objects) | 9.7 / 10.6  | 25.6 / 27.6 | **0.38**  |
| musl libc.a static  | 4.7 / 5.1   | 7.9 / 9.0   | **0.59**  |
| W5 (C++ -g, unwind) | 11.2 / 12.2 | 16.4 / 18.1 | **0.69**  |
| W6 (mold self-link) | 59.8 / 67.8 | 63.8 / 68.7 | **0.94**  |

bald now wins every workload, W6 included (first clear win there:
0.91–0.94 min ratio across recent windows, ahead at p25 and median
too). W6 was 1.88x SLOWER than wild when the workload was first built;
the day's cumulative work turned that into a win. The remaining W6
profile is flat — faults 6.5%, memmove 6.3%, parse 5.5%, memcmp 5.4%
(hash-confirmed name equality; kept, because trusting non-crypto
hashes for symbol identity would be a correctness gamble) — no single
item above 7%.

## Update — 2026-07-19 (rounds 13–14): phase fusion — layout front half inside resolve

Two structural overlaps landed, both verified byte-identical on
W6/W5/musl (plus the gc-sections and -r fallback paths) with the full
suite green:

- **The relocation scan runs concurrently with binning's serial tail.**
  The scan reads only each placement's `out_sec` and the output
  sections' flags; finish_bin's tail (ctor re-sort, merge dedup, common
  allocation) mutates offsets/sizes and APPENDS sections — disjoint by
  field. `bin_sections` split into `bin_core`/`bin_finish`, the scan
  (plus exports/preemptibility classification) moved into a reusable
  `scan_pre`, `scan_file` now takes a flags snapshot so section appends
  can't invalidate it, and bald-layout joins the two on the fast path
  (aarch64 island re-layouts stay sequential). shape 5.4 → 2.7 ms.
- **Binning's whole parallel front half runs during resolution.**
  `bin_core` (classify, fold, scatter, merge prescan) turns out to read
  nothing resolution produces, so main now builds the arch check and
  layout::Options BEFORE resolve() and computes the entire BinCore on
  resolve's join arm. layout 13.3–15.3 → 9.4–10.7 ms; resolve absorbs
  the work at ×3.5 busy cores.

Also evaluated, not kept: bridged gap-zeroing (skip memsetting large
solid job runs) — W6's average copy job is 570 bytes, so nearly all of
the content is small-job spans and the whole-range sweep is already
near-optimal.

Standings: the container has slowed ~20% across the day (wild's own min
drifted 54.7 → 66.2 between windows), so absolute numbers are not
comparable across rounds — the same-window interleaved ratio is. Final
40-iteration interleaved run: **bald/wild min ratio 1.002 —
statistically tied** (bald 66.4 vs wild 66.2 in that window; p25 1.048,
median 1.085 — bald's tail is slightly fatter, plausibly its own
teardown child's page-freeing landing during subsequent runs). Phase
sums (warm --stats): expand ~9, extract ~5.5, resolve ~13.5 (with
binning's front half inside), layout ~9.5, write ~21.5.

## Update — 2026-07-19 (rounds 11–12): dead even with wild

Continuing the reuse work: the content zeroing moved onto the write's
first join — swept through an early mapping right after open (2MB
sequential chunks; one pass beats 44,851 scattered inter-job memsets
averaging 47 bytes each), overlapping the parallel symbol collection.
The metadata tail no longer needs pre-zeroing at all: its writers cover
every byte (explicit null entry, per-name NUL terminators, pads).
Content writers run through the early mapping's already-populated page
tables, so the copy join executes nearly fault-free (5–9 ms, from
17–20 before the reuse work), and the populate thread skips the content
range when the early map exists.

Verified at every step: byte-identical output on fresh links, same-size
relinks, and cross-size relinks in both directions; 218/218 tests.

Standings, same-session interleaved: **bald 58.7 / 67.4 min/median vs
wild 57.1 / 62.7 — ratio 1.027**, from 1.35 when this comparison
started. `perf stat` now puts bald's total CPU BELOW wild's (195–233 ms
vs 256 ms warm); the residual gap is utilization (×2.8–3.1 vs
×3.1–3.4). Every other workload improved too: W5 12.05 → **10.97 ms**,
musl 6.8 → **4.20 ms**, W1 steady at 8.4–8.9 ms — the mallopt, hash
reuse, tail dedup, and inode-reuse wins all apply below W6 scale.

## Update — 2026-07-19 (rounds 7–10): closing on wild

Working from side-by-side profiles (`perf stat`: bald 282 ms CPU at
×2.89 vs wild 210 ms at ×3.44 on W6), a run of structural cuts. The
interleaved min ratio vs wild moved **1.16 → 1.036** across these:

- **mallopt(M_MMAP_THRESHOLD/M_TRIM_THRESHOLD)**: glibc served every
  allocation past 128KB with a fresh mmap and munmapped it on free —
  faulted in page by page, then zeroed AGAIN on free (init_on_free).
  One-shot process: keep the heap. 282 → 253 ms task-clock.
- **Parse-time (length, hash) per global symbol** (`gsym_meta`):
  extraction seeding, resolve phase 1, and COMDAT dedup each re-scanned
  the strtab; now one fused scan at parse, where those pages are being
  faulted anyway. resolve 15.5 → 12.3–13.4 ms.
- **DefShards → hashbrown::HashTable on the precomputed hash**: the
  FxHashMap re-hashed every mangled name on insert. shards_build
  4.0–6.5 → 1.5–2.2 ms.
- **Seed pre-filter + hashed drain**: the serial drain popped hundreds
  of thousands of seeds, re-hashing each name; seeds now carry hashes
  and are pre-filtered in parallel against the eager definition state
  (drops only where no later state transition could revive the seed;
  everything kept is re-checked at pop time — extraction outcome
  bit-identical). drain 2.1 → 0.9 ms; extract 9–12 → 5.4–6.9 ms.
- **The metadata tail was being written TWICE** — the tail_side split
  (round three) left the original serial symtab/strtab/shdr pass in
  place after the join. 16MB of identical duplicate writes per link.
  headers+tail 4.2–6.4 → digest-only 1.9–2.8 ms.
- **Parallel symtab/strtab scatter**: per-chunk (count, name-bytes)
  prefix sums give each chunk exact table bases, so the 18MB tail
  assembly scatters across the pool instead of serializing one worker
  for ~14 ms while the copy runs on the rest.
- **Output inode reuse on relink**: a fresh inode meant the kernel
  allocated + zeroed every output page AND the displaced old file's
  pages were zeroed again on eviction. The existing output (plain
  file, mode 0755, nlink 1, writable — anything else, incl. ETXTBSY on
  a running binary, falls back to rename-aside) is now overwritten in
  place, and the fresh-mapping zero contract is restored by explicitly
  zeroing the complement of the copy-job spans (~14MB of 48MB) in
  parallel. Verified byte-identical on fresh links, same-size relinks,
  and cross-size relinks in BOTH directions (W5 over W6, W6 over W5).

W6 interleaved same-session: **bald 62.2 / 70.5 (min/median) vs wild
60.0 / 67.5**. Phase sums (best): expand 8.8, extract 5.4, resolve
11.2, layout 13, write ~25. Also measured, not kept: RAYON_NUM_THREADS
sweeps (noise-dominated, no signal).

## Update — 2026-07-19 (sixth round): COMDAT dedup sharded

Splitting the resolve phase open (`BALD_RESOLVE_STATS` now marks
materialize / dedup_comdats / phase1 / phase2 / merge / classify) showed
its critical path was **dedup_comdats: 9.9–10.3 ms, fully serial**, on
the join whose other arm (phase1, 3–4 ms) finishes early. The mold
self-link carries 66,113 COMDAT groups (129k members), and the per-group
work — decoding + hashing a long mangled signature, a scattered read of
the group's content — is exactly the shape everything else here shards
by name hash.

Now three passes: parallel per-file decode/hash/counting-sort (signature
validation kept for every group), parallel per-shard first-wins
ownership (a signature's occurrences share a shard; files walked in
command-line order, so winners match the serial scan bit for bit),
parallel per-file mask fill (member validation kept losers-only, as
before). dedup_comdats 9.9–10.3 → ~5 ms warm; the resolve phase
13.2–15.9 ms at ×3.1–3.6 busy cores (from 17.5 at ×2.2). Output
byte-identical; suite green; W5 (comdat-heavy) executes.

Same-session interleaved W6 min ratio vs wild — the noise-robust
metric as the container drifts — is now **1.24** (79.7 / 64.5), from
1.29 after round five and 1.35 before it.

Also measured, not kept: `MADV_POPULATE_READ` instead of `WillNeed` on
input mmaps ≥128KB — neutral-to-worse (batched mapping doesn't beat
readahead + demand faults on warm page cache).

## Update — 2026-07-19 (fifth round): the old output's unlink was 40% of the link's CPU

A fresh cpu-clock profile after the fourth round put **39.7% of the
whole link's CPU in `clear_page_erms` under `unlink`** — the
rename-aside reaper thread deleting the previous output. This kernel
zeroes pages as they're freed (init_on_free), so evicting a 48MB file's
page cache is 48MB of memset, and the reaper ran it on a helper thread
DURING the link, competing with every phase on 4 cores. That hidden tax
is part of why every phase sat at ×2.5 busy cores.

Fix: the rename-aside still happens (an O_TRUNC open would stall the
link on the same eviction, synchronously), but the unlink is now
deferred until after the parent process has been released — it runs in
the lingering early-exit teardown child, off the build's critical path
(`take_deferred_unlinks` drained in main after `notify_parent`; also
drained on the error path so failed links leave no `.bald-old-*`
litter).

Interleaved same-session W6: **bald min 77.8 / median 83.8** (from
79.6 / 90.1), wild 60.3 / 66.4. The median moved more than the min —
the eviction was intermittent noise, exactly as the earlier variance
suggested. Suite green; outputs byte-identical; no aside files left
after back-to-back relinks. One honest caveat: in a benchmark loop the
deferred eviction lands during the NEXT process's run — real builds
absorb it in idle time, but tight relink loops still pay it somewhere.

## Update — 2026-07-19 (fourth round): classify overlaps resolve; shape's reloc count parallel

Instrumenting layout end to end (`BALD_LAYOUT_STATS`/`BALD_BIN_STATS`
now cover every sub-phase) put W6's ~19 ms at: classify 3.2–4.7,
fold 1.2, scatter 0.9, ctor-sort 0.7, merge dedup 2.6–3.6 (scan is
prescanned, 2a 1.3, 2b 1.0–1.5, 2c/2d 0.5), shape 5.7–7 (scan 2.1–2.5,
merge+classify 1.1, relcount 2.0–2.9, eh-collect 0.4), assign 1.6–2.8.

- **Section classification now overlaps symbol resolution.** Pass A of
  parallel binning reads only parsed sections, the comdat masks, and
  --strip-debug — nothing resolve produces — so main now computes it on
  the same rayon join as `resolve()` and hands the result into layout
  (`classify_all` → `PreClass`). It fills resolve's serial stretches
  (resolve ×2.2 → ×2.6 busy cores, +~1.5 ms wall) and deletes classify
  from layout's critical path: layout 17–21 → 12.5–14.7 ms. gc-sections
  rewrites the discard masks after resolve, so those links (and -r, and
  every relax/thunk re-layout) classify inside layout as before.
- **The RELATIVE/symbolic dynamic-reloc counting pass went parallel per
  file** — it only sums two counters, so per-file partials merge
  trivially. shape.relcount 2.0–2.9 → 0.8–1.1 ms on 627k relocations.
- Phase 2a's fragment-table allocation moved onto the worker pool and
  its `get_sec` calls got the fold's pointer-identity name cache — both
  measured neutral at W6's 9,114 merge inputs (2a is ~1.3 ms of cold
  shdr reads, not hashing or zero-fill); kept for scale, noted honestly.

Verified: W6 output byte-identical before/after every change in this
round; suite green (218); W1 with --gc-sections (the classify-inside-
layout fallback path), W5, and W6's linked mold all execute.

Interleaved same-session W6: **bald min 79.6 / median 90.1** vs wild
58.9 / 64.0 (bald was 84.8 at the session's start, 107.6 at W6's
discovery). W1 8.4–9.5 min run-to-run, W5 11.6 min — both at or better
than their bests, the spread is machine noise.

## Update — 2026-07-19 (third round): write-phase overlap + fault prefetch

The write phase at W6 scale (49MB output) broke down as: symtab+jobs 5–7,
mmap 0.4, copy+reloc join 23–27, headers+digest 4–5 ms. Inside the join
the content side was the critical path: parallel copy 17–20 ms, then
`write_dynamic` + `write_eh_frame` serial for another 4–5 ms while the
metadata tail (which finishes at ~13 ms) idled.

Two changes landed:

- **`write_dynamic` and `write_eh_frame` moved onto their own arm of the
  copy join.** All the sections they write (.interp/.dynstr/.dynsym/
  .hash/.plt/.got.plt/.rela.*/.gnu.version*/.dynamic, and the rebuilt
  .eh_frame/.eh_frame_hdr) are synthetic or job-excluded, so nothing
  aliases the copy jobs, the GOT loop, or each other; both only read
  output bytes they themselves wrote. A raw-pointer view hands each arm
  the full content slice; disjointness is what makes it sound.
- **A background fault-prefetch thread walks the output mapping with
  chunked `MADV_POPULATE_WRITE` while the writers run.** Write faults on
  a shared file mapping get no fault-around — one trap per 4KB page, ~12k
  on this output, the single-threaded symtab/strtab tail hurting most
  (19–21 ms, ~85% fault overhead). Populating EAGERLY on the rayon pool
  was measured *slower* (16–40 ms wall — per-inode page-cache/delalloc
  locks serialize it, and it displaces real work); as a concurrent
  prefetcher soaking idle CPU it cuts the tail to ~10–16 ms and, more
  importantly, kills the variance (copy+reloc join: 19.1–20.3 ms tight,
  vs 17.3–36.5 ms without it). It checks a stop flag every chunk and is
  joined before the mapping drops.

Verified: output byte-identical to the previous commit on the mold
relink; full suite green; W1/W5/W6 outputs execute.

Numbers: W6 copy+reloc join 23–27 → 19–20 ms; W6 min 84.8 → 81.7 ms
(same-session mold: 87.2, wild: 56.9). W5 min 13.04 → 12.05 ms — it has
a large .eh_frame, so the overlap pays there too. W1 unchanged (8.4 ms).

## Update — 2026-07-19 (second round): W6 optimizations — past mold

Working down W6's named targets:

- **resolve's merge fold is now parallel per shard.** Each shard's
  globals move into a disjoint range of the dense table (bases from the
  serial prefix sum), each rebases its own map, and the `file_globals`
  scatter writes are disjoint by construction — one name hashes to one
  shard, so a (file, sym) pair belongs to exactly one shard. Verified
  byte-identical on the mold relink. resolve: 16.5–20 → 14.2 ms, ×1.9 →
  ×2.3.
- **Merge sections now bin by OUTPUT name — a real-workload bug find.**
  With -fdata-sections, string constants arrive as thousands of
  per-symbol `.rodata._Z...str1.1` sections; the dedup path interned the
  INPUT name verbatim, so each became its own output section. The mold
  self-link produced **6,017 output sections to GNU ld's 43**, with a
  637KB .shstrtab and every per-outsec table scaled to match. Routing
  merge sections through `output_name` (one line) brings bald to 44
  sections and shrinks the output by 1.4MB. Every workload's linked
  output executes; DWARF decodes clean; suite green. No synthetic
  workload had per-symbol string section names, which is why five
  benchmark generations never caught it.

W6 after: **bald 84.8 / 90.7 ms (min/median) — second place, ahead of
mold (89.9 / 95.1) — from 107.6 and third at discovery**. wild
(57.4 / 61.6) remains the target; the biggest named remainders are the
49MB copy+reloc (~25 ms at ×2.5), layout's merge dedup at scale, the
dynamic shape pass, and extract's remaining 10 ms.

## Update — 2026-07-18 (fifth round): calling it

The two remaining hypotheses were tried and both measured neutral
(<1% each), which is the signal to stop:

- **`files` as arena references** (`Vec<FileRef>` where
  `FileRef = &'static ObjectFile`, ~30 signatures): the predicted
  materialize copy turned out to be ~60k instructions, not ~350k (the
  earlier estimate misread an inclusive number). Kept anyway — parsed
  objects now never move after the arena, ownership is simpler, and the
  whole refactor needed exactly one manual fix beyond a type swap.
- **Fat LTO** (`lto = "fat"`): 7.80M vs thin's 7.73M — slightly worse,
  reverted. Another entry for the dead-end list.

Final state: **7.73M instructions, −60% from the day's 19.40M start**;
same-box run of the full suite now shows bald leading *all three*
workloads — including the musl archive link (bald 6.97 ms, gold 7.37,
GNU ld 8.27), the one row gold had always won. The remaining profile is
output byte movement (~17%, ≈ bytes written), ELF parsing, and symbol
hashing — the actual job. Meaningful further gains need a different
workload (e.g. -ffunction-sections for copy coalescing) or different
hardware, not more shaving here.

**Copy coalescing: evaluated, not implemented.** Merging adjacent copy
jobs that are contiguous in both input and output only pays when one file
contributes many same-name sections to one output section
(-ffunction-sections builds). On this workload each file contributes ~one
section per output section, so there is nothing to merge — and after the
inline small-copy path, per-job overhead is already a word-loop, not a
memcpy call. Worth revisiting with a -ffunction-sections benchmark, where
job counts drop 10–100x; it would need exact padding agreement between
input and output layouts to substitute one large copy.

Measured dead ends, so nobody re-treads them:

- **io_uring input loading** (batched open/read on per-thread rings, both
  linked-chain and wave designs, direct descriptors): 1.6–2.2x *slower*
  than four threads doing plain open+pread+close in this environment.
  Linked ops punt to io-wq kernel workers (context switches), and even
  unlinked openat falls off the inline path often enough to lose. Syscall
  *entry* count was never the bottleneck; per-op kernel work (path lookup,
  page-cache copy) is, and io_uring does not reduce it.
- **mimalloc as global allocator**: ~4% slower end to end — its
  initialization does not amortize in a ~12 ms process.
- **Parallelizing sub-millisecond serial loops** (output symtab assembly,
  copy-job collection): slower than serial at 4 cores; rayon's scheduling
  costs more than the loop it distributes. The serial forms carry comments
  saying so.

## Results — 2026-07-14

Environment: 4-core container, Linux 6.18, ext4. Competitors: GNU ld 2.42,
gold 1.16, LLD 18, mold 2.41 (built from source, `-O2`; the Ubuntu apt
mold "+dfsg" package is several times slower and listed separately as
`mold (apt)`), wild built from source (release).

### Workload 1: synthetic many-object link (cross-file calls + data)

| Linker         | 1000 objects | 2000 objects |
|----------------|-------------:|-------------:|
| **bald**       | **9.9 ms**   | **16.0 ms**  |
| wild           | 14.8 ms      | 23.5 ms      |
| gold           | 24.9 ms      | 56.7 ms      |
| mold (source)  | 52.5 ms      | 89.5 ms      |
| lld            | 68.0 ms      | 122.4 ms     |
| GNU ld         | 103.6 ms     | 214.8 ms     |
| mold (apt)     | 140.4 ms     | 274.7 ms     |

### Workload 3: dynamic PIE link against the system libc

Each object is PIC and the program calls into libc; the link is a
position-independent executable with the real crt objects, `-lc`, GOT/PLT,
`.dynsym`/`.gnu.hash`, and dynamic relocations. Every output is executed.

| Linker         | 500 objects | 1000 objects |
|----------------|------------:|-------------:|
| **bald**       | **11.1 ms** | **14.1 ms**  |
| wild           | 14.9 ms     | 25.4 ms      |
| gold           | 23.3 ms     | 41.6 ms      |
| mold (source)  | 38.9 ms     | 69.1 ms      |
| lld            | 55.7 ms     | 81.2 ms      |
| GNU ld         | 52.9 ms     | 137.8 ms     |
| mold (apt)     | 79.4 ms     | 146.4 ms     |

bald leads the dynamic regime too — 1.3–1.8x over wild, ~2–3x over gold —
so the win isn't confined to the static path.

### Workload 2: real musl libc.a static link (1342-member archive)

| Linker         | time    |
|----------------|--------:|
| gold           | 5.9 ms  |
| GNU ld         | 6.5 ms  |
| **bald**       | **6.8 ms** |
| wild           | 8.5 ms  |
| mold (source)  | 10.3 ms |
| mold (apt)     | 11.0 ms |
| lld            | 15.6 ms |

## Reading the numbers honestly

- **bald wins the many-object regime outright** — 1.5x over wild, ~2.5x
  over gold, ~5x over mold-from-source at 1000 objects — and the lead holds
  at 2000 (1.5x over wild, 3.5x over gold). This is bald's design target:
  parse zero-copy, fan out over cores, fuse copy+relocate, and hand the
  caller a finished file the instant it's written (teardown happens in a
  forked child).
- **gold still edges bald on the small-archive workload** (5.9 vs 6.8 ms):
  its lazy armap reader never fully parses the ~1150 libc members the link
  doesn't use. bald parses member summaries lazily too, but the fixed
  per-link overhead (mmap, output setup) is a larger share at this size.
- The wall-clock lead over mold overstates the steady-state gap: mold's
  design targets links orders of magnitude larger than these, where its
  internal passes dominate and process-spawn overhead vanishes. On tiny
  links, startup and teardown — which bald hides via its early-exit fork —
  are a big fraction of the total.
- This container has only 4 cores and adds process-spawn overhead to every
  linker; absolute numbers are conservative for everyone, and the ranking
  is what matters.

## Feature parity note

These runs are static ELF links so every linker does comparable work. bald
now also does dynamic linking, PIE, shared libraries, symbol versioning,
`.gnu.hash`, RELRO/BIND_NOW, `--gc-sections`, SHF_MERGE dedup, COMDAT,
TLS, IFUNC, `-E`/`--export-dynamic`, and Mach-O (arm64 + x86-64) — so it
no longer carries a feature deficit against the competitors on the common
paths. Workload 3
above already exercises the full dynamic path; the Mach-O benchmark this
note used to ask for now exists — `scripts/bench-macho.py`, first run in
round 148 on an Apple M4, where bald beats both ld64.lld and Apple's ld at
500/1000/2000 objects.
