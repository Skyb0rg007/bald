# ELF incremental relinking

`--incremental` on an ELF link records enough to change the output in
place. There are two patches.

* **In-place patch** (`bald-input-cache-patch`). It rewrites changed objects
  whose sections, symbols and relocations keep their shape. Its output is
  byte-identical to a full link.
* **Re-placing patch** (`bald-elf-replace`, described here). It handles edits
  that grow, add or remove sections, relocations and symbols. It lays the
  changed objects out again in segments the patch adds to the image, and
  re-relocates only those objects. Its output matches a full link in
  behaviour, not in bytes, like the Mach-O and PE re-placing patches
  ([macho-incremental.md](macho-incremental.md),
  [pe-incremental.md](pe-incremental.md)).

The in-place patch never applies a relocation: it copies a changed
section's bytes and keeps the values the full link wrote in its relocated
fields. Where a section changes size within its slot, or only its records
change, it reads the records the section had, which the cache keeps beside
each object's other facts. It keeps them for loaded sections only. The
records of debug sections are most of a debug build's relocations (5 GB of
an 8 GB cache for a 6 GB Clang), and an edit that changes only those is
re-placed or links in full.

The re-placing patch is made of x86-64, AArch64 and 64-bit RISC-V images
([AArch64](#aarch64) and [RISC-V](#risc-v) below say what differs
there); a link for any other machine runs in full.

A slot is room a full link leaves after each `.text` section, half its
size and 48 bytes, for the in-place patch to grow it in. A link gets
slots only where no edit of it is re-placed (`bald-elf-replace-admit`):
for another machine; with a linker script, a map file, `--wrap`,
`--emit-relocs`, a retained-symbols file or the Cortex-A53 835769 fix; a
shared library that binds symbolically; without `--eh-frame-hdr`; or of
inputs that have no unwind tables. Elsewhere code is laid out as a plain
link lays it out, and an edit that changes a function's size is re-placed.
Slots doubled the code of a debug build, whose functions are small:
Chrome's 800 MB of `.text` became 1.66 GB, and its link took 3.3 s where
it takes 2.95 without them and 2.6 without `--incremental`. Over the
histories of three builds, 109 edits with and without debug information,
the in-place patch grew no function in its slot: an edit that changes a
function's size changes its relocations, its unwind entry or its debug
information as well.

A relink tries the in-place patch first. When that declines, it tries the
re-placing patch. When both decline, it links in full, which lays out a fresh
image. After a re-placing patch only the re-placing patch applies until the
next full link: the in-place patch's records describe the image as the full
link wrote it.

A link that exports by policy (`--export-dynamic`, a dynamic list,
`--export-dynamic-symbol`) is re-placed too. Names the image already defines
stay exported or not, as they were. A global the image lacks, which a changed
or pulled-in object defines and the policy exports, is added to what the
image exports, and an exported name that goes is removed (see the dynamic
symbol tables below). A version script without named versions only says
which names stay global: the policy then exports the ones the script keeps,
and the rest are written local again. Three cases link in full: a version
script that names versions (each export gets one), a script beside a dynamic
list, or `--exclude-libs`, which may hide what the policy exports; an image whose
`.dynsym` has a SysV `.hash` table or no `.gnu.hash`; and an export that goes
while a shared library of the link still uses it.

A link with no such policy exports the definitions a shared library of
the link names, to use them or to define them too. A changed object may
add definitions none of them names, beside ones the image exports: they
are not exported. One a library names takes a full link.

A shared library is re-placed too. Its default-visibility exports are
interposable: whatever is loaded before the library may define them, so the
library's own references to them go through the loader, as its references
to imports do. A patch finds each such export in `.dynsym` with the slots
and procedure linkage entries the image binds it through, and binds the
changed objects' references the same way: a call through the image's entry
or a stub of the patch's, a load through a `GLOB_DAT` slot, a pointer by a
symbolic relocation. An export the patch adds is numbered past the image's
entries until the table is rebuilt, as a new import is. Hidden and
protected definitions bind directly. The stubs and slots a patch makes are
each object's own, recorded with it: laid out again, the object leaves none
behind, and an export's last reference takes its binding with it, as a full
link would (where an unchanged object may still refer to its own export,
which the inputs' symbol tables do not show, the link runs in full). Four
things link in full: `-Bsymbolic` in any form and a dynamic list, which bind
some references directly; thread-local data, which a library reaches by
module and offset; and a version script that names versions.

A link that folds identical sections (`--icf`) is re-placed too. A folded
section has no bytes of its own: its symbols and every reference to it are
at the section it was folded into, and the image does not say which
sections those are. So a full link records them beside the cache
(`<cache>.elf-folds`, tied to the cache's generation): the file extents
that sections were folded into, the symbols of folded sections, and each
global a folded section defines with its address and the object it is in
(a full link leaves those out of `.symtab`; the record keeps two hashes
of each name, 48 bytes a global, since a large link folds hundreds of
thousands). A patch leaves those extents as they are, because they are
other sections' bytes too. A changed object's section that was folded
stays folded while it is still what the image has there: relocated for
the address, it must be the same bytes, but for a field that gives a
mergeable constant's address, which may differ if the constant there is
the same (a patch places the object's strings again; a full link shares
them). One that is no longer the same, or that others were folded into,
is laid out elsewhere with no jump from the old address, which still runs
the old code for the others; the objects that name it are laid out again,
as for data that moves, and the link runs in full if the link itself
refers to it (the entry, an initializer, a `--defsym` alias) or a changed
object no longer defines a name the link folded. An unchanged object
that is laid out again keeps its folded sections folded while each is
still what the image has there (one that refers to what moved is not: it
is laid out with the rest, and what names it in turn), and writes the
ones others were folded into where they are. A patch folds nothing anew:
two functions an edit makes identical stay apart until the next full
link, which `--icf` permits (under `--icf=all` whether two identical
functions compare equal is the link's choice). Under `--icf=safe` a
function whose address is taken is folded with nothing: an edit that
takes the address of one the link folded links in full. A full link gives no
`.symtab` entry to a folded section's symbols, so a section that was
folded when the image was linked stays unnamed there where a full link
that no longer folds it would name it.

A changed object's relocation tables are `SHT_RELA` or LLVM's compact
`SHT_CREL` with explicit addends; one whose tables leave their addends in
the sections links in full.

Re-placement requires a complete global symbol table: links using
`--retain-symbols-file` fall back to a full link when in-place patching fails.

A link that collects unused sections (`--gc-sections`) keeps a member of a
table (a link-order section, or an allocated one named by an identifier,
which the program walks from `__start_` to `__stop_`) only while something
live refers to it, and an edit can take the last reference away, through
any number of other objects: a full link would then leave the member out,
and a patch that left it in would have a table a full link does not. A
patch does not collect again. Instead the full link's collection notes
what first marked each section it kept, and the link records beside the
cache (`<cache>.elf-kept`, tied to its generation) one chain of
references from a root to each member of each table the image has: the
addresses of the sections on the chains, and the objects on one by a
section with no address of its own. While no object on a chain changes,
each chain holds, and every member stays as a full link would keep it;
so a patch that lays out an object on a chain links in full, as does one
that would add a member (an object laid out again with a link-order
section, or an identifier-named one that is not where it was). A member
an edit brings to life is in an object the image had nothing of, or a
section it lacked, which the patch must lay out and so finds. Chrome's
three tables are kept by some hundred sections of its 17,000 objects.
Where a chain passes through something whose keeper the collection does
not note (GNU ld's `-z start-stop-gc` reference counts, a section kept for
another's metadata), the link leaves no record and every patch of the
image that is not in place links in full.

## Room to grow

An `--incremental` full link leaves four unused `PT_NULL` program headers
(`--spare-program-headers`). The first re-placing patch turns three of them
into `PT_LOAD` segments above the image's highest address:

| Segment | Holds |
| --- | --- |
| code (`R E`) | Re-placed code, and jumps (thunks) for moved functions |
| read-only (`R`) | Constants, exception tables, room for the dynamic symbol tables (and `.eh_frame`, `.eh_frame_hdr` and `.rela.dyn`, where the link left no room after them) |
| writable (`RW`) | Data |

Each segment has a fixed file and address capacity, gaps included. Its file
space is a hole until written. A patch that would overflow one links in
full. Later patches append to the same segments.

What the loader makes read-only once it has relocated it stays so in a
patched image. The loader protects one range (`PT_GNU_RELRO`), and no patch
segment can be in it, so the full link leaves room inside: zeros at the
end of its global offset table, a quarter of its `.data.rel.ro` and 16 KiB,
whose place it notes beside the cache (`<cache>.elf-room`). A changed
object's `.data.rel.ro` that no longer fits where it was goes there, and
so do a slot a patch adds to the table and a thread-local template a
patch lays out afresh. When the room is full the link runs in full; a
link with no writable global offset table leaves none, and such data
goes to the writable segment, unprotected.

The unwind records and the dynamic relocations grow where they are. The
full link leaves room after `.eh_frame`, after `.eh_frame_hdr`, after
`.rela.dyn` and after `.relr.dyn`, as much again as each holds and
256 KiB for the first and 64 KiB for the others:
address space no section has, inside the segment that holds them, and a
hole in the file. It notes what each may come to beside the cache, with
the protected room. The first patch then appends its records, merges its
entries into the search table and changes the relocations as every later
one does. It used to move all three to a patch segment to have room,
reading and rewriting every record: 150 ms of the first patch after each
full link of a 3 GiB Rust program, which now takes what a later one does.

A zero-filled section has no bytes whose copy the cache could record, and
the image shows only where its named symbols are. The full link notes
where each object's are (`<cache>.elf-zeroed`), so that a changed object's
`.bss` that is what it was stays where it is, with the variables in it;
without the note it would move, and every object naming one of them would
be laid out again.

The capacities follow what the image has of each kind: half its code, a
quarter of its constants and exception tables together, a quarter of its
data with what only the loader writes (`.data.rel.ro`) and `.bss`.

A section takes room in a segment only when it has nowhere to go. One that
a global name pins stays at its address while it fits. One that no name
pins (a constant, an anonymous table of addresses, a static function) goes
where the object had a section of its kind before, in the image or in a
patch segment, while one of those places fits it: nothing outside the
object knows where they were. Only the plain sections of a default layout
are such places (`.text`, `.rodata`, `.gcc_except_table`, `.data.rel.ro`,
`.data` and the patch segments' own), and a section the loader protects
after relocation goes only where one was or into a patch segment. So an
edit that rebuilds the same objects again and again, as every edit to a
Rust program's generic code does, is patched each time: before, the
second such patch found the writable segment full.

The image's other loaded bytes stay where they are. Unchanged objects are
never touched, so every address they use stays valid.

The full link also leaves room in the file after each debug section: half
its size plus 64 KiB, as a hole. A patch appends to a debug section there
while it fits, rather than moving it. A full link that reuses its output
clears only what the file system says the room holds (what a patch appended,
or pages an earlier link prepared): a hole reads as the zeros wanted, and
punching the room out again flushed and unmapped every prepared page of it
on one thread. The build ID digests whole chunks of room as zeros without
reading them.

## The rule that keeps it local

* A changed object's global definitions that the image already had are
  **pinned**: anything may refer to them. A pinned function that still fits
  where it was is written there again. One that no longer fits moves to the
  code segment, and its old address becomes a `jmp rel32` to the new body
  (on AArch64, a `b`).
  References, the changed object's own included, keep the old address, so
  function identity holds. Code can also name an address without a
  relocation, where the assembler knew the distance: a moved function that a
  RIP-relative `lea` in its own section names that way would then have two
  addresses, as would a section with a `call` to its next instruction, which
  reads the PC itself. A call the assembler bound (a recursion, a call to a
  local function of the section) moves with what it calls. That holds for
  code a compiler wrote, which the object's `.comment` says (GCC, Clang and
  rustc sign their output; `-fno-ident` leaves it unsigned). Code without
  that mark is taken for assembly, which may read a return address and
  compute from it.
* A function that cannot leave such a jump moves as data does, with no
  jump: one whose address is named in those ways, one with no room for a
  jump where it was (a function that was a single `ret`, as rustc's empty
  ones are), one whose jump another's would overlap. Every unchanged
  object that names it is laid out again and calls it where it is, so it
  has one address still. What that reaches is held to the limit an edit
  is: more than a forty-eighth of the image's size in objects (of
  rustc's, a sixty-fourth) links in full. A name
  keeps its address when it moves to another changed object, as rustc moves
  generic instantiations between codegen units.
* Pinned data that no longer fits where it was (a table that grew, a
  variable that became read-only) moves, and nothing forwards a read of
  its old address. So every unchanged object that names it is laid out
  again with the changed ones, as if it had been edited: its relocations
  are applied afresh, its pointers to the data get new dynamic
  relocations, and its debug information is rewritten. A shared library
  finds the data by name, through the export, whose value follows. The
  link runs in full where that set cannot be had exactly: an input that
  cannot be read, an object an earlier patch placed only in part, another
  name the link gave the same data (`--defsym`, a script), or more
  objects than an edit may change (below). Data in a section that also
  holds a function moves with
  it, and no jump is left.
* A section whose place in the image is its meaning does not move.
  `.init_array`, `.fini_array` and `.preinit_array` run in link order: a
  changed object's entries are written where its old ones are, when it has
  as many such sections as it had, each of the size it was: each takes
  the place the one before it had, in turn (a C++ object has one for its
  own initializers and one for each inline variable's; where the link
  sorts or shuffles sections, only an object with one). Entries more or
  fewer link in full,
  as does a change to `.ctors`, `.init`, an allocated note or a section a
  program walks by its `__start_` symbol.
* Everything else the changed object defines may move anywhere: only that
  object refers to it, and it is relocated in full. That covers local
  functions and constants, exception tables, unwind records and debug
  contributions.
* A changed object's thread-local sections stay where the full link put
  them in the TLS template, found by their globals or their symbols' names
  in the image: every thread's block is laid out from it. One that would
  move or grow, a new one, or an access to a shared library's variable,
  links in full.
* A changed object may define new globals. A global defined elsewhere stays
  with its definer. A COMDAT group another object provides stays that
  object's.
* A global the changed objects no longer define may go only when no
  unchanged object uses it and the image does not export it. The patch reads
  the unchanged inputs' symbol tables to tell.
* Every undefined name a changed object uses must resolve: to a global in
  `.symtab`, to an import in `.dynsym`, to nothing for a weak reference, or to
  an **unchanged object's section the full link dropped** with
  `--gc-sections`, such as a library function first called by the edit or a
  generic instantiation another crate shares. Such an object keeps everything
  the image has of it where it is; the patch adds only the sections the
  changed objects reach, and what they reach in turn. A name an archive
  member the link did not select defines selects it, laid out whole, as a
  full link would; a weak reference selects nothing. A first strong
  reference to a name the image defines weak stands while no member of
  the link's archives that it did not take, and no object it loads when
  asked, defines the name: a full link would take that one for a reference
  that comes before the weak definition, and bind to it. An archive member, or
  an object between `--start-lib` and `--end-lib`, is loaded when a name it
  defines is first asked for, and the order they are loaded in is the
  order of their initializers and of their entries in a table the program
  walks. So where the names a changed object leaves undefined are not
  what they were, in the order they were, the inputs with a part in such
  a section (an initializer array or its older kinds, an allocated
  section named by an identifier) must be first asked for in the order
  they were: each object's requests are followed for the first that each
  such input defines, and if the inputs come in another order, or one
  comes or goes, a full link might load it sooner, later or not at all,
  and the patch links in full. A name asked for after another the same
  input defines changes nothing. Nor does any request for an archive's
  member that an unchanged object named before the archive on the
  command line asks for too, where it is the archive's only member with
  such a section: the link loads it when it comes to the archive,
  whatever the changed objects ask (every Rust program's standard library
  is such a member, and every edit that calls into it differently linked
  in full). So does an edit that no longer asks
  for a name a thin archive's member or an object between `--start-lib`
  and `--end-lib` defines: nothing else may ask for it, a full link would
  then not load it, and a weak reference to what it defines would find
  nothing (a regular archive's members are followed through the
  selection the link made, and such an edit links in full only where the
  member would go). A member a patch has placed since the link is such
  an input by where the patch left it, in an ordered section or not; a
  thin archive's member or a `--start-lib` object that a patch has placed
  links in full when an edit asks otherwise for a name it defines, since
  its record is of what it was. An object the link loaded from between `--start-lib`
  and `--end-lib` is recorded in the cache as any object is: a patch
  knows what it uses, and lays it out again when it changes.
  A name no object
  defines that a shared library of the link does becomes a **new import**:
  an entry in `.dynsym` with the library's default version, bound through
  a GOT slot the patch adds. The library must be one the image loads
  (`--as-needed` drops one nothing used), and code that reads a library's
  variable without the GOT, which a full link answers with a copy of the
  variable, links in full. A weak reference to a name nothing defines
  becomes a weak import too, which whatever is loaded with the image may
  define, where the image's link leaves such names to the loader: the
  image's own show it (`__gmon_start__`, say, among its dynamic symbols or
  not). An image that shows neither or both, and a reference that is neither
  a GOT load nor a call, link in full. An import a patch added goes again when nothing uses it any more:
  its `.dynsym` entry, the relocation of its slot, and a version only it
  required are taken out, so the image imports what a full link's would. An
  import the full link made may be bound through the procedure linkage
  table, which cannot lose an entry: dropping the image's last reference
  to one links in full.
  A link that collects unused sections (`--gc-sections`) imports a name
  only for a section it keeps, whatever the sections it drops name. A patch
  keeps every definition the image has that a changed object still makes,
  without knowing what uses it, so once it is planned it tells the sections
  a full link would keep too: those reached from a definition another
  input names or the link exports or refers to itself, from a section a
  link always keeps, or from another changed object's such section. An
  import the patch would add that none of them uses is not added.
  What a changed object's kept sections used before the edit is on record:
  the cache keeps the relocation records of every section a full link
  placed, and a patch notes the names its sections use in its state. A
  name they used and no longer do has lost a use. An import of the image's
  that lost one stays if a kept section of an unchanged object uses it:
  the objects whose records name it are read, a few at a time, until one is
  found. Otherwise it goes if a patch added it, and the link runs in full
  if not. A definition of an unchanged object that lost its last use is
  one a full link drops, with the sections only it kept: those are
  followed, through the objects that define what they use, as far as a
  name another kept section uses too, and the link runs in full if one of
  them is thread-local data or the last user of an import, or if more than
  eight objects are reached. It runs in full too where a section only the
  patch keeps is thread-local data (each thread's block would be larger
  than a full link's) or is the only user of an import. An unchanged
  object's section counts for a use only while the chain of references
  that kept it holds. The collection notes what first marked each section
  it keeps, and a full link leaves that beside the cache
  (`<cache>.elf-reach`): one chain from a root to every kept section. A
  section whose chain passes through an object that changes now, or that
  a patch laid out again, is not known to be kept and is no use: so two
  functions that call each other, once their one outside caller goes,
  keep neither, as in a full link. A section kept by another chain than
  the one on record is not known either, and such an edit links in full. Adding
  zero-filled data to an unchanged object links in full too: the cache
  records where the full link copied each input section, but not where it
  put zero-filled ones.
  Existing versioned COPY definitions resolve at their executable addresses,
  including a plain reference whose `.symtab` definition has an `@VERSION`
  suffix. They retain shared-library version, last-reference and replacement
  definition checks; recognizing an existing copy does not add an import.
* rustc hands a crate's items to codegen units as it sees fit, so an rlib's
  members come and go between builds. A member that went is a changed
  object that now defines nothing; one that came is an unselected member.
  A function moving from one to the other keeps its address.
* A binary crate's codegen units are direct inputs, so when rustc adds or
  drops one the command line changes. Each link keeps a hash of its
  arguments without them in `<cache>.elf-churn`, beside the hash the cache
  records. When the cache's link left that file and only its codegen units
  differ, the relink is re-placed: a unit that went is a changed object that
  now defines nothing, one that came is a new object. The units must come
  before every archive and library, as rustc passes them. The commit
  rebuilds the cache's input manifest for the new set, and its records
  follow the inputs rustc renamed.
  A unit swapped for another leaves the command line as long as it was;
  the units are then matched by name, not by position, which would take
  every unit after the swap for an edit of its neighbour.
* A changed object's hidden (or protected) undefined references may come and
  go, as they do when rustc gives a generic instance to another unit. One
  that comes must find its name already at that visibility, in the image or
  in the object the patch lays out that defines it. One that goes may leave
  its name default again, which shows only in `.symtab` unless the link
  would then export the name or a shared library uses it: those link in
  full. Where the symbol table does not show the name hidden (a GNU link
  that exports dynamically writes it local, its visibility cleared), the
  unchanged objects that name it are read: while one of them hides it the
  patch is made, and otherwise the link runs in full.
* The changed inputs are hashed to find the members that differ, up to
  16 GiB: an edit deep in a Rust crate graph rewrites every dependent rlib
  (2.7 GB for bald's own debug build) to change forty members.
* With `--gc-sections`, the live sections are the ones reachable from the
  pinned globals' definitions, across all the objects the patch lays out.
  Unwind records and exception tables of live functions are live.

## What the loader sees

An image a patch leaves may be run, and packaged, where it was not built.
What the loader and a dependency scanner read of it is therefore what a
full link of the same inputs writes: the dynamic symbols with their
bindings, visibilities, sizes and versions; the versions required of each
library; the libraries needed; the size and alignment of the thread-local
block; the segments' kinds and permissions; and the names its dynamic
relocations bind. So is each global symbol's binding in `.symtab`, a hidden
one's written as the image's link writes them (global for GNU links, local
for LLD's and for GNU links that export dynamically). Where a patch cannot
tell that it leaves these so, it links in full:

* Each thread's block is the thread-local template's size and alignment,
  which the loader reads from the image, and x86-64 measures every
  variable's offset from the block's end (AArch64 from the thread's
  control block, which the template follows at its alignment). While a changed object's
  thread-local sections are, in size, alignment and number, the ones the
  image has of it (the cache records a hash of them with each object,
  `tls_shape`, and the patch state after it), they stay where they are.
  Otherwise the template is laid out afresh in the protected room (the
  data segment where the image has none), as a full link lays it out: the `.tdata*` sections of every object in the link's
  order, then the `.tbss*` ones from their strictest alignment on. The
  order is that of the objects' local symbols in the full link's symbol
  table. Every object that has thread-local data or names a thread-local
  global is laid out again with it, `PT_TLS` and the two sections' headers
  point to the new template, and the symbols and debug locations follow.
  This links in full when more than 32 objects have thread-local data
  (they are laid out whole, which then costs more than the link), when the
  last thread-local goes or the image has none yet, when the link sorts or
  shuffles sections, and for thread-local data in sections of other names.
* A GNU link reads a thread-local that the image exports through a slot
  the loader fills (`R_X86_64_TPOFF64` against the symbol), and a patch
  does too; a template laid out afresh drops the slots nothing reads.
* An unchanged object that is laid out again (for moved data, or a new
  template) keeps what the full link decided for it: a COMDAT group stays
  with the object whose copy the image has, a group the link dropped is
  dropped again, and a section whose place is its meaning (an initializer
  array entry) is written where it is.
* A definition the image has from a changed object, which is weak there now
  and not shown weak by the image (a strong one that turned weak, or one
  the image holds as a local), may lose to another weak one earlier in the
  link. A name an edit newly reaches binds to the strong definition among
  the unchanged objects', or the first weak one.
* A link may write a global definition as a plain local: a name its
  version script makes local, or a hidden one where a GNU link exports
  dynamically (LLD's keeps its visibility, which marks it). The symbol
  table does not tell such a definition from a `static` of the same name.
  The link's records do: the state names what each placed object defines
  and where, and the cache keeps for every object the hash of each global
  name and the symbol table entry each winning definition got. A patch
  asks them for the names its objects mention that the table lacks, and
  takes the answer where the image has a local of that name at that
  address. So a call to another object's local-made function binds to it,
  and a COMDAT copy of one loses to it as in a full link.
* What the image shows of such a definition is less than the link knew.
  Its strength is recorded instead (the cache and the state mark a weak
  definition): a pinned definition that turns weak or strong links in
  full, and a new weak definition of a name the image holds local links
  in full unless it is a group's or byte-identical. Its form stays: a
  global the image holds as a local at its pinned address is written local
  again, with the visibility bits the link gave it.
* Where a changed object defines a name the image has only as a local
  that the records do not account for, another object's definition may be
  the link's choice, and the link runs in full.
* The image's GNU properties are merged from every object's note. A
  changed object whose loaded notes hash as they did (the cache and the
  state record the hash) leaves the result what it is. An object new to
  the link takes nothing away: it must have every feature the image has
  (IBT, SHSTK), and need no more than the image says. One whose notes
  changed may have been the input that kept a feature off or the one that
  needed an ISA level, and what its notes were is not recorded: unless it
  has exactly what the image has, the link runs in full.
* A name the image has hidden that a changed object defines default (an
  inline function another object compiles hidden) is what it was: that
  object's view did not hide it. A view of its own that went is told
  from the link's records, as below.
* An object's hidden definition of a name hides it for the whole link,
  even where another object's definition wins. When a changed object no
  longer has that view, the name stays as the image has it only while
  another object still hides it; otherwise the link runs in full. The cache
  records each definition's visibility for this.
* A hidden reference that goes, to a name the image does not hold (it was
  undefined, or its definition was collected), is re-placed when nothing
  names the name any more, by the cache's hashes of every input's names:
  an edit that removes a function's last use. In a link that collects
  unused sections and exports no definition, an input that only defines
  the name in a section of its own does not count: a full link collects
  that section again. While another input, a placed object, a script or a
  shared library names it, the link runs in full.
* A GNU link of a shared library leaves the address of a protected
  export to the loader, in the word or the global offset table slot that
  holds it, though calls and direct reads go to the definition. A patch
  gives an address itself, so a changed object that takes one (a table of
  function pointers, a load through the table) links in full.
* A protected name the image exports is exported at the strictest
  visibility any object gives it. A changed object that no longer mentions
  it, or defines it default, links in full.
* A link that takes shared libraries only as needed (`--as-needed`, which
  some compiler drivers ask of every library) names one in `DT_NEEDED`
  while an object refers strongly to a name it defines, in a section the
  link keeps or not: the reference need not be an import the image has.
  A changed object that drops such a reference is re-placed only while
  the image keeps a strong import that library alone defines; otherwise a
  full link may leave the library out, with the versions its names give
  weak references, and the link runs in full. So does one that adds a
  strong reference to a library the image does not name.
* A link copies a shared library's variable into the image only while some
  object reads it without the GOT. A changed object that named such a
  variable and does not read it so now links in full: it may have held the
  last such read.
* A GNU link marks the image for the GNU ABI (`EI_OSABI`) when a symbol
  needs it, as a unique one does. A patch sets the mark with the first such
  symbol; where the last may have gone, it links in full.

LLD marks a version weak that only weak imports need, and the loader then
tolerates a library without it. A patch that changes the imports marks the
versions again.

What differs is layout: addresses, the order and size of tables, dead code
and data a full link would have collected, and whether an import is bound
through a slot the loader fills at once or on the first call. One mark
differs that nothing but a later patch reads: `.symtab` may show an
unchanged definition hidden after the object whose hidden view of the name
made it so has dropped that view.

## What a patch rewrites

* **Relocations** of the changed objects. On x86-64: absolute, PC-relative,
  PLT and GOT forms. A GOT load of a defined name is relaxed as a full link
  relaxes it. Otherwise it uses the import's existing GOT slot, the slot
  the full link's table has for the address (one the loader relocates as
  it would the symbol's own, or in an image nothing relocates one that
  holds the address), or a slot the patch adds. A debug build of Rust
  loads through 740,000 slots, and its edits add few addresses. Thread-local accesses become local-exec, as an executable's are: the
  general- and local-dynamic sequences lose their `__tls_get_addr` call,
  and initial-exec loads become immediates. An initial-exec access to a shared
  library's variable reads the offset the loader puts in a GOT slot, the
  image's or one the patch adds. A general-dynamic one links in full: a full
  link keeps its `__tls_get_addr` call, and imports that from the loader.
* **Dynamic relocations** of a PIE. `.rela.dyn` is changed in the room the
  full link left after it: the changed objects' old entries are dropped and
  their new ones added. `RELATIVE` entries come first, as `DT_RELACOUNT` requires.
  `DT_RELA`, `DT_RELASZ` and `DT_RELACOUNT` are updated in place. A first patch of an image whose link left no room after the table moves it, and one that renumbers the
  dynamic symbols rewrites it. Any other changes it where it is: a record
  that comes takes the place of one that goes, the relative ones close up
  from their end, and the few that are not relative are written after
  them. The loader takes the records in any order, relative ones first.
* **Packed relative relocations** (`-z pack-relative-relocs`, which some
  distributions pass to every link). `.relr.dyn` says where the loader
  adds the load address with a bit for each word after an address, so
  nothing in it changes where it is: a patch reads the table whole, drops
  the changed objects' old places, adds their new ones and writes it
  again, in the room the link left after it (or, without that room, in
  the read-only segment), and updates `DT_RELR` and `DT_RELRSZ`. The
  value the loader adds to is in the relocated word itself, which the
  patch writes. A relative relocation at an odd address cannot be packed
  and goes to `.rela.dyn`, as in a full link. Android's packings
  (`--pack-dyn-relocs=android`) link in full.
* **Dynamic symbol tables**, when the patch changes what the image exports
  or adds an import.
  `.dynsym`, `.dynstr`, `.gnu.hash` and `.gnu.version` are rebuilt in room
  the first patch leaves for them in the read-only segment (twice their size
  and 64 KiB each), and `DT_SYMTAB`, `DT_STRTAB`, `DT_STRSZ`, `DT_GNU_HASH`
  and `DT_VERSYM` name them there. Imports keep their order, new ones
  follow them, and one a patch takes out closes up. A new import's version is one `.gnu.version_r` requires
  of its library already, or is added to it there: that table then moves
  too, and `DT_VERNEED` and `DT_VERNEEDNUM` with it. The exported
  entries are put in hash-bucket order again, with the bucket count and
  filter size the full link chose, and the dynamic relocations that name one
  (a copy relocation's, say) follow it. `.dynstr` keeps the names it has, which
  version and library records index too, and the new ones are appended. A
  new name gets the base version. With `--gc-sections`, a definition the
  patch exports is kept as a full link keeps it.
* **Unwind data.** The changed objects' old FDEs get an empty range, and
  their new CIEs and FDEs are appended to `.eh_frame` in the room the
  full link left after it. No record a patch does not change is read: the
  search table (`.eh_frame_hdr`),
  which is in the order of the functions, finds the records of the code
  the patch replaces, the new records' entries are merged into it, and it
  is written from the first entry that differs. Where the link left no
  room (its note is gone, or another section is in the way), or its table
  is not one of four-byte entries, the first patch moves `.eh_frame` to
  the read-only segment, with room to grow, adjusts each moved FDE's
  PC-relative fields, rebuilds the table beside it and points
  `PT_GNU_EH_FRAME` there; the image's own records stay where they were,
  as `.bald.eh_frame.orig`. (A large image has most
  of a million records in tens of megabytes; a debug build of the linker
  makes the table both ways and compares them.) An incremental link
  makes the search table whether or not its command line asks for one,
  unless that says `--no-eh-frame-hdr`: GCC's drivers ask only in a
  dynamic link, and a patch has no other place to tell an unwinder of
  the records it adds.
* **Symbol tables.** `.symtab` is rewritten at the end of the file: changed
  objects' symbols are replaced, and pinned names keep their canonical
  address. A function that moved is the exception: `.symtab` names it at
  its body, where a debugger sets its breakpoint and a profiler counts,
  and the jump at its pinned address has no name. `.dynsym` and every
  reference keep the pinned address, which the state records beside the
  body's, so a later patch binds to the same one. `.strtab` keeps the names it has and the changed objects' are
  appended. Where only the section names and the section headers follow
  it in the file, which every patch writes anew elsewhere, it grows where
  it is, past the end the file had: a quarter of its size and 64 KiB are
  kept for it before the patch segments. Otherwise (a `.gdb_index`
  follows it), and when that room runs out, it moves to the end of the
  file with room to grow: 75 MB of a 1 GB debug image, which was 60 ms of
  a first patch's 140.
* **Debug sections.** The changed objects' contributions are appended to
  each debug section they add to, in the room after it, and relocated. A
  section whose room runs out moves to the end of the file, with room to
  grow. The objects' old compile units become empty units, their old
  address-range sets and name sets (`.debug_pubnames` and its kin) become
  empty sets, and their old `.debug_frame` descriptions cover no code, so
  a debugger sees one description of each function. Macro units
  (`.debug_macro`) are appended; the old ones stay, which no unit names. An image without a debug section a changed object adds
  to links in full. Sections a patch adds from an unchanged object get no
  debug information: the object's compile unit, which the image already
  has, does not describe them.
* **Section headers** are rewritten at the end of the file, with entries for
  the patch segments' contents.
* **The build ID** is brought up to date from the chunk digests a full link
  leaves in `<cache>.build-id` (128 bytes per MiB of output): only the chunks
  a patch wrote are digested again, and the room a first patch adds counts as
  the zeros it is. The in-place patch does the same. Without a record that
  finishes to the ID the image carries, the whole file is digested and the
  record made.

## AArch64

An AArch64 image is patched as an x86-64 one is, with the full link's own
relocation arithmetic. What differs:

* **Segments** are laid out on the image's page size (64 KiB by default),
  which a loader with large pages holds them to.
* **Calls and jumps** (`bl`, `b`) reach 128 MiB. One that would not reach
  links in full, where it gets a veneer. So does a moved function whose
  old address is farther than that from the code segment.
* **A moved function** leaves a `b` at its old address; in an image marked
  for branch target identification (BTI), a `bti c` and then the `b`, since
  the address may be called through a pointer. A function too small for
  that moves without one, with the objects that name it. Code that an `adr` names without a relocation follows
  the body, as a jump table's base does; an `adrp` without one, whose page
  no move keeps, links in full, and so does assembly with any such `adr` or
  `bl`.
* **A call to an import** goes through a stub of the patch's that is a
  procedure linkage entry: it leaves the slot's address in `x16`, which a
  slot the loader binds on the first call is resolved by. The image's own
  entries are not reused. A link says in dynamic tags how its entries are
  protected (`DT_AARCH64_BTI_PLT`, `DT_AARCH64_PAC_PLT`), with the first
  of them: a call to an import from a dynamic image that has no procedure
  linkage table links in full, as does any patch of an image whose entries
  authenticate the pointers they load.
* **GOT loads** (`adrp`, `ldr`) keep their load, through the image's slot
  for an import or for the address, or one the patch adds; whether a full link relaxes one
  shows only in layout. One with an addend links in full.
* **Thread-locals.** Local-exec accesses are applied. An initial-exec or
  descriptor (TLSDESC) access to the image's own variable becomes
  local-exec, as a full link writes it (`movz`, `movk`); no slot is the
  loader's to fill, exported or not. An initial-exec access to a shared
  library's variable reads the image's slot or one the patch adds
  (`R_AARCH64_TLS_TPREL64`). A descriptor access to a library's variable,
  and the traditional general- and local-dynamic forms, link in full. The
  thread pointer is the control block's, 16 bytes padded to the
  template's alignment before it, as GNU ld and LLD each place it.
* **Direct references to an import** (`adrp` and `add` in code that is not
  position-independent, a PC-relative word) link in full: a full link
  answers them with a copy of the variable or a canonical procedure linkage
  entry. So does a direct reference to a weak name nothing defines. A call
  to one becomes a `nop`.
* **Errata.** A link asked to fix Cortex-A53 erratum 843419, as GCC's
  driver asks by default, moves an instruction of each affected sequence
  out of line. A patch does not: re-placed code that holds such a sequence
  (an `adrp` in a page's last two words, then a load or store, then another
  through its register) links in full. A link asked to fix erratum 835769
  is not re-placed.
* **Notes.** A changed object whose note is another than it was must have
  the image's `GNU_PROPERTY_AARCH64_FEATURE_1_AND` features (BTI, PAC,
  GCS) exactly: with fewer the image loses one, and with more it may have
  been the last object without one.
* Images with tagged globals (`DT_AARCH64_MEMTAG_*`), symbols of a variant
  procedure call standard, and pointer-authentication relocations link in
  full.
* A static image linked with `--no-eh-frame-hdr` has no unwind search
  table to rebuild and links in full.

## RISC-V

A 64-bit RISC-V image is patched as an x86-64 one is. A full link relaxes
(a `call` becomes a `jal`, an address a `gp`-relative one, and the bytes
saved are deleted); a patch relaxes nothing. The code as the compiler
wrote it is correct wherever it is, so what differs is layout, with the
exceptions below. What else differs:

* **Alignment padding.** Where code asks for an alignment the assembler
  writes as many `nop`s as it can ever take, with an `R_RISCV_ALIGN`
  relocation, and every link, relaxing or not, deletes the ones that prove
  too many. How many stay depends only on where the padding is in its
  section, which is placed as the section's own alignment asks. So a
  patch lays such an object out from a copy that is as a link leaves it:
  the padding cut down and written anew, what follows moved up, and the
  section's symbols, relocations and the addends that name places in it
  following. Padding that needs no trimming is checked where it is
  applied. Padding wider than its section's alignment, a relocation
  inside padding that goes, and padding in an object with compact
  relocation tables link in full.
* **Paired relocations.** A low part (`PCREL_LO12`) names the instruction
  of its high part, whose value it takes: a section's high parts are
  computed first. A distance between two labels is one label set or added
  to a field and the other subtracted (`ADD`, `SUB`, `SET`, and their
  ULEB128 forms): frame descriptions give ranges and advances so, and
  exception tables and debug sections their offsets. `.eh_frame` records
  keep every relocation of a field, in order.
* **A moved function** leaves at its old address a `jal` to its body,
  which changes no register; farther than one megabyte, `auipc t3` and
  `jalr`, as a procedure linkage entry jumps. Only code compiled with the
  function may expect it to leave `t3` alone, so the moved function's own
  object calls and jumps to the body itself; everything else, and every
  pointer, keeps the old address. A function with less than eight bytes
  of room links in full.
* **A call to an import** goes through the image's own procedure linkage
  entry where it has one (its slot is bound on the first call, by where
  the entry is in the table, so no stub may jump through it), and
  otherwise through a stub of the patch's that jumps through a slot the
  loader fills at once. RISC-V has no relocation type of its own for a
  GOT slot (`R_RISCV_64` fills one): an image's slot is one in `.got`.
  A GNU link of an executable that is not position-independent makes
  each imported function's entry its address for the whole program, and
  says where in the import's dynamic symbol: there a call to an import
  the image has no entry for links in full.
* **Thread-locals.** The thread pointer is the template's start.
  Local-exec accesses are applied. No link relaxes an initial-exec access:
  the image's own variable has a slot too, which holds its offset, and a
  shared library's one the loader fills (`R_RISCV_TLS_TPREL64`). The
  general-dynamic form and descriptors link in full, and with them
  position-independent code (`-fPIC`) that has thread-local data.
* **Direct references to an import** (an `auipc` or `lui` pair that is not
  a GOT load, a branch or `jal`) link in full, as do a PC-relative
  reference to a weak name nothing defines and `PLT32`, `GOT32_PCREL`
  and compressed `lui` relocations.
* **Sizes of exported functions.** A function's size is its code's, and a
  link's relaxation shortens code by what its own layout decides. A patch
  relaxes nothing, so a function it lays out is a few bytes longer than a
  full link would leave it, and the size the image's dynamic symbol table
  gives it is the longer one, which is true of the code that is there.
  That size is layout, as the function's address is: the loader does not
  read it, and it is not held to a full link's.
* **Exports that follow the GOT.** GNU ld's RISC-V links export, from an
  executable the loader binds, every definition that live code loads
  through the GOT: `main`, a function whose address another object
  takes, a variable position-independent code reads. bald as `ld` does
  too (as `ld.lld` it does not). So what the image exports follows what
  its objects load: a load of a definition the image does not export
  links in full, and so does a patch after which an export may stand for
  nothing. An export stands while a changed object loads it, or no
  changed object named it before, or a shared library uses it, or an
  unchanged object loads it from a section the image has: the unchanged
  objects that name it are read to tell. A new definition is exported
  only so.
* **Attributes and flags.** A link merges `.riscv.attributes` from every
  object. Where each changed object's alone give the image's, they are
  the image's still; otherwise those of every object the link has are
  merged as the link merges them, and must be the image's. A changed
  object's header flags (compressed code, the floating-point calling
  convention) must be the image's.
* **Unchanged objects laid out again** (for moved data, or a new
  thread-local template) are laid out as the compiler wrote them, which
  the image has relaxed: a function that no longer fits moves, with a
  jump. Where the image has such an object's section as its link relaxed
  it and the patch would only add to the object, or write a section
  whose place is its meaning where it is, the link runs in full.
* Images marked for landing pads or a shadow stack
  (`GNU_PROPERTY_RISCV_FEATURE_1_AND`), symbols of a variant calling
  convention, and indirect functions link in full.
* The bounds a RISC-V link defines (`__DATA_BEGIN__`, `__SDATA_BEGIN__`,
  `__BSS_END__`) are treated as `_edata` and `_end` are.

## What a patch reads

A patch reads the image's symbol table and the changed objects. It reads the
unchanged inputs' symbol tables only to answer a question about them: whether
anything still uses a name that goes, what provides a name that comes, and,
whether any object uses one of the image's bound symbols (`_end`, `_edata`
and the like), whose values a patch does not move. The first patch answers
that from the hashes the cache keeps of every input's global names, and reads
the inputs only if one matches or the image exports a bound symbol; the state
remembers the answer, and later patches check only the objects they change.

Every such question is about a few names, and the cache's hashes say which
inputs name them at all, as a definition or a use. A name that goes which
none names is used by nothing, and no input is read. Otherwise the patch
reads the inputs that name one of them, the archives (whose unselected
members the cache has no record of) and the objects earlier patches placed
(whose records are of what they were), and no others: of a large link's
17,000 objects, a handful. Only a question about all of them (which
archive members a full link would select, which objects have thread-local
data) reads every input's table.

The state a patch leaves (`<cache>.elf-replace`) names the re-placed objects'
current placements and the moved tables' locations. It names its cache
generation and the output identity it describes.

A build rewrites archives whose members did not change: cargo rewrites
every library that depends on the one edited. A patch tells a rebuilt
archive's unchanged members by their hashes. The state has them after the
first patch; for the first, a full `--incremental` link notes what each
member it read hashes to (`<cache>.member-hashes`, scoped to the cache's
generation and the output's identity), after the output is published where
the link forks and only for up to 64 MiB of members where it does not.
Without the note the first patch proves each member against the image
(560 ms of a Rust program's 1.6 s first patch; 110 ms with it).

## Binaries cargo stops building

cargo names a binary `<name>-<hash>`, and the hash changes with the
crate's dependencies and features. The next build then links another file
with a cold cache and never returns to the old one, whose cache and kept
copy of the output stay: 4 GB each for a 3.4 GB debug binary. After a
rustc-driven link whose cache is beside its output, the caches (and their
side files) of the same name with other hashes are removed, except the
three written last and any written within the hour: a crate's test binary
and benchmark are linked in turn with it. The old binaries are cargo's and
stay.

## Edits too large to patch

Some builds are never patched: one that compiles a directory at a time
into a single object rebuilds tens of megabytes for a line, and one whose
objects all sit in archives must have each archive read to learn what
changed. An archive member of another size than it was has changed, which
the archive's headers say, so an edit past the limit below is told before
the archive is read. And refusals that keep coming are spaced out: after
three in a row that each cost the link 50 ms or more, the next four links
are not tried, then eight, and twice as many each time to 64, until a
patch is made again
(`<cache>.elf-refused` keeps the count). A patch that took 50 ms longer
than the link in full last did counts as a refusal, and an attempt of
200 ms or more that took twice the link's time, patched or refused,
counts as three. `BALD_REPLACE_SPACING=0` turns the spacing off, for
whatever compares one link with another and must not depend on how long
an earlier one took.

A patch is worth making while the edit is small beside the program. Laying
a megabyte of a C or C++ debug build's objects out again takes some thirty
times as long as a full link takes to write a megabyte of the image over
its last output, so an edit that rebuilds more than a forty-eighth of the
image's size in objects (and more than 1 MiB) links in full. A megabyte of
rustc's objects is code and symbols in thousands of sections and takes
twice as long again to lay out, and a full link of them writes over the
copy kept of the output rustc deleted: of those the limit is a
sixty-fourth. Each object costs a patch some 5 ms however small it is, in
which a full link writes 12 MiB of image: an edit that changes more
objects than the image has twelves of MiB links in full too (64 are
always tried, and more than 2,048 never). A debug
build of a Rust program whose generic library changes is the common case:
one line rebuilds most of the program's code. So is a C++ program whose
edited template twenty objects instantiate: an 80 MB image links in 60 ms,
and laying 14 MiB of its objects out again took 320.

Such an edit is told before its objects are read. The relink's first look
at the inputs knows which files changed size, and a loose object that
did has changed: when those alone are over the limit, nothing is hashed.
Objects rebuilt at their old size are taken one by one, and the look
stops at the limit. Those among them that are what they were (a header's
edit rebuilds hundreds so) are found first, thirty-two at a time, each
hashed in pieces through storage its thread keeps: 417 such objects of
1.4 GB took 200 ms of a 250 ms relink read one by one, and take 32.
A C++ project whose every source is compiled for
twenty targets rebuilt 1.4 GB for most edits: the attempt cost its 0.35 s
links another 0.3 s, and costs them nothing now.

The full link after a declined patch of an output restored from its
retained copy writes a fresh file and leaves its padding unallocated. It
allocates what its sections and tables store in one call each first: left
to the first store to each page, the allocation waits on the file's lock
from every thread (2.2 seconds of writing for a 3.4 GB image, 1.4 with the
blocks allocated).

Where many objects are laid out again, what one keeps for another's use is
worked out once per object asked for more, not once per round for all of
them, and the places the layout has taken are looked up in an ordered map:
with 340 objects the plan took 13.6 seconds before and takes 3.2 now.
