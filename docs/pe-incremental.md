# PE/COFF incremental relinking

`/INCREMENTAL` (or `--incremental`) lays a PE image out with room to grow
and records what a later link needs to change it in place. There are two
patches. The **in-place patch** (`bald-pe-incremental`) rewrites a changed
object's contributions where they are, when its sections, symbols and
relocation targets keep their shape; its output is byte-identical to a
scratch incremental link. The **re-placing patch** described here handles
edits that add, remove or grow sections: it lays the changed objects out
again within the image, the way `docs/macho-incremental.md` describes for
Mach-O. Its output matches a full link in behaviour, not in bytes. A link
tries the re-placing strategy first, then the legacy in-place strategy, then a
[structural replan](incremental-replans.md) that reuses proven relocation results.
The patch refusals described below decline a localized strategy; structural
replanning can regenerate current maps and PDBs. The re-placing strategy
supports PE32 i386 and PE32+ x64/ARM64 images. Missing
side outputs can also be restored from their sealed generation.

## The rule that keeps it local

Objects that did not change are never touched, so every symbol they may
reference keeps its address:

* A changed object's external definitions that existed before and that
  something else uses (another object refers to them, or they are the
  entry point, an export or an alias) are **pinned**. A pinned function
  that no longer fits where it was moves, and its old address becomes a
  jump to it (`jmp rel32`, or `b` on ARM64); references to its entry keep
  using the old address, so function identity holds.
  A function in a contribution addressed relative to a canonical entry
  links in full if it would move: its jump cannot preserve interior addresses.
  The same applies to assembler-resolved self addresses: x86 RIP-relative
  `lea`, local calls whose return PC can be read by `pop` or a stack load
  (including calls over inline data), and ARM64 `adr`, `adrp` or local `bl`.
  These are checked only when a pinned function would need a
  jump, including when an edit introduces a capture after an earlier move.
  A changed object introducing a displaced code reference also links in
  full unless that target was recorded already. PE32 can also prove a new
  displaced call when its target still occupies its canonical body, in an
  unchanged contribution or another contribution of the same patch;
  this covers references added after a function moved. Own references to
  canonical function addresses and retained COMDATs are covered too. Private
  code-label references in rewritten contributions still follow their bodies;
  their new addresses, and private-data dependency flags for their objects,
  are recorded for a later patch that retains a COMDAT. Retaining a COMDAT with private contribution
  dependencies requires a full link.
  Pinned data that would move links in full, unless it moves to another
  object of the same patch and fits the slot the object that gave it up
  left, where it keeps its address. A definition nothing else uses, or
  only objects the same patch lays out again (the full link records which
  objects refer to each name, up to sixteen or all of an archive
  member's; a COMDAT definition counts,
  since its object may use another's copy), may move like a static one,
  or go away. A name a patch added has only patched objects using it,
  which each patch records.
* Everything else of a changed object (static functions, string
  literals, unwind data, new COMDATs nobody else defines) may move
  anywhere: only its own object refers to it, and that object is
  relocated in full.
* A changed object may define new external names nobody else defines or
  references. It may not stop defining a name something else uses, and a
  COMDAT another object now provides is that object's, not placed again.
  A COMDAT that may have no duplicates (every function section is one)
  is a plain definition under another name: only one that may be shared
  keeps its old copy when its object stops providing it, standing for
  the copy another object still provides (with none, a full link would
  find the name undefined, so the patch links in full), and a plain
  definition that becomes a COMDAT stays its object's. Changed rejected
  COMDAT names or selection policies require full selection again, including
  archive extraction and duplicate diagnostics. Body edits and independent
  new COMDATs keep using re-placing patches.
* An archive member stays in the image after an edit leaves it
  unreferenced, which is harmless for code and data nothing reaches. But
  a full link would no longer pull it in, nor follow its directives
  (exports) or run its initializers and TLS callbacks: a patch after
  which a name only the patch's objects referred to is a member's links
  in full when any member has such contents, and so does one after which
  nothing refers to a member that exports what it defines (the full link
  records such members' other users, since exports make names roots).
  An object a patch laid out counts by what it refers to now, so the
  member's last references may go in separate patches. Likewise a patch
  after which nothing refers to an import links in full: a fresh link
  would not import it (the full link records every user of an import).
* Changed objects must still match the output machine. An incompatible
  replacement takes the ordinary full-link diagnostic path.
* Absolute definitions, common-symbol sizes and COFF weak-alias fallbacks
  are proved independently of contribution bytes. Changing these bindings
  requires structural replanning so unchanged callers and common storage
  follow current resolution. Unchanged bindings still permit body patches
  and function growth.
* Contribution permissions and content flags are retained by output section.
  A replacement proves that the existing image headers still describe the
  current contributions. A changed per-object summary triggers a combined
  check; another surviving contribution may still supply the same flags.
  Ordinary body edits do not scan the other objects' summaries. An output
  with no remaining input contributions may keep its retired storage.
* Sections whose place in their output section is their meaning
  (`.CRT$*` initializer tables, `.rtc$*`, `.tls$*`, GNU-style `.ctors`,
  `.dtors`, `.init_array` and `.fini_array` lists, and any data section
  of a `$` group the full link placed under two or more names, such as a
  table's `$a` marker, `$m` entries and `$z` marker) never move: an edit
  that would move one links in full. A new C++ initializer takes one of
  the 32 null entries a full link leaves in `.CRT$XCV`, which sorts after
  the initializers and before the table's end; the CRT skips null ones.

## Full link (`/INCREMENTAL`)

* Hot objects get growth slots: loose inputs, and archive members a
  recent patch found changed (`<cache>.pe-hot`). A link of more than
  4,096 loose objects (Chromium's `chrome.dll` has 21,000) treats only
  the recently changed ones as hot: recording every one in detail would
  cost gigabytes of state and a third more image, and a first edit
  rebuilds an object's detail from its runs anyway.
* Incremental links keep sections that default REF would otherwise drop, so
  an edit may call anything a linked member defines. An explicit `/OPT:REF`
  disables `/INCREMENTAL`, with lld-link's warning, and uses ordinary GC/layout.
* `.text`, `.rdata`, `.data`, `.xdata`, `.pdata`, `.bss` and `.idata`
  each get a **tail reserve** after their input contributions, sized from
  the hot objects' contributions to them plus room for other objects'
  contributions to move there whole (a thirty-second of `.text`, an
  eighth of the others, 256 KiB to 16 MiB). A reserve a patch ran out of
  gets twice that room at the next full link, up to sixteen times
  (`<cache>.pe-reserve`). `.pdata`'s reserve lies outside the exception
  directory, which alone bounds the table: the section keeps its full
  size, since the loader rejects gaps between sections. A full link puts
  `.reloc` last, so it can grow. A later patch can materialize a first
  `.data`, `.rdata`, `.xdata` or `.pdata` section using a reserved section
  header, without moving existing sections. First BSS materializes a virtual
  section with no file bytes. If a new output follows a final `.reloc`, that
  table receives a 64 KiB reserve before the new section is placed, preserving
  its address. Subsequent relocation updates, retirement and reactivation
  use that finite extent; filling it reports a capacity fallback. Existing
  file overlays are kept in place.
* The re-placing state (`<cache>.pe-incr`) records:
  * a digest of the image (a hash of its 1 MiB chunks' hashes), which a
    patch checks and brings up to date: a state a full link failed to
    replace is not used. A full link deletes the old state before it
    writes the image, and warns when it cannot write the new one;
  * per output section: RVA, file offset, size, reserve start and end
    including placeholders that a first contribution can materialize;
  * every external definition, absolute and import slot/thunk, by a
    128-bit hash of its name, with a bit saying whether anything but its
    definer uses it;
  * code-address proofs: displaced references to canonical entries, and
    private code addresses a COMDAT may retain, plus objects whose shared
    contributions address private data. Patches record new code addresses
    and refresh private-data flags as contributions are rewritten;
  * per object: a digest of rejected COMDAT names and selection policies,
    and a digest of its fixed bindings and `.drectve` sections. A changed
    object whose directives (exports, aliases) changed links in full;
  * per hot object: its content digest; its sections (key, fixed-position flag, output
    section, offset, length, slot; not `.pdata`, whose records the patch
    sorts again and removes by code range); its pinned definitions (name, RVA,
    whether code); the extent of its old ranges;
  * per other object: its content digest and where its contributions lie,
    as runs no other object's contribution interrupts (runs of sections
    that never move are kept apart);
  * section names a merge sent elsewhere (`.CRT` into `.rdata`);
  * when the CodeView GUID is a hash of the inputs (no PDB, no fixed
    `--build-id`), the import records it mixes: a patch without a PDB
    writes the GUID a full link of its objects would hash, and links in
    full when it would add an import (the hash mixes imports in the order
    a full link meets them);
  * each object's weak aliases of names an archive member still defines
    (pulled in for another name). A changed object's other weak alias of
    a member's name links in full, since a full link pulls no member for
    an aliased name;
  * in lld-link links, each object referring to a local import (`__imp_X`
    of the link's own X), which lld-link warns of (LNK4217): a patch that
    adds such a reference links in full, which prints the warning;
  * in GNU-style links, the names the full link resolved to a weak
    external's default. A patch that strongly references one links in
    full when an archive member defines it, as GNU ld pulls that member
    and binds every reference to its definition;
  * the `$` groups placed under two or more names (above);
  * per archive, its selection digest, its symbol index as (name, member)
    pairs and a digest of its import records and bitcode;
  * every name whose first definer among the archives is an import
    member, with its DLL, name or ordinal and import library: what a full
    link would bind it to, and the library its PDB module names.

  A patch reads at most 1 GiB of state and the in-place patch's
  snapshot at most 128 MiB; a full link writes neither when bigger.

  The name tables and archive indexes come first and patches leave them
  alone: names a patch defines or stops defining, names patched objects
  refer to, and indexes patches change go in small tables after them, and
  a patch rewrites the state from there, in place.

## Small PE32 edits

For images at most 1 MiB, the re-placing strategy first tries a narrow
fixed-layout proof. It freezes symbols, relocation fields, type references
and contribution lengths, and patches only code/data constants and verbatim
C13 lines/checksums. It advances both snapshots and the PDB use-count GUIDs,
so a subsequent growth or type edit still uses the general re-placing patch.
Larger images use re-placing directly to avoid preparing two patch plans.

PE32 states with small auxiliary metadata publish the two snapshots, PDB use
counts and codegen-unit argument identity together in one file. Fixed count
capacities precede the immutable name table; patches update them in place.
Growing past those capacities spills the counts to independently mapped files
and keeps patching. Larger metadata retains the separate-file format.

Plain PE32 objects omit duplicate broad legacy proofs; maps, GNU mode,
weak aliases, selection-sensitive COMDATs, header-owned data, special sections
and non-call REL32 references retain them. Ordinary C13/type records share
the PDB rebuilding engine. Full links reuse input and image digests between
the two states. Edited image digests stream unchanged spans and modified
pages without copying a whole digest chunk, and pages restored to their
original contents produce no writes. Single-chunk hashes run serially;
small metadata passes enter the Rayon pool together rather than repeatedly
handing off from the metadata thread.

COFF symbol and long-section-name overlays follow contribution replacement
on i386, x64 and ARM64. Source symbols keep their contribution ownership,
including duplicate private names and retained COMDATs; import/IAT aliases
follow actual references. New sections gain GNU bounds, and empty outputs
retire unreferenced bounds. Retain/discard policies also apply when the first
matching symbol appears after the initial link. Long strings are rebuilt,
and overlays move after resized or first relocation/output sections without
leaving old copies in the file.

Edits with unchanged symbol records and contribution coordinates retain the
overlay directly. Only the changed objects need this proof; unrelated symbol
records are not parsed. The state records linker-defined exceptions rather
than duplicating every source identity. Images without COFF symbols omit
per-object symbol-shape facts. The re-placing state version is BPEINCRJ;
older states require the existing checked replay or a fresh record. Private
symbols without recorded contribution ownership still require a full link;
those remaining ownership proofs are tracked with directive/export/alias work.

## Patch

Every PE link with a relink cache records the warnings it printed
(`<cache>.pe-warnings`), and a null link or patch prints them again, as
the full link it stands for would (`-w` and `/WX` apply as to a full
link). A patch keeps those that name no changed input, and LNK4217 for a
changed object while it still imports the symbol; any other warning
naming a changed input links in full. Without the record, a relink links
in full.

1. The shared relink proof names the changed inputs (on Windows, an
   input whose size and times read by path match its note is unchanged
   without being opened); changed archives are
   expanded to their changed members as the in-place patch does. A
   rebuilt archive's index may change only in entries naming the members
   being re-placed: a new string literal's COMDAT, say. The first edit of
   a member of an archive with no hot members links in full and records
   the member and the index.
2. Parse each changed object; drop debug, directive and guard metadata
   sections (the PDB and guard steps read them); classify COMDATs: one
   this object provided before stays its own, one another object provides
   resolves there, a new one is placed. An object that is not hot (its
   first edit) gets a detail rebuilt from its runs: the name table says
   where each of its external definitions is, so a section with one keeps
   its old place as a slot reaching to the next definition, its
   never-moving sections are laid out again in their runs, and the rest
   of its runs is freed.
3. Place each section in its old slot (same name and COMDAT key, or same
   name and ordinal) if it fits, else at its output section's reserve
   cursor. Pinned functions that moved get thunks in their old slots;
   the remaining old space is filled with traps.
4. Relocate the placed sections with the existing resolver: own symbols
   from the new placement (pinned ones at their old address except from
   `.pdata`/`.xdata`), others from the recorded tables. A name in none of
   them may pull in a recorded archive/import provider. Ordinary moved data
   bindings replay their exact unchanged users. TLS templates and CRT callback
   arrays use indexed contributor proofs: geometry changes reopen only their
   recorded contributors, sort by subsection and input order, and replay the
   exact unchanged consumers of moved bindings. Body-only edits retain their
   existing layout. First templates, new callback arrays, initialized/zero-fill
   transitions, archive members, and associative COMDAT contributions use this
   path too. Callback storage is reused across repeated growth and shrink.
   File backing can grow within the existing virtual extent; exhausted owned
   space takes the capacity fallback. External rooted bindings still require
   their separate root semantics to be proved.
   A name whose first definer, in link order, is an archive member the
   image lacks pulls that member in as a new object, placed in the
   reserves, and what it needs in turn; so does a name a changed object
   gave up that something else uses (rustc moves functions between
   codegen units), which keeps its old address as a jump to its new
   place. Members pulled in get PDB modules of their own (see 7).
   A name whose first definer is an import member binds as a full link
   would bind it: the patch writes a new import directory into `.idata`'s
   reserve (the image's descriptors, then one per DLL of the new imports
   with its own lookup and address tables) and gives each code reference
   a `jmp` through its address slot in `.text`'s reserve.
   For LLD personalities, extending existing DLL groups and introducing the
   first single DLL retain this patch path. Adding a distinct DLL otherwise
   takes a fresh link: the recorded state has no authenticated discovery rank
   proving where that DLL belongs relative to existing descriptors. Unchanged
   inputs still reuse the image, and native updates within existing DLLs keep
   their placement proofs.
5. `.pdata`: drop the records in the changed objects' old code ranges,
   add theirs, sort, and set the exception directory's size.
   Canonical Guard CF, IAT, longjmp, EH-continuation and SafeSEH tables
   track exact per-owner target multiplicities independently of custom
   load-config pointers. A changed generated binding replays its exact
   unchanged consumers; sparse contributor proofs preserve shared targets
   and retire only the last user. Growing tables use owned `.rdata` reserve.
   Input definitions are restored when a generated table becomes empty.
   Custom load-config tables are sorted after relocation as complete rows,
   retaining their per-target metadata when private functions move. Generated
   tables bypass this scan, and already ordered custom tables need no writes.
   External rooted binding transitions retain their explicit safe decline.
6. `.reloc`: rebuild from the image's own blocks less the changed
   objects' old ranges, plus their new sites; the section and
   `SizeOfImage` grow as needed.
7. PDB: objects keep their modules in object order, less the leading
   objects of the command line's directives and `--defsym`, which a full
   link gives none (see [Compatibility](compatibility.md#pdb)); a patch
   that would change one links in full. An added object gets a DBI module
   record after the others and a new module stream, its source files in the DBI file information and
   any new strings in `/names`. Names the patch defines anew get public
   symbols, replacing any of the same name; names the changed objects
   stopped defining lose theirs. Then, as for every module:
   rebuild the changed modules' streams from their new layout and
   replace their section contributions in the DBI stream. Procedure
   references that no longer match one-for-one are dropped from the
   globals hash, which is edited by bucket, and new ones appended to the
   global record stream, so no public record moves. File-scope S_UDT and
   S_CONSTANT references reuse identical records or append new ones, and
   changed global data records are retired and appended like procedure
   references. A changed type graph is appended to TPI/IPI, deduplicated
   only against the records its previous graph used, so no type index
   moves and no other module's type proof changes. Beside the state, the
   full link keeps use counts (`<cache>.pe-incr.types` and
   `.pe-incr.globals`, for the PDB GUID they hold for): per TPI record,
   how many entries of the modules' type maps name it, and per file-scope
   S_UDT/S_CONSTANT global record, how many entries of the modules'
   global-reference lists name it. A re-placing patch takes each edited
   module's old map and list out of the counts and puts its new ones in.
   A record no module uses any more is retired, so a lookup by name finds
   only what a fresh PDB would: each full struct, class, union,
   interface or enum definition among the TPI records becomes, in place,
   a forward reference without fields, rehashed in the TPI hash stream,
   and the global records leave the globals hash. This covers a header
   type several edited objects shared, a constant's old value, and a type
   nothing uses any more. The work is in proportion to the edited
   modules' graphs and lists, and the patch writes back only the counts
   it changed and those of records it appended. Counts that do not match
   the PDB (a link before them, or an in-place patch since) make the
   re-placing patch link in full. Every incremental link with a PDB keeps
   counts, also one that records no module's type map (an object not
   recorded in detail, or any link with precompiled types, LF_PRECOMP).
   Two kinds of count are conservative: one of 65,535 or more stays, and
   a module the state records no type map for keeps its old graph counted
   on its first edit (the patch records its new map), so neither is
   retired until a full link. The
   type streams' hash streams keep a block offset at every 8 KiB of records, which
   index the existing records in parallel. Streams that grow
   take new pages at the end of the MSF file, under a new directory,
   rather than a repack. The image and PDB move to a new GUID together.

   The records lld-link writes for the linker itself follow the image
   too. A full link gives each import thunk an `S_THUNK32` in its DLL's
   `Import:<dll>` module (after a stream-less `<dll>` one, both naming the
   import library), each linker-made chunk a `* Linker *` contribution
   (thunks and delay-load code, and, read back from the image, the import
   and delay-import tables entry by entry, the export table, the base
   relocation blocks, the debug directory and its data and the load
   configuration's guard tables), and each output section an `S_COFFGROUP`
   per name and characteristics of its input sections (and the import
   table's `.idata$2` to `.idata$7`). A re-placing patch reads again the
   tables whose directory entry or bytes it changed (a new import
   directory, the rebuilt `.reloc`, a guard table that moved), before and
   after, and replaces the contributions of the pieces that changed; each
   jump it binds gets its thunk record and contribution, in its DLL's
   module or a new pair of modules after the others; the groups grow to
   the placed sections and new tables, and a name and characteristics no
   group has get one. A group no section uses any more stays until a full
   link, as a thunk no code calls and its DLL's modules do. That is
   deliberate: a re-placing patch frees neither a thunk nor its import
   entries nor an old placement's bytes, so the records still describe
   what the patched image holds, and a fresh link, which has none of
   them, drops them. Removing a module would also renumber every module
   after it (the other import modules, modules a patch added, `* Linker *`)
   in the section contributions and the global records' `S_PROCREF`s, a
   rewrite of the whole global record stream where the patch otherwise
   edits by bucket and appends; the use-count machinery counts and
   retires type and global records, not modules. Its re-placed
   modules' `.pdata` contributions start at their first record's place in
   the sorted table. An in-place patch that resizes a contribution resizes
   the group the contribution ends, as a scratch link computes it, and
   finds the contribution by its offset and old size, since an empty
   section of the module (which has a contribution too) may share the
   offset.

   Each input contribution's data CRC (lld-link's JamCRC of the section's
   raw bytes) follows its bytes. A full incremental link records, per
   patchable section, its CRC and where the DBI stream keeps it (in the
   contribution substream and, for a module's first contribution, in the
   module's record), as bytes from the stream's end, which in-place
   patches never move; the in-place patch that writes a section's bytes
   directly rewrites those four bytes when the CRC changes, checking the
   old value first, and the in-place patch that rebuilds modules sets the
   CRC of each section it rewrote. A re-placing patch's contributions of
   its changed modules carry theirs. The
   delay-load code's publics (`__tailMerge_<dll>`, `__imp___load_<name>`)
   stay as they are: no patch moves that code, and an import a patch would
   newly delay-load links in full.

   The relink fuzzer (`crates/bald/tests/pe/relink_fuzz.rs`) checks this:
   without Wine its programs also call imports, through thunks and
   `__declspec(dllimport)`, from two DLLs and a delay-loaded third, which
   body edits add and remove. After a re-placing patch the PDB must hold a
   fresh link's records, addresses, output section sizes, stream offsets
   and type indices aside: the same modules (by name and object), each
   object module's symbols and contributions, the globals, and every
   public. What a patch may leave behind may stay (publics of definitions
   nothing uses, thunks no code calls and their DLLs' modules, the modules
   of objects that are gone, groups and sections no longer needed, and
   an empty input section's contribution in such a section). Zero-length
   contributions cover no bytes and are ignored on both sides; a newly
   materialized section can introduce one only in the fresh link. The
   linker module's contributions, which describe each image's own
   layout, must name the output sections the fresh link's do.

A link tries the re-placing patch first and the in-place patch second;
whichever commits removes the other's state, since its proofs no longer
hold. `BALD_INTERNAL_TEST_PE_REPLACE=0` keeps patches in place. Neither patch fsyncs:
full links do not either, and the next link proves the outputs by
identity. The output, the PDB and large changed inputs are mapped, not
read, and the image is patched through a page overlay, so a patch writes
what it changes; it reads the whole image once, to check the state's
digest, and hashes again only the chunks it changed.

## Milestones

1. Tail reserves and the recorded state in full links. (Done.)
2. The patch without a PDB, for code and read-only data. (Done: x64,
   without /GUARD:CF; a COMDAT a changed object stops providing keeps its
   old copy in place.)
3. PDB modules, contributions and globals. (Done.)
4. New imports, first edits of objects without growth slots, definitions
   nothing else uses, /GUARD:CF and ARM64. (Done.)
5. New archive members, names moving between objects, and adaptive
   reserves. (Done.)
6. Data whose users all re-place, spare initializer entries, PDB modules
   for added objects, and rustc's codegen units coming and going: a link
   whose arguments differ only in `*.rcgu.o` objects (by a third
   argument hash kept in `<cache>.pe-churn`) patches, a unit that is gone
   is re-placed as an object that defines nothing, and a new one is added
   with its own PDB module. (Done.)
7. Chromium scale: `chrome.dll` (21,000 loose objects, a 7.5 GB PDB)
   patches in 0.9 s (a changed function body) to 1.6 s (a changed type
   graph) against a 12.5 s full link, on a Ryzen 9 9950X. (Done.)
8. lld-link's linker records in patched PDBs: import thunk modules,
   linker-made contributions and `S_COFFGROUP`s, kept as a fresh link
   writes them by both patches, and fuzzed against fresh links with
   imports, delay-load imports and archive members coming and going.
   (Done.)

PE patch proofs carry both the immutable full-record generation and the current
committed-update identity. The latter also changes when image bytes happen to
stay identical, so a stale side state cannot silently restore retired ownership
or dependency edges. The main cache becomes reusable only after its side proofs
and new update identity have been committed.
