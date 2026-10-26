# Mach-O incremental relinking

`--incremental` on a Mach-O link lays the image out with room to grow,
and records the link's state beside the relink cache. A later link whose
inputs changed then re-places only the changed objects' atoms in that
room, re-relocates only them, and regenerates the image's global tables.
The localized patch limits work to changed objects and regenerated tables.

Both arm64 and x86-64 use this path, including newly needed stub/GOT entries,
archive edits and moved functions. Import lookup, relocation and jump encoding
follow the image's architecture. A moved function normally leaves a jump at its public address.
When an assembler-resolved x86 RIP-relative address, a local call PC capture,
or a nonzero symbol displacement needs the physical body instead, the patch pulls in the source
objects that refer to the moved names and re-relocates those consumers. The public
names then follow their bodies. The conservative scan never rewrites bytes on the
assumption that they are instructions, and arbitrary address addends are preserved
by the assembler's own output. GOT cells, entry commands and synthetic initializer
offsets are retargeted by exact symbol identity; aliases may separate.

Dependencies expand monotonically without an arbitrary round cap. Each expansion
is checked against the existing patch cost policy; an expensive closure can still
intentionally link in full. Independent weak/flat coalescing restrictions apply.
Active thunks remain the public symbol/export addresses, while unwind, debug and
function-start metadata describe physical code. Retiring a thunk replaces all
recorded source consumers and clears its state flag.

Patch snapshots also name their full-link cache generation. Identical image
bytes and UUIDs cannot certify a snapshot recorded under an earlier folding
policy or source plan; null links and successful patches retain the generation.
Snapshots bind direct inputs by position as well as name. When a name-free null
link retargets the primary manifest, the next patch recovers the current names
from those positions. Swapping identical archives therefore preserves which
archive supplied each member, without adding snapshot writes to null links.

Without `--incremental`, a relink can still patch edits that keep every
section's size, symbols and relocations (see `bald-macho-patch`): those
copy new bytes in place and are byte-identical to a full link.

For ordinary links, a bounded preflight can refuse a resized archive before
hashing its contents when a selected member's known structure changed. It is
limited to small snapshots and a few large members. Unselected members, unknown
geometry, and member transformations retain the authoritative normal proof;
this preflight never accepts a patch or vetoes incremental growth.

Large byte-only edits with `--incremental` first try the same read-only proof.
When names, section shapes, symbols, relocation windows and loading metadata
remain unchanged, only affected output pages and signature hashes are written.
The incremental state retains every layout table and receives the new image UUID
and checksum; output retention follows the patched image. Whole plain pages can
borrow inspected input storage until publication. A final input-identity check
discards the staged patch if those inputs moved; recently changed inputs on
coarse timestamp clocks keep owned page copies. This avoids charging
a one-byte edit for replacing an entire large object. A failed proof continues
to the general incremental placer before anything is written.

General placement invalidates the snapshot's plain-byte atom coordinates,
including coordinates of unchanged dependency objects it may move. Those
coordinates become available again after a full link. New and moved atoms can
land in reserved space, so a general incremental patch matches a full link in
behaviour while its bytes can differ.

When either localized patch declines, [structural replanning](incremental-replans.md)
checks the current layout and metadata while reusing proven atom relocation
results, including owned range-thunk side writes. This also handles partial outputs, geometry-changing maps and implicit
assembler-resolved addresses. The patch refusals described below now proceed to
that strategy before a cold/full link.

## The rule that keeps it local

Objects that did not change are never touched. Every symbol they
reference must therefore keep its address. So:

* An atom that defines an external symbol (global or private extern),
  and that was live before, is **pinned**: it keeps its address and may
  only grow into its own slot.
* Every other atom of a changed object (local functions, anonymous
  constants, exception tables) may move anywhere: only its own object
  refers to it, and that object is re-relocated in full.
* A changed object's new external names must not be names an unchanged
  object referenced (they would rebind it); names it stops defining must
  not be referenced from outside it.

Anything a patch cannot prove falls back to a full link, which lays out
fresh room.

## Full link (`--incremental`)

* Every symbol starts an atom, as under `-dead_strip`, so that one
  growing function or vtable moves alone.
* Code atoms get slots: `incremental_slot_of(size)` (the ELF ladder,
  ~1.5x + 48 bytes), the slack filled with trapping instructions. Data
  atoms of 4 KiB or more in sections a patch may write get an eighth more.
  Reserves fit at least the section's largest atom, plus an eighth.
* The output is cloned beside the relink cache (`<cache>.output`, a
  `clonefile` copy sharing its blocks). rustc deletes its output before
  every link; when the next link finds it gone, and the copy has the
  size and timestamp the cache recorded, the copy is put back and
  patched.
* Each output section a patch may write to gets a tail reserve for moved
  and new atoms. Runtime-iterated sections (init/term pointers, Objective-C
  lists, Swift records, interposing, thread variables, literal pools) get
  none: a change there links in full.
* `__unwind_info` is reserved for more entries than it holds.
* An arm64 image that needs branch-range thunk islands (one whose code
  may span more than 128 MiB) records no state, nor does a same-size
  patch snapshot: the islands sit between atoms where a patch would place
  or grow code, so every relink of such an image is a full link.
* `__stubs` and `__got` always exist and keep a quarter of their entries
  (at least 64) free, named `INDIRECT_SYMBOL_LOCAL` in the indirect table.
* LINKEDIT uses dyld's standard table order for both classic and chained
  fixups: fixups, exports, function starts, data-in-code, symbols, indirect
  symbols, strings, then the signature. Patches append new names to the
  retained strings and rebuild the tables in that order. The overlay writes
  and rehashes only changed pages. Growing tables can move the tables that
  follow them; rebuilding and comparing LINKEDIT can cost more CPU than
  the former padded, strings-first layout, which dyld rejects.
* The fork child records the state a patch needs (below).
* Incremental layouts have no branch islands. When the room would spread
  arm64 code past a branch's reach (an estimate past 120 MiB), or the
  image past the size the writer takes, the link is laid out as a plain
  one, records no state, and later links run in full.

## State recorded

By name bytes, since name IDs are per link:

* every live global's address and flags; names imported from dylibs;
  each defined global's flag "referenced by an object other than its
  definer";
* import slots: stub, GOT, TLV, local-GOT and objc-stub addresses by name,
  import ordinals, weak imports, personalities;
* dylib ordinals made optional automatically, distinguished from explicit
  weak-library options, so new strong imports can require them;
* per output section: address, file offset, size, reserve cursor and end;
* per object: its atoms (key, address, slot, pinned), its runs in the
  symbol table's three bands (debug map, locals, externals), its function
  starts, data-in-code entries and unwind entries; the weak names it holds
  a copy of, winning or not, and whether its copy is hidden (per global,
  how many objects hold a copy and how many a visible one);
* per object, a digest of common declarations that actually allocate storage.
  Changes to those declarations or retirement of their archive members require
  allocation to be replanned. Declarations suppressed by source definitions do
  not constrain patches.

## Patch

1. The shared relink proof (`foreign_relink`) names the changed inputs.
2. Parse and split the changed objects; resolve their names against the
   recorded globals and import slots. A name found in neither is looked
   up in the image's dylibs, as the full link orders them: the first that
   exports it as its own, else the first that re-exports it, with any strong
   provider preferred over a weak one. Flat-namespace imports keep their
   dynamic-lookup ordinal. Strong declarations in any changed object win
   over weak declarations; explicit weak-library options still weaken
   new imports. Automatically optional loads become required when a new
   strong import needs them. A previously unused normal library can become
   optional on its first weak use; the next state records that decision so
   later strong imports can require it again. New weak imports also obey
   `-no_weak_imports`. A new weak definition replacing an old import links
   in full so unchanged callers stop using the imported binding. A name from
   a public library a dylib re-exports, which the image does not load,
   falls back: a full link gives that library a load command. A call or
   GOT load to an import without the entry it needs takes one from the
   table's reserve, and the stub is written there. New thread-local or
   Objective-C stub imports, new personalities, archive selection changes
   and new output sections fall back, as does an edit that leaves an
   import no object uses (a full link drops it, and a patch would keep its
   binds and undefined symbol); the state counts each import's users for
   that. Losing an old reference to a linked archive member, or a member
   dropping a recorded definition, replans selection too. This is conservative
   even if another reference remains: archive cycles cannot prove that the
   member is still reachable from a loose input or command-line root.
3. Liveness within the changed objects uses the full link's current root
   and dependency rules, including new exports, `no_dead_strip` annotations,
   unwind dependencies and `live_support` sections. Previously live atoms
   and names retained consumers require remain roots too. A required name
   (`-init`, `-u`, an alias target or the entry) disappearing links in full,
   so the full linker resolves it again or reports the missing definition.
   A new definition changing which entry candidate wins also links in full.
   A reference to an atom the image does not hold falls back.
4. Place each atom in its old slot if it fits, else at its section's
   reserve cursor. An atom's old slot is the one where a name it defines
   was, even in another changed object when the compiler moved the name
   between codegen units; else the one with its key. Keys are the first
   symbol at the atom's start, skipping assembler temporaries (`ltmp3`),
   else the section and contents. An atom with no old self takes the
   smallest free old slot of its own object it fits, unless what was
   there was pinned (it defined an external name, a GOT-loaded name or a
   shared literal), and only then reserve. A literal (C string or
   fixed-size constant) reuses its slot only unchanged, and otherwise shares
   an identical literal the image already holds before taking new room.
   Thread-local values and descriptors have small reserves of their own
   (an image with only zero-filled thread-locals keeps an empty
   `__thread_data` for a first initialised one): a
   reference to a new thread variable is relaxed to address its descriptor
   directly, as ld64 does, since a patch adds no `__thread_ptrs` slots.
   A function that unchanged code reaches but that no longer fits moves,
   and its old address becomes a 12-byte thunk (`b`, or `adrp`/`add`/`br
   x16`) to it. That address stays the function's: other objects and the
   changed objects' own address-taking references use it, and only direct
   calls from its own object go straight to the moved code. Data that would
   move still falls back.
   Assembler-resolved PC captures must agree with the function's physical
   address: x86 RIP-relative `lea`, local calls (whether the return PC is read
   by `pop` or a stack load, including calls over inline data), and ARM64
   `adr`, `adrp` and local `bl` bring retained consumers into the patch
   instead of using an entry thunk. Executable status follows the merged
   output section, whose instruction flags may come from another input.
   Only section definitions use `N_WEAK_DEF`; an absolute symbol remains
   strong even if its descriptor contains that bit. Weakness belongs to the
   selected symbol's name, independently of other names at the same address.
   Weak definitions resolve as in the full link: the first strong copy,
   else the first weak one, in link order. When a changed object's copy
   won and another changed object's copy would now win, or a strong
   definition turns weak or goes, the patch falls back if an unchanged
   object holds a copy (which may lie between them in link order); with
   none, the first changed copy wins, as when an archive loses the member
   whose definition overrode the others. A changed object's copy that
   lost is not placed, and its object's references reach the winner, as
   an unchanged object's losing copy's do: such a name keeps its address.
   A weak name is local unless some copy, winning or not, is visible; a
   changed object's winning copy follows that, and an edit that would flip
   an unchanged winner's visibility links in full.
   Exported weak names keep their address (another image may have
   coalesced with them); only images whose own references to weak names
   go through dyld (`MH_BINDS_TO_WEAK`) link in full.
5. Copy each placed atom's input bytes, apply its relocations with a
   relocation context built from the recorded state, run its optimization
   hints. Freed code is zeroed (`udf`, a trap) before the new atoms and
   thunks are written, but for an atom another object's identical code was
   folded into (ICF), whose bytes still serve that object. Freed plain data
   in sections whose atoms move is zeroed likewise, so an atom rewritten
   smaller leaves zeros past its end, as the full link's room does.
   The image's own tables also name addresses: its entry point (`LC_MAIN`)
   and `-init` function hold their names' addresses as unchanged objects'
   references do, so such a function that moves leaves a thunk too.
   A changed atom must retain its output section's type. A type change
   links in full: zero-fill versus file-backed data and initializer-pointer
   sections have different loader semantics even under the same name.
   New local GOT and local/imported TLV pointer cells use existing reserves.
   Local identities include their source object, so equal local names in different
   objects remain distinct. A changed object can reuse its own cells because all
   its local references are relocated together; unchanged owners retain compact
   encoded ownership runs.
   New `_objc_msgSend$selector` references allocate actual selector strings,
   runtime selector cells and architecture-specific stubs. Selector cells grow
   backward into unused `__data` reserve, preserving existing runtime-array
   addresses and alignment. An inactive section becomes real `__objc_imageinfo`
   only when Objective-C metadata first appears. Numeric selector dependencies use compact address runs; metadata fits in
   unused fields of existing synthetic-import rows. Unrelated edits avoid
   rebuilding selector-name ledgers or writing a second metadata table. Last-use retirement remains with weak/import transitions.
6. Fixups support ordinary and authenticated ARM64e pointers, mixed auth schemes,
   all three chained import-record formats, wide ordinals and out-of-line addends.
   Adding a segment's first fixup or a later page grows its start directory only
   through actual pointers, independently of its zerofill size. Existing multiple
   chain starts are decoded; touched pages are flattened to one valid chain.
   Re-encode the chained-fixup chain of every page that held or
   now holds a changed object's pointer, walking each old chain as the file
   holds it (new atoms may already cover freed links). A bind to a new import appends
   its import record and name; classic images re-encode the bind stream.
   A changed runtime reference to an exported weak definition or a
   flat-namespace dylib's own export links in full when it needs dyld lookup
   metadata the patch cannot regenerate. Existing compatible GOT lookup
   slots can be reused. Hidden and unexported names stay local; executable
   weak references coalesce only when linked dependencies export that same
   name weakly.
7. Re-encode `__unwind_info` from the recorded entries, the changed
   objects' entries replaced.
8. Rebuild LINKEDIT: the string table grows by the changed objects' new
   names; the symbol table splices unchanged objects' runs with the
   changed objects' regenerated ones, and new imports join the end of the
   undefined symbols, where the new stub and GOT entries' indirect
   entries name them. Fixups, exports, function starts, data-in-code,
   symbols, indirect symbols and strings are laid out in dyld order. The
   export trie is rebuilt when
   the changed objects' exports (their names, `-alias` names of them, and
   where they now are) differ from the entries it holds; a weak export that
   would vanish, or an image's first weak export, links in full. Classic
   images with weak definitions in linked dylibs also link in full when
   exports change, refreshing strong-definition weak-bind notifications.
9. Re-sign: page hashes are reused up to the first changed page; the UUID
   is derived from them as a full link derives it.

## Milestones

1. Incremental layout in full links, and the recorded state.
2. Patching changed objects within slots and reserves, with no new
   imports or external names visible to unchanged objects.
3. New import slots and `__eh_frame` (DWARF unwind) changes.
4. Speed.
