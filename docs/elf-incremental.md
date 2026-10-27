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

A relink tries the in-place patch first. When that declines, it tries the
re-placing patch. When both decline, it links in full, which lays out a fresh
image. After a re-placing patch only the re-placing patch applies until the
next full link: the in-place patch's records describe the image as the full
link wrote it.

## Room to grow

An `--incremental` full link leaves four unused `PT_NULL` program headers
(`--spare-program-headers`). The first re-placing patch turns three of them
into `PT_LOAD` segments above the image's highest address:

| Segment | Holds |
| --- | --- |
| code (`R E`) | Re-placed code, and jumps (thunks) for moved functions |
| read-only (`R`) | Constants, exception tables, the moved `.eh_frame`, `.eh_frame_hdr` and `.rela.dyn` |
| writable (`RW`) | Data, `.data.rel.ro`, GOT slots a patch adds |

Each segment has a fixed file and address capacity, gaps included. Its file
space is a hole until written. A patch that would overflow one links in
full. Later patches append to the same segments.

The image's other loaded bytes stay where they are. Unchanged objects are
never touched, so every address they use stays valid.

## The rule that keeps it local

* A changed object's global definitions that the image already had are
  **pinned**: anything may refer to them. A pinned function that still fits
  where it was is written there again. One that no longer fits moves to the
  code segment, and its old address becomes a `jmp rel32` to the new body.
  References, the changed object's own included, keep the old address, so
  function identity holds. Pinned data that would move links in full.
* Everything else the changed object defines may move anywhere: only that
  object refers to it, and it is relocated in full. That covers local
  functions and constants, exception tables, unwind records and debug
  contributions.
* A changed object may define new globals. A global defined elsewhere stays
  with its definer. A COMDAT group another object provides stays that
  object's. A global the changed objects no longer define links in full,
  because something else may still refer to it.
* Every undefined name a changed object uses must already resolve in the
  image: to a global in `.symtab`, to an import in `.dynsym`, or to nothing
  for a weak reference. A name that would need a new archive member or a
  new import links in full.
* With `--gc-sections`, a changed object's live sections are the ones
  reachable from its pinned and new globals' definitions. Unwind records and
  exception tables of live functions are live. A live section that refers to
  a name the image dropped links in full.

## What a patch rewrites

* **Relocations** of the changed objects. x86-64 only: absolute, PC-relative,
  PLT and GOT forms. A GOT load of a defined name is relaxed as a full link
  relaxes it. Otherwise it uses the import's existing GOT slot, or a slot the
  patch adds. TLS relocations link in full.
* **Dynamic relocations** of a PIE. `.rela.dyn` is rewritten in the read-only
  segment: the changed objects' old entries are dropped and their new ones
  added. `RELATIVE` entries come first, as `DT_RELACOUNT` requires.
  `DT_RELA`, `DT_RELASZ` and `DT_RELACOUNT` are updated in place.
* **Unwind data.** `.eh_frame` moves to the read-only segment, with room to
  grow. The changed objects' old FDEs get an empty range, and their new
  CIEs and FDEs are appended. Each moved FDE's PC-relative fields are
  adjusted. `.eh_frame_hdr`'s sorted table is rebuilt beside it, and
  `PT_GNU_EH_FRAME` points to it.
* **Symbol tables.** `.symtab` and `.strtab` are rewritten at the end of the
  file. Changed objects' symbols are replaced, and pinned names keep their
  canonical address.
* **Debug sections** are not re-placed yet: a changed object with debug
  information links in full.
* **Section headers** are rewritten at the end of the file, with entries for
  the patch segments' contents.
* **The build ID** is recomputed over the finished file.

The state a patch leaves (`<cache>.elf-replace`) names the re-placed objects'
current placements and the moved tables' locations. It names its cache
generation and the output identity it describes.
