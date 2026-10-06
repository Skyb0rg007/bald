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
tries the in-place patch first, then this one, then links in full.

## The rule that keeps it local

Objects that did not change are never touched, so every symbol they may
reference keeps its address:

* A changed object's external definitions that existed before are
  **pinned**. A pinned function that no longer fits where it was moves,
  and its old address becomes a 5-byte `jmp` to it; every reference
  except the unwind table's keeps using the old address, so function
  identity holds. Pinned data that would move links in full.
* Everything else of a changed object (static functions, string
  literals, unwind data, new COMDATs nobody else defines) may move
  anywhere: only its own object refers to it, and that object is
  relocated in full.
* A changed object may define new external names nobody else defines or
  references. It may not stop defining a name it defined before, and a
  COMDAT another object now provides is that object's, not placed again.

## Full link (`/INCREMENTAL`)

* Hot objects get growth slots: loose inputs, and archive members a
  recent patch found changed (`<cache>.pe-hot`).
* `.text`, `.rdata`, `.data`, `.xdata`, `.pdata`, `.bss` and `.idata`
  each get a **tail reserve** after their input contributions, sized from the hot objects'
  contributions to them. `.pdata`'s reserve lies outside the exception
  directory, which alone bounds the table: the section keeps its full
  size, since the loader rejects gaps between sections. `.reloc` stays the
  last section, so it can grow.
* The re-placing state (`<cache>.pe-incr`) records:
  * per output section: RVA, file offset, size, reserve start and end;
  * every external definition, absolute and import slot/thunk, by a
    128-bit hash of its name;
  * per hot object: its content digest; its sections (key, output
    section, offset, length, slot); its pinned definitions (name, RVA,
    whether code); the extent of its old ranges;
  * per archive, its selection digest; for an archive holding hot
    members, also its symbol index as (name, member) pairs and a digest
    of its import records and bitcode;
  * every name whose first definer among the archives is an import
    member, with its DLL and name or ordinal: what a full link would bind
    it to.

  The name tables come first and patches leave them alone: names a patch
  defines go in a small table after them, and a patch rewrites the state
  from there, in place.

## Patch

1. The shared relink proof names the changed inputs; changed archives are
   expanded to their changed members as the in-place patch does. A
   rebuilt archive's index may change only in entries naming the members
   being re-placed: a new string literal's COMDAT, say. The first edit of
   a member of an archive with no hot members links in full and records
   the member and the index.
2. Each changed object must be hot. Parse it; drop debug and directive
   sections (the PDB step reads them); classify COMDATs: one this object
   provided before stays its own, one another object provides resolves
   there, a new one is placed.
3. Place each section in its old slot (same name and COMDAT key, or same
   name and ordinal) if it fits, else at its output section's reserve
   cursor. Pinned functions that moved get thunks in their old slots;
   the remaining old space is filled with traps.
4. Relocate the placed sections with the existing resolver: own symbols
   from the new placement (pinned ones at their old address except from
   `.pdata`/`.xdata`), others from the recorded tables. A name in none of
   them, or a TLS, CRT-initializer or guard-table section, links in full.
   A name whose first definer is an import member binds as a full link
   would bind it: the patch writes a new import directory into `.idata`'s
   reserve (the image's descriptors, then one per DLL of the new imports
   with its own lookup and address tables) and gives each code reference
   a `jmp` through its address slot in `.text`'s reserve.
5. `.pdata`: drop the records in the changed objects' old code ranges,
   add theirs, sort, and set the exception directory's size.
6. `.reloc`: rebuild from the image's own blocks less the changed
   objects' old ranges, plus their new sites; the section and
   `SizeOfImage` grow as needed.
7. PDB: rebuild the changed modules' streams from their new layout and
   replace their section contributions in the DBI stream. Procedure
   references that no longer match one-for-one are dropped from the
   globals hash, which is edited by bucket, and new ones appended to the
   global record stream, so no public record moves. File-scope S_UDT and
   S_CONSTANT references reuse identical records or append new ones, and
   changed global data records are retired and appended like procedure
   references. A changed type graph is appended to TPI/IPI, deduplicated
   only against the records its previous graph used, so no type index
   moves and no other module's type proof changes. Streams that grow
   take new pages at the end of the MSF file, under a new directory,
   rather than a repack. The image and PDB move to a new GUID together.

A link tries the re-placing patch first and the in-place patch second;
whichever commits removes the other's state, since its proofs no longer
hold. `BALD_PE_REPLACE=0` keeps patches in place. Neither patch fsyncs:
full links do not either, and the next link proves the outputs by
identity. The output, the PDB and large changed inputs are mapped, not
read, and the image is patched through a page overlay, so a patch reads
and writes what it changes.

## Milestones

1. Tail reserves and the recorded state in full links. (Done.)
2. The patch without a PDB, for code and read-only data. (Done: x64,
   without /GUARD:CF; a COMDAT a changed object stops providing keeps its
   old copy in place.)
3. PDB modules, contributions and globals. (Done.)
4. New imports (done), writable data, ARM64.
