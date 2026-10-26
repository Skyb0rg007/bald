//! Lay the changed objects' placed atoms out in an image-sized scratch
//! buffer and relocate them exactly as the full link does, then read back
//! their bytes and the dyld fixups their pointers need.

use bald_macho_core::SegOut;
use bald_macho_ids::OutputSegmentId;
use bald_macho_incr_image::image::OutputImage;
use bald_macho_incr_place::place::Mini;
use bald_macho_link_util::{DataPointers, DirectBindInputs, RebaseInputs};
use rustc_hash::{FxHashMap, FxHashSet};

/// A pointer dyld must fix: a rebase to `target` (an offset from the base),
/// or a bind to an import.
pub enum Fixup {
    Rebase {
        target: u64,
        auth: Option<bald_macho_chain_encoding::Auth>,
    },
    Bind {
        name: Vec<u8>,
        addend: i64,
        ordinal: i64,
        weak: bool,
        auth: Option<bald_macho_chain_encoding::Auth>,
    },
}

pub struct Relocated {
    /// Each placed atom's new bytes, by file offset.
    pub writes: Vec<(u64, Vec<u8>)>,
    /// Raw inspected data, guarded again before publication.
    pub borrowed: Vec<(u64, &'static [u8])>,
    /// The fixups in the changed objects' atoms, by address.
    pub fixups: Vec<(u64, Fixup)>,
    /// The changed objects' relocated `__eh_frame` atoms, by address.
    pub frames: Vec<(u64, Vec<u8>)>,
}

pub fn relocate(
    mini: &Mini,
    image: &OutputImage,
    optimize_hints: bool,
    borrowed_inputs: &[&'static [u8]],
) -> Result<Relocated, String> {
    let len = usize::try_from(image.file_len).map_err(|_| "the output is too large")?;
    let mut buffer = memmap2::MmapMut::map_anon(len).map_err(|error| error.to_string())?;
    let file_offset = |object: usize, atom: usize| -> Option<usize> {
        let placement = mini
            .placements
            .get(bald_macho_ids::AtomId::from_indices_unchecked(object, atom))?;
        let section = &mini.out_secs[placement.out_sec.index()];
        (!section.zerofill).then(|| section.offset as usize + placement.offset as usize)
    };
    let borrowed_atoms: FxHashMap<_, _> = mini
        .placed
        .iter()
        .filter_map(|&(object, atom, _)| {
            Some((
                (object, atom),
                crate::source::bytes(&mini.objects[object], atom, borrowed_inputs)?,
            ))
        })
        .collect();
    // Atoms without relocations are copied here; the relocation pass copies
    // the others again before patching them.
    for &(object, atom, _) in &mini.placed {
        if borrowed_atoms.contains_key(&(object, atom)) {
            continue;
        }
        if let Some(at) = file_offset(object, atom) {
            let objects = &mini.objects;
            let bytes = objects[object].section_bytes(&objects[object].sections[atom]);
            buffer
                .get_mut(at..at + bytes.len())
                .ok_or("an atom lies outside the image")?
                .copy_from_slice(bytes);
        }
    }
    let no_folds = FxHashMap::default();
    let no_weak = FxHashSet::default();
    // Other objects reach a thunked function at its thunk.
    let mut globals = std::borrow::Cow::Borrowed(&mini.globals);
    for thunk in &mini.thunks {
        globals
            .to_mut()
            .insert(thunk.name, bald_macho_core::Def::Common { addr: thunk.at });
    }
    bald_macho_finish_relocate::relocate(bald_macho_finish_relocate::RelocateInput {
        reuse: None,
        output: &mut buffer,
        sections: &mini.out_secs,
        placements: &mini.placements,
        objects: &mini.objects,
        folds: &no_folds,
        object_names: &mini.object_names,
        globals: &globals,
        imports: &mini.imports,
        arch: image.arch,
        // The hints may rewrite the instructions the thunks' references
        // are patched in afterwards.
        optimize_hints: optimize_hints && mini.thunks.is_empty(),
        demangle: false,
        weak_defs: &no_weak,
        // The scratch buffer holds no GOT, so GOT loads stay as they are.
        rebased_got: &[],
        // The recorded image has no thunk islands: a full link with them
        // records no incremental state.
        thunks: &bald_macho_thunks::BranchThunks::default(),
    })
    .map_err(|error| error.to_string())?;
    if !mini.thunks.is_empty() {
        bald_macho_incr_thunks::redirect(mini, &mut buffer, &file_offset)?;
    }
    let mut writes = Vec::with_capacity(mini.placed.len() + mini.thunks.len());
    for thunk in &mini.thunks {
        let at = image
            .file_offset(thunk.at)
            .ok_or("a thunk lies outside the file")?;
        writes.push((
            at,
            bald_macho_incr_thunks::code(image.arch, thunk.at, thunk.target)?,
        ));
    }
    let mut frames = Vec::new();
    let mut borrowed = Vec::new();
    for &(object, atom, state) in &mini.placed {
        if let Some(at) = file_offset(object, atom) {
            if let Some(&bytes) = borrowed_atoms.get(&(object, atom)) {
                borrowed.push((at as u64, bytes));
                continue;
            }
            let bytes = buffer[at..at + state.size as usize].to_vec();
            if mini.objects[object].sections[atom].sectname == "__eh_frame" {
                frames.push((state.addr, bytes.clone()));
            }
            writes.push((at as u64, bytes));
        }
    }

    // The pointers among those bytes that dyld fixes.
    let text_index = (image.segments.iter())
        .position(|segment| segment.name == "__TEXT")
        .ok_or("the image has no __TEXT")?;
    let data_segments: Vec<SegOut> = (image.segments.iter().skip(text_index + 1))
        .filter(|segment| segment.name != "__LINKEDIT")
        .map(|segment| SegOut {
            name: segment.name.clone(),
            vmaddr: segment.vmaddr,
            vmsize: segment.vmsize,
            fileoff: segment.fileoff,
            filesize: segment.filesize,
            maxprot: 0,
            initprot: 0,
            flags: 0,
            members: Vec::new(),
        })
        .collect();
    let text = &image.segments[text_index];
    let text_segment_index = OutputSegmentId::from_usize_unchecked(text_index);
    let DataPointers {
        rebases,
        weak_binds,
    } = bald_macho_link_util::collect_rebases(&RebaseInputs {
        out_sections: &mini.out_secs,
        placements: &mini.placements,
        objects: &mini.objects,
        globals: &mini.globals,
        object_names: &mini.object_names,
        imports: &mini.import_ordinal,
        text_segment_index,
        data_segments: &data_segments,
        image_base: text.vmaddr,
        text_vmsize: text.vmsize,
        weak_defs: &no_weak,
        // An image linked -no_pie is not patchable.
        no_pie: false,
    })
    .map_err(|error| error.to_string())?;
    if !weak_binds.is_empty() {
        return Err("a changed object points at a weak definition".into());
    }
    let binds = bald_macho_link_util::collect_direct_binds(&DirectBindInputs {
        out_sections: &mini.out_secs,
        placements: &mini.placements,
        objects: &mini.objects,
        object_names: &mini.object_names,
        names: &mini.names,
        imports: &mini.import_ordinal,
        text_segment_index,
        data_segments: &data_segments,
        weak_imports: &mini.weak_imports,
    })
    .map_err(|error| error.to_string())?;
    let address = |segment: OutputSegmentId, offset: u64| -> Result<u64, String> {
        let segment = image
            .segments
            .get(segment.index())
            .ok_or("a fixup names no segment")?;
        Ok(segment.vmaddr + offset)
    };
    let mut fixups = Vec::with_capacity(rebases.len() + binds.len());
    for rebase in rebases {
        let at = address(rebase.seg, rebase.seg_off)?;
        let field = image
            .file_offset(at)
            .ok_or("a rebase lies outside the file")? as usize;
        let value = u64::from_le_bytes(buffer[field..field + 8].try_into().unwrap_or_default());
        fixups.push((
            at,
            Fixup::Rebase {
                target: value.wrapping_sub(text.vmaddr),
                auth: rebase.auth,
            },
        ));
    }
    for named in binds {
        let at = address(named.bind.seg, named.bind.seg_off)?;
        fixups.push((
            at,
            Fixup::Bind {
                name: named.bind.name,
                addend: named.bind.addend,
                ordinal: named.bind.dylib_ordinal.raw(),
                weak: named.bind.weak,
                auth: named.bind.auth,
            },
        ));
    }
    fixups.sort_unstable_by_key(|&(at, _)| at);
    Ok(Relocated {
        writes,
        borrowed,
        fixups,
        frames,
    })
}
