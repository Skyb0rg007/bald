#![forbid(unsafe_code)]
use anyhow::{Context, Result, ensure};
use bald_wasm_binary::binary::{blob, section, uint, uint_len};
pub struct Input<'ctx, 'a> {
    pub code_offset: u32,
    pub function_count: u32,
    pub functions: &'ctx Vec<(usize, usize)>,
    pub code_offsets: &'ctx bald_wasm_compress::compress::locations::Locations,
    pub passive_ids: &'ctx hashbrown::HashMap<(usize, usize), u32>,
    pub element_ids: &'ctx hashbrown::HashMap<(usize, usize), u32>,
    pub archive_pool: &'ctx Option<bald_wasm_inputs::inputs::ArchivePool>,
    pub passive_data: &'ctx Vec<(usize, usize)>,
    pub patcher: &'ctx bald_wasm_patch::Patcher<'ctx, 'a>,
    pub output: &'ctx mut Vec<u8>,
    pub p: &'ctx mut Vec<u8>,
    pub code_prefix: &'ctx [u8],
    pub code_middle: &'ctx [u8],
    pub signature_prefix: usize,
    pub code_tail: Result<Vec<u8>>,
    pub compressed_bodies: &'ctx [Vec<u8>],
    pub output_data_count: u32,
    pub output_segments: &'ctx [bald_wasm_segments::segments::Output<'ctx>],
}
pub fn emit(input: Input<'_, '_>) -> Result<()> {
    let Input {
        code_offset,
        function_count,
        functions,
        code_offsets,
        passive_ids,
        element_ids,
        archive_pool,
        passive_data,
        patcher,
        output,
        p,
        code_prefix,
        code_middle,
        signature_prefix,
        code_tail,
        compressed_bodies,
        output_data_count,
        output_segments,
    } = input;
    // As in wasm-ld, a module without functions has no code section.
    if function_count == 0 {
        code_tail?;
        return Ok(());
    }
    let opts = patcher.opts;
    let objects = patcher.objects;
    // Padding is an object property. Scanning all its bodies for each emitted
    // function makes large code-only objects quadratic.
    let padded: Vec<bool> = if opts.incremental && !opts.compress_relocations {
        objects.iter().map(|object| bald_wasm_incr_fingerprint::padded(object, true)).collect()
    } else {
        Vec::new()
    };
    let direct_size = (!opts.compress_relocations && code_offset >= 128 * 1024)
        .then(|| code_tail.as_ref().ok())
        .flatten()
        .and_then(|tail| (code_offset as usize).checked_add(tail.len()))
        .and_then(|size| u32::try_from(size).ok());
    p.clear();
    let (code_out, code_base) = if let Some(size) = direct_size {
        // Data and names normally trigger Vec's next geometric growth after
        // CODE. Reserve that same capacity before filling the code bytes, so
        // the later append need not copy the complete native section again.
        if (output_data_count != 0 || opts.keep_metadata("name")) && (!opts.pic() || opts.shared_memory()) {
            let reserve = (|| {
                let end = output.len().checked_add(1)?.checked_add(uint_len(size))?.checked_add(size as usize)?;
                if end <= output.capacity() {
                    return None;
                }
                let data_bytes = passive_data
                    .iter()
                    .map(|&(oi, di)| objects[oi].data[di].bytes.len())
                    .chain(output_segments.iter().filter(|s| s.runtime.index.is_some()).map(|s| s.bytes.len()))
                    .try_fold(0usize, |total, bytes| total.checked_add(bytes))?;
                let data_bound =
                    data_bytes.checked_add((output_data_count as usize).checked_mul(24)?)?.checked_add(16)?;
                if data_bound > end {
                    return None;
                }
                end.checked_mul(2)?.checked_sub(output.len())
            })();
            // Only a capacity hint: on failure, ordinary growth reports errors.
            if let Some(additional) = reserve {
                let _ = output.try_reserve(additional);
            }
        }
        output.push(10);
        uint(output, size);
        let base = output.len();
        (&mut *output, base)
    } else {
        (&mut *p, 0)
    };
    uint(code_out, function_count);
    code_out.extend_from_slice(code_prefix);
    if opts.compress_relocations {
        for bytes in &compressed_bodies[..signature_prefix] {
            blob(code_out, bytes);
        }
        code_out.extend_from_slice(code_middle);
        for bytes in &compressed_bodies[signature_prefix..] {
            blob(code_out, bytes);
        }
    } else {
        for (part, (group, end)) in [
            (
                &functions[..signature_prefix],
                functions
                    .get(signature_prefix.wrapping_sub(1))
                    .and_then(|&r| code_offsets.get(r).map(|location| (r, location)))
                    .map(|(r, location)| {
                        let len = objects[r.0].code[r.1].bytes.len();
                        if opts.incremental && padded[r.0] {
                            Ok(u64::from(location.start) + bald_wasm_incr_fingerprint::slot(len as u64))
                        } else {
                            location.address(len as i64)
                        }
                    })
                    .transpose()?
                    .map_or(code_out.len(), |end| code_base + end as usize),
            ),
            (&functions[signature_prefix..], code_base + code_offset as usize),
        ]
        .into_iter()
        .enumerate()
        {
            if part == 1 {
                code_out.extend_from_slice(code_middle);
            }
            bald_wasm_emit::emit::code_bodies(
                code_out,
                group,
                end,
                |(oi, ci)| {
                    let location = code_offsets.get((oi, ci)).context("missing code layout")?;
                    let len = objects[oi].code[ci].bytes.len();
                    let start = code_base + location.start as usize;
                    if opts.incremental && padded[oi] {
                        let slot = bald_wasm_incr_fingerprint::slot(len as u64);
                        return Ok(start..start + usize::try_from(slot)?);
                    }
                    Ok(start..code_base + usize::try_from(location.address(len as i64)?)?)
                },
                |(oi, ci), output| {
                    let object = &objects[oi];
                    let chunk = &object.code[ci];
                    if object.code_data_refs.get(ci).is_none_or(Vec::is_empty)
                        && object.code_element_refs.get(ci).is_none_or(Vec::is_empty)
                    {
                        let len = chunk.bytes.len();
                        ensure!(output.len() >= len, "code size changed after layout");
                        let (body, padding) = output.split_at_mut(len);
                        body.copy_from_slice(chunk.bytes);
                        patcher.in_place(oi, chunk, None, None, code_offsets, body)?;
                        // A padded body's end moves past nops filling its slot.
                        if !padding.is_empty() {
                            ensure!(body.last() == Some(&0x0b), "function body does not end");
                            body[len - 1] = 0x01;
                            padding.fill(0x01);
                            padding[padding.len() - 1] = 0x0b;
                        }
                        Ok(())
                    } else {
                        // Rewriting segment or element indices may change their
                        // LEB widths, so these bodies cannot be patched in place.
                        let bytes = patcher.patch(oi, chunk, None, None, code_offsets)?;
                        let (bytes, _) = bald_wasm_segments::segments::rewrite_code(
                            object,
                            ci,
                            &bytes,
                            |di| passive_ids[&(oi, di)],
                            |ei| element_ids[&(oi, ei)],
                            false,
                        )?;
                        ensure!(output.len() == bytes.len(), "rewritten code size changed after layout");
                        output.copy_from_slice(&bytes);
                        Ok(())
                    }
                },
                archive_pool.as_deref(),
            )?;
        }
    }
    code_out.extend(code_tail?);
    if direct_size.is_none() {
        section(output, 10, p);
    }
    Ok(())
}
