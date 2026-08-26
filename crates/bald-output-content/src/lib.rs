mod copy;
mod digest;
mod got;
mod merge;

use anyhow::Result;
use bald_input_types::FileRef;
use bald_layout_types::Layout;
use bald_output_apply_types::Job;
use bald_output_patch::DigestPartial;
use bald_output_synthetic::write as write_synthetic;
use bald_output_view::SharedOutput;
use bald_resolve_types::Resolution;

use copy::CopyContext;

pub struct ContentRequest<'a> {
    pub cache: bald_input_cache_state::CacheRef<'a>,
    pub files: &'a [FileRef],
    pub resolution: &'a Resolution,
    pub layout: &'a Layout,
    pub jobs: &'a [Job],
    pub spans: &'a [(u32, u32, u32)],
    pub job_gaps: &'a [(u32, u32)],
    pub reused: bool,
    pub prepared_covers_output: bool,
    pub retained_merge_bytes: u64,
    pub ordered_chunk_bytes: Option<u64>,
    pub early_digest_discard: bool,
    pub boundary_chunk: usize,
    pub early_partials: &'a [std::sync::Mutex<Option<DigestPartial>>],
    pub debug_blobs: &'a [(u32, Vec<u8>)],
}

pub fn write_content(request: ContentRequest<'_>, output: &mut [u8]) -> Result<()> {
    let ContentRequest {
        cache,
        files,
        resolution,
        layout,
        jobs,
        spans,
        job_gaps,
        reused,
        prepared_covers_output,
        retained_merge_bytes,
        ordered_chunk_bytes,
        early_digest_discard,
        boundary_chunk,
        early_partials,
        debug_blobs,
    } = request;
    let copy_error = std::sync::Mutex::new(None);
    let output_view = SharedOutput::new(output);
    let (output_pointer, output_len) = output_view.raw_parts();
    let output_base = output_pointer as usize;
    let output = unsafe { std::slice::from_raw_parts_mut(output_pointer, output_len) };
    let (_, result) = rayon::join(
        || {
            if !reused {
                let (pointer, len) = output_view.raw_parts();
                bald_output_code_fill::write_code_fill(
                    unsafe { std::slice::from_raw_parts_mut(pointer, len) },
                    files,
                    layout,
                );
            }
        },
        || -> Result<()> {
            let copy = CopyContext {
                cache,
                files,
                resolution,
                layout,
                jobs,
                spans,
                job_gaps,
                reused,
                prepared_covers_output,
                retained_merge_bytes,
                ordered_chunk_bytes,
                early_digest_discard,
                boundary_chunk,
                early_partials,
                copy_err: &copy_error,
                out_base: output_base,
                out_len: output_len,
            };
            let overlapped_merge = copy.run()?;
            got::write(output, resolution, layout);
            if layout.merge_writes.is_empty() {
                merge::write_discovered(output_base, files, layout)?;
            } else if !overlapped_merge {
                copy.write_retained_merge(false);
            }
            write_synthetic(output, layout, debug_blobs);
            Ok(())
        },
    );
    result?;
    if let Some(error) = copy_error
        .into_inner()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
    {
        return Err(error);
    }
    Ok(())
}
