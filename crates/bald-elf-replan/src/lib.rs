//! A structural link refreshes planning and retains verified relocation work.
pub fn write(
    request: bald_output::WriteRequest<'_, '_>,
    stats: bool,
) -> bald_error::Result<Option<bald_output_unmap::PendingUnmap>> {
    let reuse = bald_elf_reuse::Reuse::open(request.cache.read(), request.files);
    let result = bald_output::write_reusing(request, reuse.as_ref())?;
    if let Some(reuse) = reuse {
        reuse.session.save();
        if stats {
            reuse.session.report();
        }
    }
    Ok(result)
}
