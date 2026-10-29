use anyhow::Result;
/// Keep PDB callbacks on this thread; image tasks use the supplied Rayon pool.
pub fn alongside_image<T>(
    image: impl FnOnce() -> Result<()> + Send,
    pdb: impl FnOnce() -> Result<T>,
) -> Result<T> {
    let mut image_result = Ok(());
    let pdb_result = rayon::in_place_scope(|scope| {
        scope.spawn(|_| image_result = image());
        pdb()
    });
    // Match the serial path's error precedence even if writing fails first.
    let pdb = pdb_result?;
    image_result?;
    Ok(pdb)
}
