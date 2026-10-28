//! lld-link's `/lldemit:llvm` and `/lldemit:asm`: what LTO emits is the
//! output, and no image is linked.

use std::path::{Path, PathBuf};
pub type Files = Vec<(PathBuf, Vec<u8>)>;

/// The files to write for `emitted`, LTO's outputs in task order, as
/// lld-link names them: the bitcode is the output (lld-link writes each
/// task's module to it in turn; the last remains, as with one ThinLTO job);
/// the regular LTO module's assembly is `<output>.lto.s` (`.lto.<n>.s` for
/// a later partition), and each ThinLTO module's is
/// `<its directory>/<output's name>.lto.<its stem>.s`.
pub fn files(output: &Path, emitted: Vec<Vec<u8>>, asm: bool) -> Vec<(PathBuf, Vec<u8>)> {
    if !asm {
        return emitted
            .into_iter()
            .last()
            .map(|bitcode| (output.to_owned(), bitcode))
            .into_iter()
            .collect();
    }
    let mut partitions = 0;
    emitted
        .iter()
        .map(|emitted| {
            let (module, text) = bald_llvm_lto_adapter::adapter::split_named(emitted);
            let module = Path::new(std::str::from_utf8(module).unwrap_or(""));
            let task = if module == Path::new("ld-temp.o") || module.as_os_str().is_empty() {
                let task = partitions;
                partitions += 1;
                task
            } else {
                0
            };
            (
                bald_llvm_lto_types::temporary_path(output, module, task, "s"),
                text.to_vec(),
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::files;
    use std::path::{Path, PathBuf};

    #[test]
    fn emitted_files_are_named_as_lld_link_names_them() {
        let out = Path::new("dir/app.exe");
        let named = |name: &str, text: &str| [name.as_bytes(), b"\0", text.as_bytes()].concat();
        let emitted = vec![
            named("ld-temp.o", "a"),
            named("ld-temp.o", "b"),
            named("objs/./x.obj", "c"),
        ];
        let paths: Vec<PathBuf> = files(out, emitted, true)
            .into_iter()
            .map(|(path, _)| path)
            .collect();
        assert_eq!(
            paths,
            [
                "dir/app.exe.lto.s",
                "dir/app.exe.lto.1.s",
                "objs/app.exe.lto.x.s"
            ]
            .map(PathBuf::from)
        );
        let bitcode = files(out, vec![b"first".to_vec(), b"last".to_vec()], false);
        assert_eq!(bitcode, [(out.to_owned(), b"last".to_vec())]);
    }
}
