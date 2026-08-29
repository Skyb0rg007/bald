//! Object-format detection for linker backend dispatch.

use bald_args_common::{Input, InputKind};
use bald_coff as coff;
use bald_coff_archive as coff_archive;
use bald_input_archive as archive;
#[cfg(test)]
use bald_macho as macho;
use bald_macho_input as macho_input;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InputFormat {
    Elf,
    Macho,
    Coff,
}

/// Recognize an object format from a small header. `None` means that the
/// bytes do not identify a supported object format; callers decide whether
/// that is an archive envelope or the ELF/default path.
fn recognized_input_format(data: &[u8]) -> Option<InputFormat> {
    if macho_input::is_macho(data) || bald_macho_fat::is_fat(data) {
        Some(InputFormat::Macho)
    } else if coff::is_coff(data) {
        Some(InputFormat::Coff)
    } else if data.starts_with(&bald_elf::ELF_MAGIC) {
        Some(InputFormat::Elf)
    } else if bald_macho_lto::is_bitcode(data) {
        // Pure LLVM bitcode carries no container format. Preserve the old
        // host-based routing rule until target triples are decoded here.
        Some(if cfg!(target_os = "macos") {
            InputFormat::Macho
        } else {
            InputFormat::Elf
        })
    } else {
        None
    }
}

/// An ar envelope is format-neutral. Inspect members only when every concrete
/// command-line input was an archive, so ordinary links pay only one tiny
/// header read. The data is retained because thin-archive parsing and member
/// names use the linker's process-lifetime borrowing model.
fn archive_input_format(path: &std::path::Path) -> Option<InputFormat> {
    let data = std::fs::read(path).ok()?;
    let thin = data.starts_with(archive::THIN_MAGIC);
    let storage = bald_input_storage::LinkStorage::new();
    let archive_path = storage.retain(path.display().to_string());
    let data = storage.retain(data);
    let input_context =
        bald_input_load::InputContext::new(&storage, Default::default(), false, false, None);
    if let Ok(members) = archive::parse_archive(&input_context, archive_path, data, thin) {
        for member in members {
            if let Some(format) = recognized_input_format(member.data) {
                return Some(format);
            }
        }
    }

    // A short-import member is unmistakably COFF but is not itself a COFF
    // object. Regular import libraries can consist entirely of these records.
    if !thin
        && let Ok(archive) = coff_archive::Archive::parse(data)
        && archive
            .members
            .iter()
            .any(|(_, member)| matches!(member, coff_archive::Member::Import(_)))
    {
        return Some(InputFormat::Coff);
    }
    None
}

fn is_module_definition_path(path: &std::path::Path) -> bool {
    path.extension()
        .and_then(std::ffi::OsStr::to_str)
        .is_some_and(|extension| extension.eq_ignore_ascii_case("def"))
}

pub fn is_module_definition_input(
    definitions: &[std::path::PathBuf],
    path: &std::path::Path,
) -> bool {
    is_module_definition_path(path) || definitions.iter().any(|definition| definition == path)
}

/// Determine the backend once. Archives are skipped while looking for an
/// ordinary object because the same `!<arch>` magic is used by every format;
/// only an archive-only invocation needs the member fallback above.
pub fn detect(inputs: &[Input], pe_definitions: &[std::path::PathBuf]) -> InputFormat {
    let mut first_archive: Option<std::path::PathBuf> = None;
    let mut saw_module_definition = false;
    for input in inputs {
        let path = match &input.kind {
            InputKind::Framework(_) => return InputFormat::Macho,
            InputKind::Lib(_) => continue,
            InputKind::File(path) => std::path::Path::new(path.as_ref()),
        };
        if is_module_definition_input(pe_definitions, path) {
            saw_module_definition = true;
            continue;
        }
        let Ok(mut file) = std::fs::File::open(path) else {
            continue;
        };
        use std::io::Read;
        // COFF needs 20 bytes; Mach-O, fat, ELF, bitcode and ar need at most
        // eight. One read replaces the old Mach-O and COFF reads.
        let mut header = [0u8; 20];
        let Ok(n) = file.read(&mut header) else {
            continue;
        };
        let header = &header[..n];
        if header.starts_with(archive::ARCHIVE_MAGIC) || header.starts_with(archive::THIN_MAGIC) {
            first_archive.get_or_insert_with(|| path.to_path_buf());
            continue;
        }
        return recognized_input_format(header).unwrap_or(InputFormat::Elf);
    }
    first_archive
        .as_deref()
        .and_then(archive_input_format)
        .or_else(|| saw_module_definition.then_some(InputFormat::Coff))
        .unwrap_or(InputFormat::Elf)
}

#[cfg(test)]
mod input_format_tests {
    use super::*;

    fn ar_with_member(body: &[u8]) -> Vec<u8> {
        let mut archive = archive::ARCHIVE_MAGIC.to_vec();
        let mut header = [b' '; 60];
        header[..4].copy_from_slice(b"x.o/");
        let size = body.len().to_string();
        header[48..48 + size.len()].copy_from_slice(size.as_bytes());
        header[58..].copy_from_slice(b"`\n");
        archive.extend_from_slice(&header);
        archive.extend_from_slice(body);
        if body.len() & 1 != 0 {
            archive.push(b'\n');
        }
        archive
    }

    fn archived_format(body: &[u8]) -> InputFormat {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("only.a");
        std::fs::write(&path, ar_with_member(body)).unwrap();
        archive_input_format(&path).unwrap()
    }

    #[test]
    fn recognizes_supported_object_headers() {
        let mut coff_header = [0u8; 20];
        coff_header[..2].copy_from_slice(&coff::IMAGE_FILE_MACHINE_AMD64.to_le_bytes());
        assert_eq!(
            recognized_input_format(&bald_elf::ELF_MAGIC),
            Some(InputFormat::Elf)
        );
        assert_eq!(
            recognized_input_format(&macho::MH_MAGIC_64.to_le_bytes()),
            Some(InputFormat::Macho)
        );
        assert_eq!(
            recognized_input_format(&coff_header),
            Some(InputFormat::Coff)
        );
        assert_eq!(recognized_input_format(b"not an object"), None);
    }

    #[test]
    fn archive_only_links_use_their_members_format() {
        let mut coff_header = [0u8; 20];
        coff_header[..2].copy_from_slice(&coff::IMAGE_FILE_MACHINE_AMD64.to_le_bytes());
        assert_eq!(archived_format(&bald_elf::ELF_MAGIC), InputFormat::Elf);
        assert_eq!(
            archived_format(&macho::MH_MAGIC_64.to_le_bytes()),
            InputFormat::Macho
        );
        assert_eq!(archived_format(&coff_header), InputFormat::Coff);
    }

    #[test]
    fn import_only_library_is_coff() {
        let names = b"symbol\0fixture.dll\0";
        let mut short_import = vec![0u8; 20 + names.len()];
        short_import[2..4].copy_from_slice(&0xffffu16.to_le_bytes());
        short_import[6..8].copy_from_slice(&coff::IMAGE_FILE_MACHINE_AMD64.to_le_bytes());
        short_import[12..16].copy_from_slice(&(names.len() as u32).to_le_bytes());
        short_import[18..20].copy_from_slice(&(coff_archive::IMPORT_NAME_NAME << 2).to_le_bytes());
        short_import[20..].copy_from_slice(names);
        assert_eq!(archived_format(&short_import), InputFormat::Coff);
    }

    #[test]
    fn module_definitions_route_to_coff_without_hiding_later_objects() {
        let dir = tempfile::tempdir().unwrap();
        let definition = dir.path().join("exports.DEF");
        std::fs::write(&definition, "EXPORTS forwarded=KERNEL32.Sleep\n").unwrap();
        let def_arg = definition.display().to_string();
        let std::ops::ControlFlow::Continue(args) =
            bald_args::parse([def_arg.as_str()].into_iter()).unwrap()
        else {
            unreachable!()
        };
        assert_eq!(
            detect(&args.common.inputs, &args.pe.definitions,),
            InputFormat::Coff
        );

        let object = dir.path().join("input.obj");
        let mut coff_header = [0u8; 20];
        coff_header[..2].copy_from_slice(&coff::IMAGE_FILE_MACHINE_AMD64.to_le_bytes());
        std::fs::write(&object, coff_header).unwrap();
        let object_arg = object.display().to_string();
        let std::ops::ControlFlow::Continue(args) =
            bald_args::parse([def_arg.as_str(), object_arg.as_str()].into_iter()).unwrap()
        else {
            unreachable!()
        };
        assert_eq!(
            detect(&args.common.inputs, &args.pe.definitions,),
            InputFormat::Coff
        );
    }
}
