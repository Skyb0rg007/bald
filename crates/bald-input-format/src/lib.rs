//! Object-format detection for linker backend dispatch.

use bald_args_common::{Input, InputKind};
use bald_coff as coff;
use bald_coff_archive as coff_archive;
use bald_input_archive as archive;
#[cfg(test)]
use bald_macho as macho;
use bald_macho_input as macho_input;
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InputFormat {
    Elf,
    Macho,
    Coff,
}

/// Evidence gathered while choosing a linker backend.
///
/// Detection deliberately does not turn weak evidence into a backend choice:
/// a caller may use [`Detection::Unknown`] for the ELF/linker-script fallback,
/// while an ambiguous raw-bitcode input needs an explicit target hint.
#[cfg_attr(test, derive(Debug))]
pub enum Detection<'input> {
    Recognized(InputFormat),
    Unknown { path: Option<&'input Path> },
    Unreadable(UnreadableInput<'input>),
    AmbiguousBitcode { path: &'input Path },
}

/// A direct input whose header could not be read during backend detection.
#[cfg_attr(test, derive(Debug))]
pub struct UnreadableInput<'input> {
    path: &'input Path,
    source: std::io::Error,
}

impl<'input> UnreadableInput<'input> {
    pub fn path(&self) -> &Path {
        self.path
    }

    pub fn into_parts(self) -> (&'input Path, std::io::Error) {
        (self.path, self.source)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum HeaderEvidence {
    Recognized(InputFormat),
    Bitcode,
    Unknown,
}

/// Classify the evidence in one small object header without applying a
/// backend fallback.
fn header_evidence(data: &[u8]) -> HeaderEvidence {
    if macho_input::is_macho(data) || bald_macho_fat::is_fat(data) {
        HeaderEvidence::Recognized(InputFormat::Macho)
    } else if coff::is_coff(data) || coff::is_resource(data) {
        HeaderEvidence::Recognized(InputFormat::Coff)
    } else if data.starts_with(&bald_elf::ELF_MAGIC) {
        HeaderEvidence::Recognized(InputFormat::Elf)
    } else if bald_macho_lto::is_bitcode(data) {
        // Raw LLVM bitcode is format-neutral. The command normally carries a
        // backend-specific plugin/LTO option, but the host OS is not evidence
        // of the module's target.
        HeaderEvidence::Bitcode
    } else {
        HeaderEvidence::Unknown
    }
}

/// An ar envelope is format-neutral. Inspect members only when every concrete
/// command-line input was an archive, so ordinary links pay only one tiny
/// header read. Local storage keeps the archive bytes alive while the parser's
/// borrowed member views are inspected.
fn archive_input_format(path: &Path) -> Detection<'_> {
    let data = match std::fs::read(path) {
        Ok(data) => data,
        Err(source) => {
            return Detection::Unreadable(UnreadableInput { path, source });
        }
    };
    let thin = data.starts_with(archive::THIN_MAGIC);
    let storage = bald_input_storage::LinkStorage::new();
    let archive_path = storage.retain(path.display().to_string());
    let data = storage.retain(data);
    let input_context =
        bald_input_load::InputContext::new(&storage, Default::default(), false, false, None);
    let mut saw_bitcode = false;
    if let Ok(members) = archive::parse_archive(&input_context, archive_path, data, thin) {
        for member in members {
            match header_evidence(member.data) {
                HeaderEvidence::Recognized(format) => return Detection::Recognized(format),
                HeaderEvidence::Bitcode => saw_bitcode = true,
                HeaderEvidence::Unknown => {}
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
        return Detection::Recognized(InputFormat::Coff);
    }
    if saw_bitcode {
        Detection::AmbiguousBitcode { path }
    } else {
        Detection::Unknown { path: Some(path) }
    }
}

fn is_module_definition_path(path: &Path) -> bool {
    path.extension()
        .and_then(std::ffi::OsStr::to_str)
        .is_some_and(|extension| extension.eq_ignore_ascii_case("def"))
}

pub fn is_module_definition_input(definitions: &[PathBuf], path: &Path) -> bool {
    is_module_definition_path(path) || definitions.iter().any(|definition| definition == path)
}

/// Determine the backend once. Archives are skipped while looking for an
/// ordinary object because the same `!<arch>` magic is used by every format;
/// only an archive-only invocation needs the member fallback above.
pub fn detect<'input>(
    inputs: &'input [Input<'_>],
    pe_definitions: &[PathBuf],
) -> Detection<'input> {
    let mut first_archive: Option<&Path> = None;
    let mut first_unknown: Option<&Path> = None;
    let mut first_bitcode: Option<&Path> = None;
    let mut saw_module_definition = false;
    for input in inputs {
        let path = match &input.kind {
            InputKind::Framework(_) => return Detection::Recognized(InputFormat::Macho),
            InputKind::Lib(_) => continue,
            InputKind::File(path) => Path::new(path.as_ref()),
        };
        if is_module_definition_input(pe_definitions, path) {
            saw_module_definition = true;
            continue;
        }
        let mut file = match std::fs::File::open(path) {
            Ok(file) => file,
            Err(source) => {
                return Detection::Unreadable(UnreadableInput { path, source });
            }
        };
        use std::io::Read;
        // COFF needs 20 bytes; Mach-O, fat, ELF, bitcode and ar need at most
        // eight. One read replaces the old Mach-O and COFF reads.
        // Bigobj's distinguishing class ID extends beyond the ordinary
        // 20-byte COFF header. Read the complete largest supported header.
        let mut header = [0u8; 56];
        let n = match file.read(&mut header) {
            Ok(n) => n,
            Err(source) => {
                return Detection::Unreadable(UnreadableInput { path, source });
            }
        };
        let header = &header[..n];
        if header.starts_with(archive::ARCHIVE_MAGIC) || header.starts_with(archive::THIN_MAGIC) {
            first_archive.get_or_insert(path);
            continue;
        }
        match header_evidence(header) {
            HeaderEvidence::Recognized(format) => return Detection::Recognized(format),
            HeaderEvidence::Bitcode => {
                first_bitcode.get_or_insert(path);
            }
            HeaderEvidence::Unknown => {
                first_unknown.get_or_insert(path);
            }
        }
    }
    if let Some(path) = first_archive {
        match archive_input_format(path) {
            Detection::Unknown { .. } => {
                first_unknown.get_or_insert(path);
            }
            Detection::AmbiguousBitcode { path } => {
                first_bitcode.get_or_insert(path);
            }
            conclusive => return conclusive,
        };
    }
    if saw_module_definition {
        Detection::Recognized(InputFormat::Coff)
    } else if let Some(path) = first_bitcode {
        Detection::AmbiguousBitcode { path }
    } else {
        Detection::Unknown {
            path: first_unknown,
        }
    }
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
        match archive_input_format(&path) {
            Detection::Recognized(format) => format,
            other => panic!("expected recognized archive, got {other:?}"),
        }
    }

    #[test]
    fn recognizes_supported_object_headers() {
        let mut coff_header = [0u8; 20];
        coff_header[..2].copy_from_slice(&coff::IMAGE_FILE_MACHINE_AMD64.to_le_bytes());
        assert_eq!(
            header_evidence(&bald_elf::ELF_MAGIC),
            HeaderEvidence::Recognized(InputFormat::Elf)
        );
        assert_eq!(
            header_evidence(&macho::MH_MAGIC_64.to_le_bytes()),
            HeaderEvidence::Recognized(InputFormat::Macho)
        );
        assert_eq!(
            header_evidence(&coff_header),
            HeaderEvidence::Recognized(InputFormat::Coff)
        );
        assert_eq!(header_evidence(b"not an object"), HeaderEvidence::Unknown);
        assert_eq!(header_evidence(b"BC\xc0\xde"), HeaderEvidence::Bitcode);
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
        assert!(matches!(
            detect(&args.common.inputs, &args.pe.definitions,),
            Detection::Recognized(InputFormat::Coff)
        ));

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
        assert!(matches!(
            detect(&args.common.inputs, &args.pe.definitions,),
            Detection::Recognized(InputFormat::Coff)
        ));
    }

    #[test]
    fn reports_unknown_unreadable_and_ambiguous_inputs_separately() {
        let dir = tempfile::tempdir().unwrap();
        let unknown = dir.path().join("script.ld");
        std::fs::write(&unknown, "SECTIONS {}\n").unwrap();
        let unknown_arg = unknown.display().to_string();
        let std::ops::ControlFlow::Continue(args) =
            bald_args::parse([unknown_arg.as_str()].into_iter()).unwrap()
        else {
            unreachable!()
        };
        assert!(matches!(
            detect(&args.common.inputs, &[]),
            Detection::Unknown { path: Some(path) } if path == unknown
        ));

        let bitcode = dir.path().join("input.bc");
        std::fs::write(&bitcode, b"BC\xc0\xde").unwrap();
        let bitcode_arg = bitcode.display().to_string();
        let std::ops::ControlFlow::Continue(args) =
            bald_args::parse([bitcode_arg.as_str()].into_iter()).unwrap()
        else {
            unreachable!()
        };
        assert!(matches!(
            detect(&args.common.inputs, &[]),
            Detection::AmbiguousBitcode { path } if path == bitcode
        ));

        let missing = dir.path().join("missing.o");
        let missing_arg = missing.display().to_string();
        let std::ops::ControlFlow::Continue(args) =
            bald_args::parse([missing_arg.as_str()].into_iter()).unwrap()
        else {
            unreachable!()
        };
        assert!(matches!(
            detect(&args.common.inputs, &[]),
            Detection::Unreadable(error) if error.path() == missing
        ));
    }
}
