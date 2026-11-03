//! GNU CTF linking is delegated to the same libctf merger as GNU ld. The
//! library is loaded only when selected objects actually carry CTF.
use anyhow::{Context, Result, ensure};
use bald_dynamic_library::library::DynamicLibrary;
use bald_input_storage::LinkStorage;
use bald_input_types::FileRef;
use std::ffi::{CString, c_char, c_int, c_void};
use std::path::Path;

#[repr(C)]
struct Section {
    name: *const c_char,
    data: *const c_void,
    size: usize,
    entsize: usize,
}

pub fn merge<'link>(storage: &'link LinkStorage, files: &mut [FileRef<'link>]) -> Result<()> {
    if !files.iter().any(|file| file.name_flags.ctf()) {
        return Ok(());
    }
    let mut inputs = Vec::new();
    for (fi, file) in files.iter().enumerate().filter(|(_, file)| file.name_flags.ctf()) {
        for (si, header) in file.sections.iter().enumerate() {
            if file.section_name(header) == b".ctf" && header.sh_flags & bald_elf_types::SHF_EXCLUDE == 0 {
                inputs.push((fi, si));
            }
        }
    }
    if inputs.len() < 2 {
        return Ok(());
    }
    let library = ["libctf.so.0", "libctf-nobfd.so.0", "libctf.dylib", "libctf-0.dll"]
        .iter()
        .find_map(|path| DynamicLibrary::open(Path::new(path)).ok())
        .context("merging .ctf requires GNU libctf")?;
    // SAFETY: each symbol uses the public GNU ctf-api.h ABI. The library,
    // input buffers, names and section descriptors outlive every CTF handle.
    unsafe {
        macro_rules! function {
            ($name:literal, $ty:ty) => {{
                let pointer = library.symbol(concat!($name, "\0").as_ptr().cast());
                ensure!(!pointer.is_null(), "libctf is missing {}", $name);
                std::mem::transmute::<*mut c_void, $ty>(pointer)
            }};
        }
        let create = function!("ctf_create", unsafe extern "C" fn(*mut c_int) -> *mut c_void);
        let open = function!(
            "ctf_arc_bufopen",
            unsafe extern "C" fn(*const Section, *const Section, *const Section, *mut c_int) -> *mut c_void
        );
        let add = function!("ctf_link_add_ctf", unsafe extern "C" fn(*mut c_void, *mut c_void, *const c_char) -> c_int);
        let link = function!("ctf_link", unsafe extern "C" fn(*mut c_void, c_int) -> c_int);
        let write = function!("ctf_link_write", unsafe extern "C" fn(*mut c_void, *mut usize, usize) -> *mut u8);
        let close = function!("ctf_dict_close", unsafe extern "C" fn(*mut c_void));
        let arc_close = function!("ctf_arc_close", unsafe extern "C" fn(*mut c_void));
        let mut error = 0;
        let output = create(&mut error);
        ensure!(!output.is_null(), "cannot create CTF dictionary: error {error}");
        let result = (|| -> Result<Vec<u8>> {
            for &(fi, si) in &inputs {
                let bytes = files[fi].section_bytes(si)?;
                let section =
                    Section { name: c".ctf".as_ptr(), data: bytes.as_ptr().cast(), size: bytes.len(), entsize: 0 };
                let archive = open(&section, std::ptr::null(), std::ptr::null(), &mut error);
                ensure!(!archive.is_null(), "{}: cannot read CTF: error {error}", files[fi].name);
                let name = CString::new(files[fi].name.as_bytes())?;
                if add(output, archive, name.as_ptr()) != 0 {
                    arc_close(archive);
                    anyhow::bail!("{}: cannot add CTF dictionary", files[fi].name);
                }
            }
            // Keep name-indexed object/function tables: final ELF symbol indices
            // are assigned later. Consumers can resolve these names directly.
            const CTF_LINK_NO_FILTER_REPORTED_SYMS: c_int = 0x10;
            ensure!(link(output, CTF_LINK_NO_FILTER_REPORTED_SYMS) == 0, "cannot merge CTF dictionaries");
            let mut size = 0;
            let bytes = write(output, &mut size, usize::MAX);
            ensure!(!bytes.is_null(), "cannot serialize merged CTF dictionary");
            let data = std::slice::from_raw_parts(bytes, size).to_vec();
            libc::free(bytes.cast());
            Ok(data)
        })();
        close(output);
        let data = result?;
        let bytes = storage.with_arena(|arena| arena.copy_slice(&data));
        for (index, &(fi, si)) in inputs.iter().enumerate() {
            let mut object = (*files[fi]).clone();
            let mut sections = object.sections.to_vec();
            let replacement: &'link [u8] = if index == 0 { bytes } else { &[] };
            object.copied_bytes = object.copied_bytes.saturating_sub(sections[si].sh_size) + replacement.len() as u64;
            sections[si].sh_size = replacement.len() as u64;
            let mut data = object.decompressed.cloned().unwrap_or_default();
            data.insert(si as u32, (replacement, 1));
            object.decompressed = Some(storage.retain_borrowed(data));
            object.sections = storage.retain_borrowed(sections);
            files[fi] = storage.retain_borrowed(object);
        }
    }
    Ok(())
}
