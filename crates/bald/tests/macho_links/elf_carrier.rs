#![cfg(target_os = "linux")]
//! Runs a linked Mach-O image's own instructions and data under Linux: its
//! file-backed segments, rewrapped as a freestanding ELF entered at one of
//! its symbols, run natively, under user-mode QEMU or else by
//! scripts/execute-elf-probe.py. This checks load and address semantics,
//! not the Darwin loader ABI.

use bald_test_support_base::elf_tools::available;
use bald_test_support_macho::image::segments;
use bald_test_support_macho::lld_pairs::Image;
use std::ffi::OsString;
use std::io::ErrorKind;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

/// Where the carrier maps the image's address zero.
const BASE: u64 = 0x40_0000;

/// The ELF carrier of `image`, entered at `entry`.
fn carrier(image: &Path, entry: &str, arch: &str) -> Vec<u8> {
    let parsed = Image::read(image);
    let mut data = vec![0u8; 4096];
    let mut headers = Vec::new();
    for segment in segments(&parsed.data).into_iter().filter(|s| s.filesize != 0) {
        while data.len() as u64 % 4096 != segment.vmaddr % 4096 {
            data.push(0);
        }
        let offset = data.len() as u64;
        let prot = segment.initprot;
        let flags = [(1, 4), (2, 2), (4, 1)].iter().filter(|(vm, _)| prot & vm != 0).map(|(_, elf)| elf).sum::<u32>();
        let memsz = if prot & 2 != 0 { segment.vmsize } else { segment.filesize };
        let mut header = [1u32, flags].map(u32::to_le_bytes).concat();
        for word in [offset, segment.vmaddr + BASE, segment.vmaddr + BASE, segment.filesize, memsz, 4096] {
            header.extend(word.to_le_bytes());
        }
        headers.push(header);
        data.extend(&parsed.data[segment.fileoff as usize..][..segment.filesize as usize]);
    }
    let mut elf = b"\x7fELF\x02\x01\x01".to_vec();
    elf.resize(16, 0);
    elf.extend(2u16.to_le_bytes());
    elf.extend(if arch == "arm64" { 183u16 } else { 62 }.to_le_bytes());
    elf.extend(1u32.to_le_bytes());
    elf.extend((parsed.value(entry) + BASE).to_le_bytes());
    elf.extend(64u64.to_le_bytes());
    elf.extend(0u64.to_le_bytes());
    elf.extend(0u32.to_le_bytes());
    for half in [64u16, 56, headers.len() as u16, 64, 0, 0] {
        elf.extend(half.to_le_bytes());
    }
    data[..64].copy_from_slice(&elf);
    for (i, header) in headers.iter().enumerate() {
        data[64 + 56 * i..][..56].copy_from_slice(header);
    }
    data
}

/// The program and arguments ahead of the carrier that run it for `arch`
/// on this host (none natively), or none at all (said with a `skipping:`
/// line).
fn runner(arch: &str) -> Option<Vec<OsString>> {
    let host = if cfg!(target_arch = "aarch64") {
        "arm64"
    } else if cfg!(target_arch = "x86_64") {
        "x86_64"
    } else {
        ""
    };
    let native = arch == host;
    if native {
        return Some(Vec::new());
    }
    let names =
        if arch == "arm64" { ["qemu-aarch64-static", "qemu-aarch64"] } else { ["qemu-x86_64-static", "qemu-x86_64"] };
    if let Some(qemu) = names.into_iter().find(|name| available(name)) {
        return Some(vec![qemu.into()]);
    }
    if bald_test_support_python::available() {
        let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/execute-elf-probe.py");
        let uv = bald_test_support_python::uv();
        let program = std::iter::once(uv.get_program()).chain(uv.get_args()).map(OsString::from);
        let run = ["run", "--managed-python", "--script"].map(OsString::from);
        return Some(program.chain(run).chain([script.into()]).collect());
    }
    eprintln!("skipping: no way to run an {arch} ELF carrier (no native host, qemu or uv)");
    None
}

/// Run `image` from `entry` as a Linux ELF written in `dir`; it must exit
/// with 42.
pub(crate) fn run_carrier(image: &Path, entry: &str, arch: &str, dir: &Path) {
    let Some(prefix) = runner(arch) else {
        return;
    };
    let path = dir.join(format!("carrier-{arch}"));
    std::fs::write(&path, carrier(image, entry, arch)).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    let mut command = match prefix.split_first() {
        Some((program, arguments)) => {
            let mut command = Command::new(program);
            command.args(arguments).arg(&path);
            command
        }
        None => Command::new(&path),
    };
    let mut attempts = 0;
    let output = loop {
        match command.output() {
            Err(error) if error.kind() == ErrorKind::ExecutableFileBusy && attempts < 50 => {
                attempts += 1;
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            result => break result.unwrap(),
        }
    };
    assert_eq!(
        output.status.code(),
        Some(42),
        "{} from {entry}: {}",
        image.display(),
        String::from_utf8_lossy(&output.stderr)
    );
}
