//! MSVC's `/INFERASANLIBS`: `cl /fsanitize=address` objects carry the
//! directive, and link.exe then adds the AddressSanitizer runtime that matches
//! the C runtime in use. Both CRTs take the DLL runtime's import library, and
//! link all of the CRT's thunk library, which registers the runtime through
//! CRT initializers no symbol reaches. The object names the VC AddressSanitizer
//! library itself. `/INFERASANLIBS:NO` on the command line turns this off.
use bald_coff_directive_option::DirectiveOption;
use bald_coff_types::{IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_I386};
use rustc_hash::FxHashSet;

/// The requester `/INFERASANLIBS` libraries report.
pub const SOURCE: &str = "/INFERASANLIBS";

/// What the directive stream says about AddressSanitizer runtimes.
#[derive(Default)]
pub struct Inference {
    /// The machine of the first object that asks.
    requested: Option<u16>,
    disabled: bool,
    /// The first C runtime a `/DEFAULTLIB` names, as `crt_kind` reports it.
    crt: Option<bool>,
}

/// Whether `name` (a library name or path) is a C runtime, and whether that
/// runtime is the DLL one (`msvcrt[d]`) rather than the static one (`libcmt[d]`).
pub fn crt_kind(name: &[u8]) -> Option<bool> {
    let file = name.rsplit(|&byte| byte == b'/' || byte == b'\\').next().unwrap_or(name);
    let stem =
        file.len().checked_sub(4).filter(|&at| file[at..].eq_ignore_ascii_case(b".lib")).map_or(file, |at| &file[..at]);
    let lower = stem.to_ascii_lowercase();
    match lower.as_slice() {
        b"msvcrt" | b"msvcrtd" => Some(true),
        b"libcmt" | b"libcmtd" => Some(false),
        _ => None,
    }
}

impl Inference {
    /// Whether an object or the command line has asked, without `:NO`.
    pub fn requested(&self) -> bool {
        self.requested.is_some() && !self.disabled
    }

    /// Note one directive of an object for `machine` (or of the command line).
    pub fn observe(&mut self, option: &[u8], value: Option<&[u8]>, command_line: bool, machine: u16) {
        if DirectiveOption::InferAsanLibs.is(option) {
            if value.is_some_and(|value| value.eq_ignore_ascii_case(b"no")) {
                self.disabled |= command_line;
            } else if self.requested.is_none() {
                self.requested = Some(machine);
            }
        } else if self.crt.is_none() && DirectiveOption::DefaultLib.is(option) {
            self.crt = value.and_then(crt_kind);
        }
    }

    /// The libraries to request, in order, each with whether to link all of
    /// its members. A command-line request takes the machine from the CRT's
    /// objects, which this stream does not see: x64 unless an i386 object asks.
    pub fn libraries(&self, loaded: &FxHashSet<Vec<u8>>) -> Vec<(String, bool)> {
        let Some(machine) = self.requested.filter(|_| !self.disabled) else {
            return Vec::new();
        };
        let arch = match machine {
            IMAGE_FILE_MACHINE_I386 => "i386",
            IMAGE_FILE_MACHINE_AMD64 | 0 => "x86_64",
            _ => return Vec::new(),
        };
        // An explicitly supplied CRT counts when no directive names one,
        // looked up in a fixed order.
        let explicit = ["msvcrt.lib", "msvcrtd.lib", "libcmt.lib", "libcmtd.lib"]
            .into_iter()
            .find(|name| loaded.contains(name.as_bytes()))
            .and_then(|name| crt_kind(name.as_bytes()));
        let Some(dll) = self.crt.or(explicit) else {
            return Vec::new();
        };
        let thunk = if dll { "dynamic" } else { "static" };
        vec![
            (format!("clang_rt.asan_dynamic-{arch}.lib"), false),
            (format!("clang_rt.asan_{thunk}_runtime_thunk-{arch}.lib"), true),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn libraries(directives: &[(&str, Option<&str>, bool, u16)], loaded: &[&str]) -> Vec<(String, bool)> {
        let mut inference = Inference::default();
        for &(option, value, command_line, machine) in directives {
            inference.observe(option.as_bytes(), value.map(str::as_bytes), command_line, machine);
        }
        inference.libraries(&loaded.iter().map(|name| name.as_bytes().to_vec()).collect())
    }

    #[test]
    fn the_first_crt_selects_the_thunk_and_the_machine_its_architecture() {
        let msvcrt = [("DEFAULTLIB", Some("MSVCRT"), false, IMAGE_FILE_MACHINE_AMD64)];
        let ask = ("InferAsanLibs", None, false, IMAGE_FILE_MACHINE_AMD64);
        assert_eq!(
            libraries(&[msvcrt[0], ("defaultlib", Some("libcmt.lib"), false, 0), ask], &[]),
            [
                ("clang_rt.asan_dynamic-x86_64.lib".to_string(), false),
                ("clang_rt.asan_dynamic_runtime_thunk-x86_64.lib".to_string(), true)
            ]
        );
        let i386 = ("inferasanlibs", None, false, IMAGE_FILE_MACHINE_I386);
        assert_eq!(
            libraries(&[("defaultlib", Some("LIBCMTD"), false, IMAGE_FILE_MACHINE_I386), i386], &[]),
            [
                ("clang_rt.asan_dynamic-i386.lib".to_string(), false),
                ("clang_rt.asan_static_runtime_thunk-i386.lib".to_string(), true)
            ]
        );
        // An explicit CRT input stands in for a directive.
        assert_eq!(libraries(&[ask], &["kernel32.lib", "msvcrtd.lib"]).len(), 2);
    }

    #[test]
    fn nothing_is_inferred_without_a_request_a_crt_or_a_known_machine_or_after_no() {
        let msvcrt = ("defaultlib", Some("msvcrt"), false, IMAGE_FILE_MACHINE_AMD64);
        let ask = ("inferasanlibs", None, false, IMAGE_FILE_MACHINE_AMD64);
        assert!(libraries(&[msvcrt], &["msvcrt.lib"]).is_empty());
        assert!(libraries(&[ask, ("defaultlib", Some("oldnames"), false, 0)], &["kernel32.lib"]).is_empty());
        assert!(libraries(&[msvcrt, ("inferasanlibs", None, false, 0xaa64)], &[]).is_empty());
        // Only the command line's :NO overrides an object's request.
        assert!(libraries(&[("inferasanlibs", Some("no"), true, 0), msvcrt, ask], &[]).is_empty());
        assert_eq!(libraries(&[("inferasanlibs", Some("NO"), false, 0), msvcrt, ask], &[]).len(), 2);
        // The command line can ask on its own.
        assert_eq!(libraries(&[("inferasanlibs", None, true, 0), msvcrt], &[]).len(), 2);
    }

    #[test]
    fn crt_names_ignore_case_directories_and_the_lib_extension() {
        assert_eq!(crt_kind(b"C:\\VC\\lib\\x64\\MSVCRT.LIB"), Some(true));
        assert_eq!(crt_kind(b"/sdk/libcmtd"), Some(false));
        assert_eq!(crt_kind(b"msvcrt.lib.bak"), None);
        assert_eq!(crt_kind(b"ucrt.lib"), None);
    }
}
