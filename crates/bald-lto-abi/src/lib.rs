//! The values of the GNU linker-plugin API (plugin-api.h) that the host
//! exchanges with a plugin, and the symbol summary a plugin reports for a
//! claimed file. Shared by the plugin host and the resolver that answers it.

use std::ffi::c_int;
#[cfg(unix)]
use std::ffi::{CStr, c_char};

// Symbol kinds (ld_plugin_symbol.def).
pub const LDPK_DEF: u8 = 0;
pub const LDPK_WEAKDEF: u8 = 1;
pub const LDPK_UNDEF: u8 = 2;
pub const LDPK_WEAKUNDEF: u8 = 3;
pub const LDPK_COMMON: u8 = 4;
pub const RANK_WEAK: u8 = 1;
pub const RANK_COMMON: u8 = 2;
pub const RANK_STRONG: u8 = 3;

// Resolutions (ld_plugin_symbol.resolution).
pub const LDPR_UNDEF: c_int = 1;
pub const LDPR_PREVAILING_DEF: c_int = 2;
/// Prevailing definition referenced only by other IR — the plugin owns it and
/// may internalize or dead-strip it if optimization makes it unreachable.
pub const LDPR_PREVAILING_DEF_IRONLY: c_int = 3;
pub const LDPR_PREEMPTED_REG: c_int = 4;
pub const LDPR_PREEMPTED_IR: c_int = 5;
pub const LDPR_RESOLVED_IR: c_int = 6;
pub const LDPR_RESOLVED_EXEC: c_int = 7;
pub const LDPR_RESOLVED_DYN: c_int = 8;
/// Referenced only by IR and dynamic export; omittable definitions may be hidden.
pub const LDPR_PREVAILING_DEF_IRONLY_EXP: c_int = 9;

/// ld_plugin_output_file_type.
pub const LDPO_REL: c_int = 0;
pub const LDPO_EXEC: c_int = 1;
pub const LDPO_DYN: c_int = 2;
pub const LDPO_PIE: c_int = 3;

/// ld_plugin_level: the severity of a plugin message. An error fails the
/// link once the plugin returns; a fatal message ends it on the spot, because
/// the plugin does not expect control back.
pub const LDPL_WARNING: c_int = 1;
pub const LDPL_ERROR: c_int = 2;
pub const LDPL_FATAL: c_int = 3;

/// One symbol reported by the plugin for a claimed file.
pub struct PluginSym {
    pub name: Vec<u8>,
    pub kind: u8,
    pub visibility: u8, // STV_* (already mapped from LDPV_*)
    pub size: u64,
    pub has_comdat: bool,
}

impl PluginSym {
    pub fn definition_rank(&self) -> Option<u8> {
        match self.kind {
            LDPK_DEF => Some(RANK_STRONG),
            LDPK_COMMON => Some(RANK_COMMON),
            LDPK_WEAKDEF => Some(RANK_WEAK),
            _ => None,
        }
    }
}

#[cfg(unix)]
/// Integer and pointer words the message callback forwards to the formatter.
pub type MessageWords = [usize; 8];

/// Format a plugin message with the C library's printf.
///
/// # Safety
/// `format` is a NUL-terminated printf format whose conversions consume
/// only integer or pointer words from `words`, as the plugin's call does.
#[cfg(unix)]
pub unsafe fn format_message(format: *const c_char, words: MessageWords) -> String {
    let [a0, a1, a2, a3, a4, a5, a6, a7] = words;
    let mut buffer = vec![0u8; 256];
    loop {
        // SAFETY: `buffer` is writable for its length; the caller vouches
        // for the format and its arguments.
        let written =
            unsafe { libc::snprintf(buffer.as_mut_ptr().cast(), buffer.len(), format, a0, a1, a2, a3, a4, a5, a6, a7) };
        let Ok(written) = usize::try_from(written) else {
            // SAFETY: as above, the format is NUL-terminated.
            return unsafe { CStr::from_ptr(format) }.to_string_lossy().into_owned();
        };
        if written < buffer.len() {
            buffer.truncate(written);
            return String::from_utf8_lossy(&buffer).into_owned();
        }
        buffer.resize(written + 1, 0);
    }
}

/// The plugin's `onload` declined the link: GCC's does when the driver
/// passed `-fno-use-linker-plugin`.
#[derive(Debug)]
pub struct OnloadFailed {
    pub path: String,
    pub status: c_int,
}

impl std::fmt::Display for OnloadFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: onload failed ({})", self.path, self.status)
    }
}

impl std::error::Error for OnloadFailed {}

#[cfg(test)]
mod tests {
    use super::{LDPK_COMMON, LDPK_DEF, LDPK_UNDEF, LDPK_WEAKDEF, LDPK_WEAKUNDEF};

    #[test]
    fn plugin_symbol_kind_values_match_the_gnu_abi() {
        assert_eq!([LDPK_DEF, LDPK_WEAKDEF, LDPK_UNDEF, LDPK_WEAKUNDEF, LDPK_COMMON,], [0, 1, 2, 3, 4]);
    }

    #[test]
    #[cfg(unix)]
    fn formats_messages_like_printf() {
        let name = c"x.o";
        let format = c"%s: %d %u %x %ld %lu %p %%";
        let words = [name.as_ptr() as usize, -3i32 as u32 as usize, 7, 255, -9i64 as usize, 42, 0, 0];
        // SAFETY: every conversion takes an integer word or a live string.
        let text = unsafe { super::format_message(format.as_ptr(), words) };
        assert!(text.starts_with("x.o: -3 7 ff -9 42 "), "{text}");
        assert!(text.ends_with(" %"), "{text}");
    }
}

/// Settled original symbol facts retained across codegen and archive replay.
/// Backend elimination does not undo definition or weak-reference history.
#[derive(Clone, Debug)]
pub enum CommonProvider {
    Common,
    IrWeak,
    NativeWeak { file: usize },
    Dynamic { library: String },
}
#[derive(Clone, Debug)]
pub struct CommonBinding {
    pub name: Vec<u8>,
    pub provider: CommonProvider,
}
#[derive(Default)]
pub struct IrFacts {
    /// Original LLD COMMON owner exclusion, before native/IR codegen reordering.
    pub common_exclusions: Vec<(Vec<u8>, bool)>,
    pub common_bindings: Vec<CommonBinding>,
    pub definitions: Vec<(Vec<u8>, u8)>,
    /// LLD creates wrapper demands with the binding from before codegen.
    pub strong_wrapped_definitions: Vec<Vec<u8>>,
    /// GNU IR placeholders have no TLS type while pre-codegen references are read.
    pub plugin_definitions: Vec<Vec<u8>>,
    pub weak_undefined: Vec<Vec<u8>>,
    /// Shared providers settle original IR hints, but not new regular ELF demand.
    pub shared_definitions: Vec<Vec<u8>>,
    /// Relocated IR demand can replay only an archive preceding this original DSO.
    pub replayed_shared: Vec<(Vec<u8>, String)>,
    /// GNU reload skips an explicit DSO already named by an earlier DT_NEEDED.
    pub reload_undefined: Vec<(Vec<u8>, String)>,
}
impl IrFacts {
    pub const EMPTY: Self = Self {
        common_exclusions: Vec::new(),
        common_bindings: Vec::new(),
        definitions: Vec::new(),
        strong_wrapped_definitions: Vec::new(),
        plugin_definitions: Vec::new(),
        weak_undefined: Vec::new(),
        shared_definitions: Vec::new(),
        replayed_shared: Vec::new(),
        reload_undefined: Vec::new(),
    };
}

pub mod plugin;
