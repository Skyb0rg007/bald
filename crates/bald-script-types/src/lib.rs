pub mod memory;
use bald_script_sections::Sections;

/// One `INPUT(...)`/`GROUP(...)` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptInput {
    pub path: std::path::PathBuf,
    pub quoted: bool,
    /// The INCLUDE containing this entry; None means the outer script.
    pub include: Option<std::sync::Arc<std::path::Path>>,
    pub as_needed: bool,
    /// Which of the script's `GROUP`s lists it (from one); zero for `INPUT`.
    pub group: u32,
    /// Named under `TARGET(binary)`: a data file, as `-b binary` reads it.
    pub binary: bool,
}

/// One `NOCROSSREFS` / `NOCROSSREFS_TO` command.
#[derive(Debug, Clone)]
pub struct NoCrossRefs {
    /// `NOCROSSREFS_TO`: only references *to* the first section are an
    /// error, and only from the rest.
    pub to_only: bool,
    pub sections: Vec<bald_script_name::Name>,
}

/// Callback used to load a file named by an `INCLUDE` command.
pub type IncludeLoader<'a> = dyn Fn(&std::path::Path) -> bald_error::Result<Vec<u8>> + 'a;

/// One parsed OUTPUT_FORMAT, retaining all alternatives and exact name bytes.
#[derive(Debug, Clone)]
pub struct OutputFormat {
    pub names: Vec<bald_script_name::Name>,
}
impl OutputFormat {
    pub fn uniform(&self) -> bool {
        self.names.iter().all(|name| name == &self.names[0])
    }
    pub fn selected(&self, big: Option<bool>) -> &bald_script_name::Name {
        &self.names[if self.names.len() == 3 {
            match big {
                Some(true) => 1,
                Some(false) => 2,
                None => 0,
            }
        } else {
            0
        }]
    }
    pub fn selected_text(&self, big: Option<bool>) -> bald_error::Result<&str> {
        let bytes = self.selected(big).as_bytes();
        std::str::from_utf8(bytes).map_err(|_| {
            bald_error::categorize(
                bald_error::ErrorKind::InvalidInvocation,
                bald_error::invalid_invocation(format!(
                    "unknown output format `{}`",
                    bytes.escape_ascii()
                )),
            )
        })
    }
}
/// An explicit script's format at a boundary in the top-level input list.
#[derive(Debug, Clone)]
pub struct OutputFormatEvent {
    pub before_input: usize,
    pub format: OutputFormat,
}

/// A parsed linker script.
#[derive(Debug, Default)]
pub struct Script {
    /// `ENTRY(symbol)`.
    pub entry: Option<bald_script_name::Name>,
    /// Legacy text view used during initial argument processing, including
    /// Bald raw-image extensions. `output_formats` retains typed names and
    /// actual encounter positions for first-declaration ELF semantics.
    /// A three-name form is encoded here as "default,big,little".
    pub target_constraints: Vec<String>,
    pub output_formats: Vec<OutputFormatEvent>,
    /// Final GNU OUTPUT_ARCH, separate from OUTPUT_FORMAT.
    pub output_arch: Option<String>,
    pub input_target: Option<bool>,
    /// Unknown GNU TARGET name, diagnosed only for explicitly applied scripts.
    pub invalid_target: Option<String>,
    /// GNU format names containing commas cannot use the encoded triple.
    pub invalid_output_format: Option<String>,
    /// INPUT/GROUP consumed an unsupported GNU TARGET before a later reset.
    pub invalid_input_target: bool,
    /// GNU skipped an invalid unquoted filename byte; implicit recognition fails.
    pub invalid_filename_token: bool,
    /// `OUTPUT("name")`: where to write, when `-o` did not say.
    pub output: Option<std::path::PathBuf>,
    /// Number of preceding INPUT/GROUP entries when the first OUTPUT appeared.
    pub output_after_inputs: usize,
    /// `STARTUP(file)`: an input file, placed before every other.
    pub startup: Option<std::path::PathBuf>,
    /// `EXTERN(sym ...)`: undefined references the link must satisfy.
    pub externs: Vec<bald_script_name::Name>,
    /// `FORCE_COMMON_ALLOCATION`: allocate commons even under `-r`.
    pub force_common: bool,
    /// `FORCE_GROUP_ALLOCATION`: under -r, merge section groups' members
    /// like ordinary sections, which bald does not do.
    pub force_group_allocation: bool,
    /// `INHIBIT_COMMON_ALLOCATION`: the spelling of `--no-define-common`
    /// that lives in a script.
    pub inhibit_common: bool,
    /// The bodies of `VERSION { ... }` commands.
    pub version: Vec<Vec<u8>>,
    /// Checked tokens for GNU positional VERSION, reused after input expansion.
    pub implicit_version: Option<Box<bald_version_script_lex::ImplicitVersion>>,
    /// `NOCROSSREFS` groups the link must check.
    pub no_cross_refs: Vec<NoCrossRefs>,
    /// `INPUT`/`GROUP` file lists, in order.
    pub inputs: Vec<ScriptInput>,
    /// LLD command boundaries at each recursively opened INPUT/GROUP entry.
    pub input_command_ends: Vec<usize>,
    /// `SEARCH_DIR(...)` paths.
    pub search_dirs: Vec<std::path::PathBuf>,
    pub sections: Option<Sections>,
    /// What the script does that GNU ld warns about, for the caller to
    /// report.
    pub warnings: Vec<String>,
    /// Invalid lexer characters are warnings in explicit GNU scripts, but
    /// identify unrecognized input-file formats in assumed positional scripts.
    pub has_invalid_characters: bool,
}

impl Script {
    /// An explicit script can apply its destination without another parse when
    /// no earlier input could supply a preceding LLD OUTPUT directive.
    pub fn take_initial_output(
        &mut self,
        lld: bool,
        pending_inputs: bool,
    ) -> Option<std::path::PathBuf> {
        if !lld || self.output_after_inputs == 0 && !pending_inputs {
            self.output.take()
        } else {
            None
        }
    }

    /// Preserve the first destination and its encounter order among input files.
    pub fn set_output(&mut self, output: std::path::PathBuf) {
        // Both frontends keep the first OUTPUT (Repeated::Output).
        let keep = bald_script_clause_policy::Repeated::Output.keep(false);
        if keep.offer(&mut self.output, output).is_none() {
            self.output_after_inputs = self.inputs.len();
        }
    }
}
