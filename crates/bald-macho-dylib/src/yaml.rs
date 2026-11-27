use anyhow::{Context, Result, bail};
use bald_macho_tbd_syntax::documents::{Boundary, Documents};
use bald_macho_tbd_syntax::schema::SymbolKey as Key;
use bald_macho_tbd_syntax::{objc_name, tbd_list, tbd_records, tbd_unquote};
use std::ops::Range;

use crate::{Inlined, MachoDylib, reexports};

/// The block of a document the records are in.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Section {
    Other,
    /// `allowable-clients:` or `allowed-clients:`.
    Clients,
    /// `exports:` or `reexports:`.
    Exports,
    /// `reexported-libraries:` lists library PATHS, not symbols, so it
    /// does not join the exports blocks.
    ReexportedLibraries,
}

/// What the stub's documents add to, in document order.
#[derive(Default)]
struct Lists {
    exports: Vec<Vec<u8>>,
    weak_exports: Vec<Vec<u8>>,
    thread_local_exports: Vec<Vec<u8>>,
    reexported: Vec<String>,
    allowable_clients: Vec<String>,
}

/// One `- ` entry: whether it applies, and the clients state before it, so
/// an entry for no target can take its clients back.
#[derive(Clone, Copy)]
struct Entry {
    live: bool,
    clients_live: bool,
    clients_start: usize,
    clients_policy: bool,
}

/// The document being read.
struct Document {
    /// Where its exports start, its versions and whether it names
    /// allowable clients.
    inlined: Inlined,
    install_name: Option<String>,
    live: bool,
    tls_start: usize,
    reexport_start: usize,
    /// Which spelling the objc-class lists use: see `objc_name`.
    tbd_version: u32,
    schema_section: bald_macho_tbd_syntax::schema::Section,
    section: Section,
    entry: Entry,
}

impl Document {
    fn new(lists: &Lists, tbd_version: u32) -> Self {
        let inlined = Inlined {
            exports: lists.exports.len()..0,
            weak_exports: lists.weak_exports.len()..0,
            compatibility_version: 0x1_0000,
            current_version: 0x1_0000,
            ..Inlined::default()
        };
        let mut document = Self {
            inlined,
            install_name: None,
            live: true,
            tls_start: lists.thread_local_exports.len(),
            reexport_start: lists.reexported.len(),
            tbd_version,
            schema_section: bald_macho_tbd_syntax::schema::Section::Root,
            section: Section::Other,
            entry: Entry { live: true, clients_live: true, clients_start: 0, clients_policy: false },
        };
        document.start_entry(lists);
        document
    }

    fn start_entry(&mut self, lists: &Lists) {
        self.entry = Entry {
            live: true,
            clients_live: true,
            clients_start: lists.allowable_clients.len(),
            clients_policy: self.inlined.allowable_clients,
        };
    }

    /// Take back what an entry for no target added to the clients.
    fn drop_entry_clients(&mut self, lists: &mut Lists) {
        lists.allowable_clients.truncate(self.entry.clients_start);
        self.inlined.allowable_clients = self.entry.clients_policy;
    }

    /// Document `index` read to its end: drop it if it does not apply,
    /// else record it as the root or an inlined library.
    fn close(self, index: usize, lists: &mut Lists, stub: &mut Stub) {
        if !self.live {
            lists.exports.truncate(self.inlined.exports.start);
            lists.weak_exports.truncate(self.inlined.weak_exports.start);
            lists.thread_local_exports.truncate(self.tls_start);
            lists.reexported.truncate(self.reexport_start);
        }
        let Some(name) = self.install_name else {
            return;
        };
        if index == 0 {
            stub.install_name = Some(name);
            stub.root_reexported = std::mem::take(&mut lists.reexported);
        } else if self.live {
            stub.child_ranges.push(self.reexport_start..lists.reexported.len());
            let mut inlined = self.inlined;
            inlined.install_name = name;
            inlined.exports.end = lists.exports.len();
            inlined.weak_exports.end = lists.weak_exports.len();
            stub.inlined.push(inlined);
        }
    }
}

/// What the closed documents made of the stub.
#[derive(Default)]
struct Stub {
    install_name: Option<String>,
    root_reexported: Vec<String>,
    child_ranges: Vec<Range<usize>>,
    inlined: Vec<Inlined>,
}

#[inline(never)]
pub(crate) fn parse_records<const EXPORTS: bool>(
    text: &str,
    arch: Option<&str>,
    keep: &dyn Fn(&[u8]) -> bool,
    implicit: bool,
) -> Result<MachoDylib> {
    let policy = bald_macho_tbd_policy::Yaml::new(text, arch, implicit);
    let mut app_extension_unsafe = false;
    let mut lists = Lists::default();
    let mut stub = Stub::default();
    let mut documents = Documents::default();
    let mut document = Document::new(&lists, 4);
    // None until the first document states one; a stub that says nothing
    // means 1.0.0, which is what ld64 records.
    let mut tbd_compat: Option<u32> = None;
    let mut tbd_current: Option<u32> = None;
    for raw in tbd_records(text) {
        let line = raw.trim_end_matches([' ', '\t']);
        let closes = match documents.advance(line) {
            Boundary::Blank | Boundary::End => continue,
            Boundary::Body => None,
            Boundary::Implicit => {
                document.tbd_version = 1;
                None
            }
            Boundary::Explicit { closes } | Boundary::AfterEnd { closes } => Some(closes),
        };
        if let Some(closes) = closes {
            // An untagged `---` is TAPI v1. `--- !tapi-tbd-v2` / `-v3` name
            // theirs; a bare `--- !tapi-tbd` has it in `tbd-version:` below.
            let mut tbd_version = if line.contains("!tapi-tbd") { 4 } else { 1 };
            if let Some(v) = line.split("!tapi-tbd-v").nth(1)
                && let Ok(n) = v.trim().parse::<u32>()
            {
                tbd_version = n;
            }
            if let Some(index) = closes {
                document.close(index, &mut lists, &mut stub);
            }
            document = Document::new(&lists, tbd_version);
            if line.starts_with("---") {
                continue;
            }
        }
        let Some(doc_index) = documents.current() else {
            continue;
        };
        let root = doc_index == 0;
        let trimmed = line.trim_start();
        let top_level = !line.starts_with(' ') && !trimmed.starts_with('-');
        if top_level {
            if root && let Some(flags) = trimmed.strip_prefix("flags:") {
                app_extension_unsafe = tbd_list(flags).any(|flag| flag == "not_app_extension_safe");
            }
            if let Some((key, _)) = trimmed.split_once(':') {
                bald_macho_tbd_syntax::schema::key(
                    document.tbd_version,
                    bald_macho_tbd_syntax::schema::Section::Root,
                    key,
                )?;
                document.schema_section = bald_macho_tbd_syntax::schema::Section::of(key)
                    .unwrap_or(bald_macho_tbd_syntax::schema::Section::Root);
            }
            document.start_entry(&lists);
            document.section = match trimmed {
                "exports:" | "reexports:" => Section::Exports,
                "reexported-libraries:" => Section::ReexportedLibraries,
                _ if trimmed.starts_with("allowable-clients:") || trimmed.starts_with("allowed-clients:") => {
                    Section::Clients
                }
                _ => Section::Other,
            };
            if document.section == Section::Clients {
                let value = trimmed.split_once(':').unwrap().1;
                document.inlined.allowable_clients |= value.trim_ascii_start().starts_with('[');
                if root && document.live {
                    lists.allowable_clients.extend(tbd_list(value).map(str::to_owned));
                }
            }
            if let Some(v) = trimmed.strip_prefix("tbd-version:")
                && let Ok(n) = v.trim().parse::<u32>()
            {
                document.tbd_version = n;
            }
            if let Some(v) = trimmed.strip_prefix("targets:").or_else(|| trimmed.strip_prefix("archs:")) {
                document.live &= policy.matches(v, doc_index);
                if root && !document.live {
                    bail!("text stub is incompatible with architecture {}", arch.unwrap_or_default());
                }
            }
            if let Some(v) = trimmed.strip_prefix("platform:")
                && let Some((_, platform)) = arch.and_then(|a| a.split_once('-'))
                && !policy.platform(tbd_unquote(v), doc_index)
            {
                if root {
                    bail!("text stub is incompatible with platform {platform}");
                }
                document.live = false;
            }
            if let Some(v) = trimmed.strip_prefix("install-name:") {
                document.install_name = Some(tbd_unquote(v).to_string());
            }
            if let Some(v) = trimmed.strip_prefix("current-version:") {
                document.inlined.current_version =
                    bald_macho_tbd_syntax::parse_version(v).context("invalid current-version")?;
                if root {
                    tbd_current = Some(document.inlined.current_version);
                }
            }
            if let Some(v) = trimmed.strip_prefix("compatibility-version:") {
                document.inlined.compatibility_version =
                    bald_macho_tbd_syntax::parse_version(v).context("invalid compatibility-version")?;
                if root {
                    tbd_compat = Some(document.inlined.compatibility_version);
                }
            }
            continue;
        }
        if document.section != Section::Exports
            && let Some((key, _)) = trimmed.strip_prefix("- ").unwrap_or(trimmed).split_once(':')
        {
            bald_macho_tbd_syntax::schema::key(document.tbd_version, document.schema_section, key.trim())?;
        }
        // Entries start with "- "; keys may sit on the same line as the dash.
        if trimmed.starts_with("- ") {
            document.start_entry(&lists);
        }
        let body = trimmed.strip_prefix("- ").unwrap_or(trimmed);
        let Some((key, value)) = body.split_once(':') else {
            continue;
        };
        match document.section {
            Section::Other => {}
            Section::Clients => match key.trim() {
                // Nonempty targets remain library-wide, including foreign ones.
                "targets" | "archs" => {
                    document.entry.live = tbd_list(value).next().is_some();
                    if !document.entry.live {
                        document.drop_entry_clients(&mut lists);
                    }
                }
                "clients" if document.live && document.entry.live => {
                    document.inlined.allowable_clients = true;
                    if root {
                        lists.allowable_clients.extend(tbd_list(value).map(str::to_owned));
                    }
                }
                _ => {}
            },
            Section::ReexportedLibraries => match key.trim() {
                "targets" | "archs" => document.entry.live = policy.matches(value, doc_index),
                "libraries" if document.live && document.entry.live => {
                    lists.reexported.extend(tbd_list(value).map(str::to_string))
                }
                _ => {}
            },
            Section::Exports => {
                export_field::<EXPORTS>(&mut document, &mut lists, &policy, keep, doc_index, key, value)?
            }
        }
    }
    if let Some(index) = documents.current() {
        document.close(index, &mut lists, &mut stub);
    }

    let install_name = stub.install_name.ok_or_else(|| anyhow::anyhow!("text stub has no install-name"))?;
    let Lists { exports, weak_exports, thread_local_exports, mut reexported, allowable_clients } = lists;
    let mut dylib = MachoDylib {
        app_extension_unsafe,
        warnings: Vec::new(),
        dead_strippable: false,
        thread_local_exports,
        reexported: stub.root_reexported,
        install_name,
        own_exports: exports.len(),
        exports,
        weak_exports,
        compatibility_version: tbd_compat.unwrap_or(0x1_0000),
        current_version: tbd_current.unwrap_or(0x1_0000),
        inlined: stub.inlined,
        allowable_clients,
    };
    reexports::resolve(&mut dylib, &mut reexported, &stub.child_ranges);
    Ok(dylib)
}

/// One `key: value` field of an exports entry.
fn export_field<const EXPORTS: bool>(
    document: &mut Document,
    lists: &mut Lists,
    policy: &bald_macho_tbd_policy::Yaml<'_>,
    keep: &dyn Fn(&[u8]) -> bool,
    doc_index: usize,
    key: &str,
    value: &str,
) -> Result<()> {
    let tbd_version = document.tbd_version;
    let field = bald_macho_tbd_syntax::schema::symbol(tbd_version, key.trim())
        .ok_or_else(|| anyhow::anyhow!("unknown key `{}` in TBD v{tbd_version} exports", key.trim()))?;
    let live = document.live && document.entry.live;
    let root = doc_index == 0;
    match field {
        Key::Targets => {
            document.entry.live = policy.matches(value, doc_index);
            document.entry.clients_live = tbd_list(value).next().is_some();
            if !document.entry.clients_live {
                document.drop_entry_clients(lists);
            }
        }
        Key::Clients if document.live && document.entry.clients_live => {
            document.inlined.allowable_clients = true;
            if root {
                lists.allowable_clients.extend(tbd_list(value).map(str::to_owned));
            }
        }
        // TAPI v1-v3 list re-exported libraries inside the exports
        // entries; v4 moved them to `reexported-libraries`.
        Key::Reexports if live => lists.reexported.extend(tbd_list(value).map(str::to_string)),
        Key::Weak if live => {
            for name in tbd_list(value) {
                lists.weak_exports.push(name.as_bytes().to_vec());
                if name.starts_with("$ld$") || (EXPORTS && keep(name.as_bytes())) {
                    lists.exports.push(name.as_bytes().to_vec());
                }
            }
        }
        Key::Symbols | Key::Tls if live => {
            for name in tbd_list(value) {
                if name.starts_with("$ld$") || (EXPORTS && keep(name.as_bytes())) {
                    if field == Key::Tls {
                        lists.thread_local_exports.push(name.as_bytes().to_vec());
                    }
                    lists.exports.push(name.as_bytes().to_vec());
                }
            }
        }
        Key::Classes if live && EXPORTS => {
            for name in tbd_list(value) {
                let name = objc_name(name, tbd_version);
                for v in
                    [format!("_OBJC_CLASS_$_{name}").into_bytes(), format!("_OBJC_METACLASS_$_{name}").into_bytes()]
                {
                    if keep(&v) {
                        lists.exports.push(v);
                    }
                }
            }
        }
        Key::Ivars | Key::Eh if live && EXPORTS => {
            let prefix = if field == Key::Ivars { "_OBJC_IVAR_$_" } else { "_OBJC_EHTYPE_$_" };
            for name in tbd_list(value) {
                let v = format!("{prefix}{}", objc_name(name, tbd_version)).into_bytes();
                if keep(&v) {
                    lists.exports.push(v);
                }
            }
        }
        Key::Clients | Key::Reexports | Key::Weak | Key::Symbols | Key::Tls | Key::Classes | Key::Ivars | Key::Eh => {}
    }
    Ok(())
}
