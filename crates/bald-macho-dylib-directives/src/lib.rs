//! `$ld$` directives in a dylib's exports, which change what the library
//! exports, or under which install name, for one deployment target, as
//! ld64 and lld's `DylibFile::handleLDSymbol` apply them.

use bald_macho_dylib::MachoDylib;
use rustc_hash::FxHashSet;
use std::ops::Range;

/// The target the directives are matched against: its `PLATFORM_*` number
/// and minimum OS version, packed like a dylib version.
#[derive(Clone, Copy)]
pub struct Target {
    pub platform: u32,
    pub min_os: u32,
}

/// What a `$ld$<action>$...` directive does.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Action {
    Hide,
    Add,
    InstallName,
    Previous,
}

impl Action {
    fn of(action: &str) -> Option<Self> {
        Some(match action {
            "hide" => Self::Hide,
            "add" => Self::Add,
            "install_name" => Self::InstallName,
            "previous" => Self::Previous,
            _ => return None,
        })
    }
}

/// A dotted version packed into 16 major, 8 minor and 8 patch bits.
fn version(text: &str) -> Option<u32> {
    let mut parts = text.split('.');
    let mut field = |max: u32| match parts.next() {
        None => Some(0),
        Some(part) => part.parse::<u32>().ok().filter(|&n| n <= max),
    };
    let packed = (field(0xffff)? << 16) | (field(0xff)? << 8) | field(0xff)?;
    parts.next().is_none().then_some(packed)
}

/// `os<version>$<rest>` when the version is the target's.
fn for_target(text: &str, target: Target) -> Option<&str> {
    let (condition, rest) = text.strip_prefix("os")?.split_once('$')?;
    (version(condition)? == target.min_os).then_some(rest)
}

/// Apply `dylib`'s `$ld$` directives for `target` and drop them from its
/// exports: `hide` drops a name, `add` adds one, `install_name` and a
/// `previous` without a symbol rename the library (or the inlined library
/// listing it), and a `previous` with one moves that name to the library
/// it names, returned as libraries of their own. Costs a prefix check per
/// export when there are none.
pub fn apply(dylib: &mut MachoDylib, target: Target) -> Vec<MachoDylib> {
    apply_with_hidden(dylib, target).0
}

/// Also retain suppressed names for re-exports loaded after the directives.
pub fn apply_with_hidden(dylib: &mut MachoDylib, target: Target) -> (Vec<MachoDylib>, FxHashSet<Vec<u8>>) {
    if !dylib.exports.iter().any(|name| name.starts_with(b"$ld$")) {
        return (Vec::new(), FxHashSet::default());
    }
    let mut hidden: FxHashSet<Vec<u8>> = FxHashSet::default();
    let mut added: Vec<(usize, Vec<u8>)> = Vec::new();
    let mut moved: Vec<MachoDylib> = Vec::new();
    // Which document lists the export: None for the library's own.
    let document =
        |dylib: &MachoDylib, index: usize| (dylib.inlined.iter()).position(|inlined| inlined.exports.contains(&index));
    for index in 0..dylib.exports.len() {
        let Some(directive) = dylib.exports[index].strip_prefix(b"$ld$") else {
            continue;
        };
        // Stubs such as Foundation's carry tens of thousands of `previous`
        // directives, nearly all for other versions: skip those unparsed.
        if let Some(rest) = directive.strip_prefix(b"previous$")
            && !previous_may_apply(rest, target)
        {
            continue;
        }
        let Ok(directive) = std::str::from_utf8(directive) else {
            continue;
        };
        let directive = directive.to_owned();
        // Unknown actions are only dropped from the exports, as ld64 drops them.
        let Some((action, rest)) = directive.split_once('$').and_then(|(a, rest)| Some((Action::of(a)?, rest))) else {
            continue;
        };
        let doc = document(dylib, index);
        if let Some(field) = invalid_version(action, rest, target) {
            dylib.warnings.push(format!(
                "{}: failed to parse {field} version, symbol '$ld${directive}' ignored",
                dylib.install_name
            ));
            continue;
        }
        match action {
            Action::Hide => {
                let name = if rest.starts_with("os") { for_target(rest, target) } else { Some(rest) };
                hidden.extend(name.map(|name| name.as_bytes().to_vec()));
            }
            Action::Add => added.extend(for_target(rest, target).map(|name| (index, name.into()))),
            Action::InstallName => {
                if let Some(name) = for_target(rest, target) {
                    match doc {
                        Some(doc) => dylib.inlined[doc].install_name = name.into(),
                        None => dylib.install_name = name.into(),
                    }
                }
            }
            Action::Previous => previous(dylib, doc, rest, target, &mut hidden, &mut moved),
        }
    }
    let add_at: Vec<usize> = added.iter().map(|(index, _)| *index).collect();
    let mut names = added.into_iter().map(|(_, name)| name);
    let exports = std::mem::take(&mut dylib.exports);
    let mut kept = Vec::with_capacity(exports.len());
    // Each old index's position in the new list, and the new length.
    let mut map = Vec::with_capacity(exports.len() + 1);
    for (index, name) in exports.into_iter().enumerate() {
        map.push(kept.len());
        if add_at.contains(&index) {
            kept.extend(names.next());
        }
        if !name.starts_with(b"$ld$") && !hidden.contains(&name) {
            kept.push(name);
        }
    }
    map.push(kept.len());
    dylib.exports = kept;
    let remap = |range: &Range<usize>, map: &[usize]| map[range.start]..map[range.end];
    dylib.own_exports = map[dylib.own_exports.min(map.len() - 1)];
    let weak = std::mem::take(&mut dylib.weak_exports);
    let mut weak_map = Vec::with_capacity(weak.len() + 1);
    for name in weak {
        weak_map.push(dylib.weak_exports.len());
        if !hidden.contains(&name) {
            dylib.weak_exports.push(name);
        }
    }
    weak_map.push(dylib.weak_exports.len());
    for inlined in &mut dylib.inlined {
        inlined.exports = remap(&inlined.exports, &map);
        inlined.weak_exports = remap(&inlined.weak_exports, &weak_map);
    }
    (moved, hidden)
}

// VersionTuple accepts up to four decimal components, with unsigned wrapping.
// Do not diagnose valid versions merely because they exceed our packed format.
fn valid_version(text: &str) -> bool {
    text.split('.').count() <= 4
        && text.split('.').all(|field| !field.is_empty() && field.bytes().all(|b| b.is_ascii_digit()))
}

fn invalid_version(action: Action, rest: &str, target: Target) -> Option<&'static str> {
    match action {
        Action::InstallName => {
            let condition = rest.split('$').next().unwrap_or("");
            (!condition.strip_prefix("os").is_some_and(valid_version)).then_some("os")
        }
        Action::Hide if rest.starts_with("os") => {
            (!valid_version(rest[2..].split('$').next().unwrap_or(""))).then_some("hidden")
        }
        Action::Previous => {
            let fields: Vec<_> = rest.splitn(6, '$').collect();
            if fields.get(2).and_then(|p| p.parse::<u32>().ok()) != Some(target.platform) {
                return None;
            }
            for (index, name) in [(3, "start"), (4, "end")] {
                if !fields.get(index).is_some_and(|v| valid_version(v)) {
                    return Some(name);
                }
            }
            if let (Some(start), Some(end)) = (version(fields[3]), version(fields[4]))
                && (target.min_os < start || target.min_os >= end)
            {
                return None;
            }
            (!fields[1].is_empty() && !valid_version(fields[1])).then_some("compatibility")
        }
        Action::Hide | Action::Add => None,
    }
}

/// Whether a `previous` directive can act or warn for `target`: not when
/// it names another platform, or valid versions whose range excludes the
/// target, which `invalid_version` and `previous` both pass over.
fn previous_may_apply(rest: &[u8], target: Target) -> bool {
    // `rest` is `name$compatibility$platform$start$end$symbol$`. Its fields
    // are found by their `$`s, as `splitn(6, '$')` splits them, not read as
    // text: Foundation's stub has tens of thousands.
    let mut dollars = memchr::memchr_iter(b'$', rest);
    let (Some(_), Some(compatibility_end)) = (dollars.next(), dollars.next()) else {
        return false;
    };
    let ends = [dollars.next(), dollars.next(), dollars.next()];
    let field = |after: usize, end: Option<usize>| &rest[after + 1..end.unwrap_or(rest.len())];
    if parse_u32(field(compatibility_end, ends[0])) != Some(target.platform) {
        return false;
    }
    let start = ends[0].map(|after| field(after, ends[1]));
    let end = ends[1].map(|after| field(after, ends[2]));
    match (start.and_then(packed_version), end.and_then(packed_version)) {
        (Some(start), Some(end)) => start <= target.min_os && target.min_os < end,
        _ => true,
    }
}

/// `str::parse::<u32>`, on bytes: an optional `+`, then decimal digits.
fn parse_u32(text: &[u8]) -> Option<u32> {
    let digits = text.strip_prefix(b"+").unwrap_or(text);
    if digits.is_empty() {
        return None;
    }
    digits.iter().try_fold(0u32, |value, &byte| {
        byte.is_ascii_digit().then_some(())?;
        value.checked_mul(10)?.checked_add(u32::from(byte - b'0'))
    })
}

/// `version` of a field `valid_version` accepts, on bytes.
fn packed_version(text: &[u8]) -> Option<u32> {
    let mut parts = text.split(|&byte| byte == b'.');
    let mut field = |max: u32| match parts.next() {
        None => Some(0),
        Some(part) => {
            (!part.is_empty() && part.iter().all(u8::is_ascii_digit)).then_some(())?;
            parse_u32(part).filter(|&n| n <= max)
        }
    };
    let packed = (field(0xffff)? << 16) | (field(0xff)? << 8) | field(0xff)?;
    parts.next().is_none().then_some(packed)
}

/// `$ld$previous$<install name>$<compatibility version>$<platform>$<start>$<end>$<symbol>$`:
/// from `start` up to, not including, `end` on `platform`, the symbol (or,
/// with none, the whole library) was in the library `install name`.
fn previous(
    dylib: &mut MachoDylib,
    doc: Option<usize>,
    rest: &str,
    target: Target,
    hidden: &mut FxHashSet<Vec<u8>>,
    moved: &mut Vec<MachoDylib>,
) {
    let mut fields = rest.splitn(6, '$');
    let (Some(install), Some(compat), Some(platform), Some(start), Some(end)) =
        (fields.next(), fields.next(), fields.next(), fields.next(), fields.next())
    else {
        return;
    };
    let symbol = fields.next().unwrap_or("");
    let symbol = symbol.rsplit_once('$').map_or(symbol, |(symbol, _)| symbol);
    if platform.parse::<u32>().ok() != Some(target.platform) {
        return;
    }
    let (Some(start), Some(end)) = (version(start), version(end)) else {
        return;
    };
    if target.min_os < start || target.min_os >= end {
        return;
    }
    let (current, compatibility) = match doc {
        Some(doc) => {
            let inlined = &dylib.inlined[doc];
            (inlined.current_version, inlined.compatibility_version)
        }
        None => (dylib.current_version, dylib.compatibility_version),
    };
    let compat = if compat.is_empty() {
        None
    } else {
        match version(compat) {
            Some(compat) => Some(compat),
            None => return,
        }
    };
    if symbol.is_empty() {
        let compat = compat.unwrap_or(compatibility);
        match doc {
            Some(doc) => {
                let inlined = &mut dylib.inlined[doc];
                inlined.install_name = install.into();
                inlined.compatibility_version = compat;
            }
            None => {
                dylib.install_name = install.into();
                dylib.compatibility_version = compat;
            }
        }
        return;
    }
    hidden.insert(symbol.as_bytes().to_vec());
    let library = match moved.iter_mut().position(|lib| lib.install_name == install) {
        Some(index) => &mut moved[index],
        None => {
            moved.push(MachoDylib {
                app_extension_unsafe: dylib.app_extension_unsafe,
                warnings: Vec::new(),
                dead_strippable: dylib.dead_strippable,
                thread_local_exports: Vec::new(),
                install_name: install.into(),
                exports: Vec::new(),
                weak_exports: Vec::new(),
                reexported: Vec::new(),
                compatibility_version: compat.unwrap_or(compatibility),
                current_version: compat.unwrap_or(current),
                own_exports: 0,
                inlined: Vec::new(),
                allowable_clients: Vec::new(),
            });
            moved.last_mut().unwrap()
        }
    };
    if dylib.thread_local_exports.iter().any(|name| name == symbol.as_bytes()) {
        library.thread_local_exports.push(symbol.as_bytes().to_vec());
    }
    library.exports.push(symbol.as_bytes().to_vec());
    library.own_exports = library.exports.len();
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The byte parse agrees with reading the fields as text.
    #[test]
    fn previous_fields_parse_as_text_does() {
        fn as_text(rest: &str, target: Target) -> bool {
            let mut fields = rest.splitn(6, '$');
            let (_, _, platform, start, end) =
                (fields.next(), fields.next(), fields.next(), fields.next(), fields.next());
            if platform.and_then(|platform| platform.parse::<u32>().ok()) != Some(target.platform) {
                return false;
            }
            let parsed = |field: Option<&str>| field.filter(|field| valid_version(field)).and_then(version);
            match (parsed(start), parsed(end)) {
                (Some(start), Some(end)) => start <= target.min_os && target.min_os < end,
                _ => true,
            }
        }
        let target = Target { platform: 1, min_os: 13 << 16 };
        for rest in [
            "/L$1.0$1$10.9$12.0$_s$",
            "/L$1.0$1$10.9$14.0$_s$",
            "/L$1.0$1$13$13.0.1$_s$",
            "/L$1.0$1$12.9.9$13$_s$",
            "/L$1.0$6$7.0$15.0$_s$",
            "/L$1.0$+1$10.9$14.0$_s$",
            "/L$1.0$01$10.9$14.0$_s$",
            "/L$1.0$1",
            "/L$1.0$1$",
            "/L$1.0$1$10.9",
            "/L$1.0$1$10.9$",
            "/L$1.0$1$$14.0$_s$",
            "/L$1.0$1$1.2.3.4$14.0$_s$",
            "/L$1.0$1$1.2.3.4.5$14.0$_s$",
            "/L$1.0$1$99999999999$14.0$_s$",
            "/L$1.0$1$65536$14.0$_s$",
            "/L$1.0$1$10.256$14.0$_s$",
            "/L$1.0$1$+10$14.0$_s$",
            "/L$1.0$1$10.$14.0$_s$",
            "/L$1.0$$10.9$14.0$_s$",
            "/L$1.0",
            "/L",
            "",
        ] {
            assert_eq!(previous_may_apply(rest.as_bytes(), target), as_text(rest, target), "{rest}");
        }
    }

    fn stub(exports: &[&str]) -> MachoDylib {
        MachoDylib {
            app_extension_unsafe: false,
            warnings: Vec::new(),
            dead_strippable: false,
            thread_local_exports: Vec::new(),
            install_name: "/usr/lib/libldm.dylib".into(),
            exports: exports.iter().map(|name| name.as_bytes().to_vec()).collect(),
            weak_exports: Vec::new(),
            reexported: Vec::new(),
            compatibility_version: 0x1_0000,
            current_version: 0x1_0000,
            own_exports: exports.len(),
            inlined: Vec::new(),
            allowable_clients: Vec::new(),
        }
    }

    const MACOS_13: Target = Target { platform: 1, min_os: 13 << 16 };

    fn names(dylib: &MachoDylib) -> Vec<&str> {
        (dylib.exports.iter()).map(|name| std::str::from_utf8(name).unwrap()).collect()
    }

    #[test]
    fn hide_add_and_install_name_match_the_target_version() {
        let directives = [
            "_crfn",
            "_crfn2",
            "$ld$hide$os13.0$_crfn2",
            "$ld$hide$os12.0$_crfn",
            "$ld$install_name$os13$/usr/lib/libnewname.dylib",
            "$ld$add$os13.0$_added",
            "$ld$add$os14.0$_later",
        ];
        let mut dylib = stub(&directives);
        assert!(apply(&mut dylib, MACOS_13).is_empty());
        assert_eq!(names(&dylib), ["_crfn", "_added"]);
        assert_eq!(dylib.own_exports, 2);
        assert_eq!(dylib.install_name, "/usr/lib/libnewname.dylib");

        let mut other = stub(&directives);
        let macos_12 = Target { min_os: 12 << 16, ..MACOS_13 };
        apply(&mut other, macos_12);
        assert_eq!(names(&other), ["_crfn2"]);
        assert_eq!(other.install_name, "/usr/lib/libldm.dylib");
    }

    #[test]
    fn previous_moves_a_symbol_or_renames_the_library() {
        let mut dylib = stub(&[
            "_crfn",
            "_other",
            "$ld$previous$/usr/lib/libprevold.dylib$$1$10.0$14.0$_crfn$",
            "$ld$previous$/usr/lib/libios.dylib$$2$10.0$14.0$_other$",
        ]);
        let moved = apply(&mut dylib, MACOS_13);
        assert_eq!(names(&dylib), ["_other"]);
        assert_eq!(moved.len(), 1);
        assert_eq!(moved[0].install_name, "/usr/lib/libprevold.dylib");
        assert_eq!(names(&moved[0]), ["_crfn"]);

        let mut whole = stub(&["_crfn", "$ld$previous$/usr/lib/libold.dylib$1.2$1$10$13.1$$"]);
        assert!(apply(&mut whole, MACOS_13).is_empty());
        assert_eq!(names(&whole), ["_crfn"]);
        assert_eq!(whole.install_name, "/usr/lib/libold.dylib");
        assert_eq!(whole.compatibility_version, 0x1_0200);

        // Outside [start, end) nothing changes but the directive's removal.
        let mut late = stub(&["_crfn", "$ld$previous$/usr/lib/libold.dylib$$1$10$13$$"]);
        apply(&mut late, MACOS_13);
        assert_eq!(late.install_name, "/usr/lib/libldm.dylib");
        assert_eq!(names(&late), ["_crfn"]);
    }

    #[test]
    fn previous_for_other_versions_is_dropped_and_malformed_versions_warn() {
        let mut dylib = stub(&[
            "_crfn",
            "$ld$previous$/usr/lib/libold.dylib$$1$10.0$10.5$_crfn$",
            "$ld$previous$/usr/lib/libold.dylib$$1$ten$14.0$_crfn$",
        ]);
        assert!(apply(&mut dylib, MACOS_13).is_empty());
        assert_eq!(names(&dylib), ["_crfn"]);
        assert_eq!(dylib.warnings.len(), 1);
        assert!(dylib.warnings[0].contains("failed to parse start version"));
    }
}
