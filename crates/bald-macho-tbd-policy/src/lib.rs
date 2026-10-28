//! ld64 text-stub platform exemptions retain architecture compatibility.
use bald_macho_tbd_syntax::{matches_platform, matches_target, tbd_list, tbd_records, tbd_unquote};
use std::cell::OnceCell;

fn exempt(install: &str, platform: &str, implicit: bool, other: &str) -> bool {
    matches!(
        install,
        "/usr/lib/system/libsystem_kernel.dylib"
            | "/usr/lib/system/libsystem_platform.dylib"
            | "/usr/lib/system/libsystem_pthread.dylib"
    ) || (implicit && platform == "maccatalyst" && matches_platform("macos", other))
}

pub fn target(requested: &str, candidate: &str, install: &str, implicit: bool) -> bool {
    if matches_target(requested, candidate) {
        return true;
    }
    let Some((arch, platform)) = requested.split_once('-') else {
        return false;
    };
    matches_target(arch, candidate)
        && exempt(
            install,
            platform,
            implicit,
            candidate.split_once('-').map_or("", |(_, p)| p),
        )
}

/// Ordinary matching needs no second scan or allocation. Only an exempt
/// platform mismatch materializes the document install-name index.
pub struct Yaml<'a> {
    text: &'a str,
    arch: Option<&'a str>,
    implicit: bool,
    names: OnceCell<Vec<String>>,
    exemptions: OnceCell<bool>,
}
impl<'a> Yaml<'a> {
    pub fn new(text: &'a str, arch: Option<&'a str>, implicit: bool) -> Self {
        Self {
            text,
            arch,
            implicit,
            names: OnceCell::new(),
            exemptions: OnceCell::new(),
        }
    }
    fn install(&self, index: i32) -> &str {
        self.names
            .get_or_init(|| {
                let mut names = Vec::new();
                let mut index = -1i32;
                let mut ended = false;
                for raw in tbd_records(self.text) {
                    let line = raw.trim_end_matches([' ', '\t']);
                    if line == "..." {
                        ended = true;
                        continue;
                    }
                    if line.starts_with("---") || ended {
                        index += 1;
                        ended = false;
                    }
                    if index < 0 {
                        index = 0;
                    }
                    if let Some(name) = line.strip_prefix("install-name:") {
                        names.resize(index as usize + 1, String::new());
                        names[index as usize] = tbd_unquote(name).to_owned();
                    }
                }
                names
            })
            .get(index.max(0) as usize)
            .map_or("", String::as_str)
    }
    pub fn matches(&self, entries: &str, index: i32) -> bool {
        self.arch.is_none_or(|arch| {
            tbd_list(entries).any(|candidate| {
                matches_target(arch, candidate)
                    || matches_target(arch.split_once('-').map_or(arch, |(cpu, _)| cpu), candidate)
                        && *self.exemptions.get_or_init(|| {
                            arch.ends_with("-maccatalyst")
                                || self.text.contains("/usr/lib/system/libsystem_")
                        })
                        && target(
                            arch,
                            candidate,
                            self.install(index),
                            self.implicit || index > 0,
                        )
            })
        })
    }
    pub fn platform(&self, candidate: &str, index: i32) -> bool {
        let Some((_, platform)) = self.arch.and_then(|arch| arch.split_once('-')) else {
            return true;
        };
        matches_platform(platform, candidate)
            || exempt(
                self.install(index),
                platform,
                self.implicit || index > 0,
                candidate,
            )
    }
}

pub mod graph;

/// Binary dylib runtime search paths, read only after an external lookup miss.
pub fn binary_rpaths(whole: &[u8], cputype: i32, subtype: Option<i32>) -> Vec<String> {
    use bald_macho_fat::{fat_slice_for, is_fat};
    use bald_macho_read::{command_iter, read_at};
    use bald_macho_types::{LC_RPATH, MH_MAGIC_64, MachHeader64};
    let data = if is_fat(whole) {
        fat_slice_for("", whole, cputype, subtype).unwrap_or(&[])
    } else {
        whole
    };
    let hdr = read_at::<MachHeader64>(data, 0, "Mach-O header").ok();
    let Some(hdr) = hdr.filter(|hdr| hdr.magic == MH_MAGIC_64) else {
        return Vec::new();
    };
    let Ok(commands) = command_iter(data, &hdr) else {
        return Vec::new();
    };
    commands
        .filter(|(_, lc, _)| lc.cmd == LC_RPATH)
        .filter_map(|(_, _, command)| {
            let offset = u32::from_le_bytes(command.get(8..12)?.try_into().ok()?) as usize;
            let rest = command.get(offset..)?;
            let end = rest
                .iter()
                .position(|&byte| byte == 0)
                .unwrap_or(rest.len());
            String::from_utf8(rest[..end].to_vec()).ok()
        })
        .collect()
}

pub fn property_json(
    text: &str,
    arch: Option<&str>,
    implicit: bool,
) -> anyhow::Result<serde_json::Value> {
    bald_macho_tbd_syntax::properties::as_json_with_policy(text, arch, |index, name, candidate| {
        arch.is_some_and(|arch| target(arch, candidate, name, implicit || index > 0))
    })
}
