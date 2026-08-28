//! GCC LTO partition and LTRANS process routing.

use bald_env::{
    GCC_MAKE_CRITICAL_CPUS_ENV as GCC_MAKE_CRITICAL_CPUS,
    GCC_MAKE_OTHER_CPUS_ENV as GCC_MAKE_OTHER_CPUS, GCC_MAKE_REAL_ENV as GCC_MAKE_REAL,
    GCC_MAKE_WRAPPER_ENV as GCC_MAKE_WRAPPER,
};

const GCC_LTO_ROUTE_MIN_CPUS: usize = 32;
const GCC_LTO_ROUTE_MIN_UNITS: usize = 8;
const GCC_LTO_ROUTE_MIN_BYTES: usize = 256 * 1024;
const GCC_LTO_ROUTE_LARGE_BYTES: usize = 16 * 1024 * 1024;
const GCC_LTO_ROUTE_FEW_UNITS: usize = 16;
const GCC_LTO_ROUTE_MID_UNITS: usize = 96;
const GCC_LTO_ROUTE_HEAVY_BYTES: usize = 128 * 1024 * 1024;
const GCC_LTO_ROUTE_HEAVY_UNITS: usize = 128;
const GCC_LTO_ROUTE_MAX_HEAVY_WORKERS: usize = 48;
#[doc(hidden)]
pub const GCC_LTO_ROUTE_GLIBC_TUNABLES: &str =
    "glibc.malloc.hugetlb=1:glibc.malloc.mmap_threshold=67108864";
#[doc(hidden)]
pub const GCC_LTRANS_CACHE_PRESSURE_SECTION_BYTES: usize = 384 * 1024;
const GCC_LTRANS_CACHE_PRESSURE_SECTIONS: usize = 2;
#[cfg(target_os = "linux")]
const CPU_SET_CAPACITY: usize = libc::CPU_SETSIZE as usize;
#[cfg(not(target_os = "linux"))]
const CPU_SET_CAPACITY: usize = 1024;

/// Give GCC's balanced LTO partitioner enough pieces to occupy a many-core
/// host. GCC's default minimum partition size (10,000 estimated instructions)
/// can leave `-flto=auto` links with only a handful of LTRANS jobs even when
/// dozens of CPUs and IR units are available. A smaller minimum retains the
/// production balanced partitioner while exposing the parallelism requested
/// by `auto`. Avoid splitting a few very large C++ units as finely as many
/// small C units: the extra LTRANS startup and memory pressure outweigh the
/// parallelism there. Medium-width, large links use an intermediate grain;
/// small links naturally produce fewer partitions even at the finest grain.
/// Very large, wide IR sets are instead limited to 48 concurrent LTRANS
/// processes: letting each SMT thread run a memory-heavy compiler backend
/// increases cache pressure after the balanced partitioner is saturated.
///
/// Respect explicit partition choices: this is only a routing refinement for
/// users who delegated LTO parallelism to GCC with `-flto=auto`.
#[doc(hidden)]
pub fn route_gcc_lto_options(
    options: &str,
    cpus: usize,
    claimed_units: usize,
    claimed_bytes: usize,
) -> Option<String> {
    if cpus < GCC_LTO_ROUTE_MIN_CPUS
        || claimed_units < GCC_LTO_ROUTE_MIN_UNITS
        || claimed_bytes < GCC_LTO_ROUTE_MIN_BYTES
    {
        return None;
    }
    let lto_mode = options
        .split_ascii_whitespace()
        .map(|option| option.trim_matches('\''))
        .rfind(|option| *option == "-flto" || option.starts_with("-flto="));
    if lto_mode != Some("-flto=auto")
        || options.contains("-flto-partition=")
        || options.contains("lto-min-partition")
        || options.contains("lto-partitions")
    {
        return None;
    }
    let minimum = if claimed_bytes >= GCC_LTO_ROUTE_LARGE_BYTES {
        if claimed_units <= GCC_LTO_ROUTE_FEW_UNITS {
            6_000
        } else if claimed_units <= GCC_LTO_ROUTE_MID_UNITS {
            4_000
        } else {
            2_000
        }
    } else {
        2_000
    };
    let mut routed = format!("{options} '--param=lto-min-partition={minimum}'");
    if cpus > GCC_LTO_ROUTE_MAX_HEAVY_WORKERS
        && claimed_units >= GCC_LTO_ROUTE_HEAVY_UNITS
        && claimed_bytes >= GCC_LTO_ROUTE_HEAVY_BYTES
    {
        routed.push_str(" '-flto=48'");
    }
    Some(routed)
}

/// Let memory-heavy GCC LTO subprocesses back malloc arenas with transparent
/// huge pages. WPA and LTRANS both traverse large, pointer-rich compiler IR;
/// on Linux/glibc this avoids enough page-table and TLB work to matter once
/// claimed IR reaches the same 16-MiB boundary used for large-link routing.
/// Keep small LTO links on glibc's defaults, where huge-page setup costs more
/// than it saves, and never second-guess an allocator policy set by the user.
#[doc(hidden)]
pub fn route_gcc_lto_tunables(
    current: Option<&std::ffi::OsStr>,
    claimed_bytes: usize,
) -> Option<String> {
    if !cfg!(target_os = "linux") || claimed_bytes < GCC_LTO_ROUTE_LARGE_BYTES {
        return None;
    }
    let current = match current {
        Some(value) => value.to_str()?,
        None => "",
    };
    if current.split(':').any(|tunable| {
        tunable.starts_with("glibc.malloc.hugetlb=")
            || tunable.starts_with("glibc.malloc.mmap_threshold=")
    }) {
        return None;
    }
    Some(if current.is_empty() {
        GCC_LTO_ROUTE_GLIBC_TUNABLES.to_string()
    } else {
        format!("{current}:{GCC_LTO_ROUTE_GLIBC_TUNABLES}")
    })
}

/// GCC orders the prerequisites in its generated LTRANS makefile by its cost
/// estimate. On a multi-CCD processor the first (and usually critical-path)
/// compiler can lose hundreds of milliseconds while sharing an LLC with the
/// other LTRANS processes. For the already-routed, very large links, reserve
/// one LLC for that first compiler and let the remaining workers use every
/// other LLC. Bald itself rewrites GCC's temporary makefile before execing the
/// real make, so this needs no installed helper and preserves the compiler
/// argv.
pub struct GccLtransRoute {
    _environment: bald_env::ScopedVariables<5>,
}

pub fn install_gcc_ltrans_route(
    is_gcc_plugin: bool,
    options_routed: bool,
    final_executable: bool,
    claimed_units: usize,
    claimed_bytes: usize,
) -> Option<GccLtransRoute> {
    if !cfg!(target_os = "linux")
        || !is_gcc_plugin
        || !options_routed
        || !final_executable
        || claimed_units < GCC_LTO_ROUTE_HEAVY_UNITS
        || claimed_bytes < GCC_LTO_ROUTE_HEAVY_BYTES
    {
        return None;
    }
    let cpus = std::thread::available_parallelism().map_or(1, usize::from);
    if cpus <= GCC_LTO_ROUTE_MAX_HEAVY_WORKERS {
        return None;
    }
    if std::env::var_os("MAKE").is_some()
        || !std::path::Path::new("/usr/bin/make").is_file()
        || !std::path::Path::new("/usr/bin/taskset").is_file()
    {
        return None;
    }
    let (critical_cpus, other_cpus) = gcc_ltrans_cpu_sets()?;
    let real_make = std::ffi::OsString::from("/usr/bin/make");
    let wrapper = std::env::current_exe().ok()?;
    if std::path::Path::new(&real_make) == wrapper {
        return None;
    }
    // SAFETY: this runs immediately before the serial plugin finish call;
    // Bald's idle Rayon workers do not inspect or mutate the environment.
    let environment = unsafe {
        bald_env::ScopedVariables::capture([
            "MAKE",
            GCC_MAKE_WRAPPER,
            GCC_MAKE_REAL,
            GCC_MAKE_CRITICAL_CPUS,
            GCC_MAKE_OTHER_CPUS,
        ])
    };
    // SAFETY: this runs immediately before the serial plugin finish call;
    // Bald's idle Rayon workers do not inspect or mutate the environment.
    unsafe {
        std::env::set_var(GCC_MAKE_WRAPPER, "1");
        std::env::set_var(GCC_MAKE_REAL, real_make);
        std::env::set_var(GCC_MAKE_CRITICAL_CPUS, critical_cpus);
        std::env::set_var(GCC_MAKE_OTHER_CPUS, other_cpus);
        std::env::set_var("MAKE", wrapper);
    }
    Some(GccLtransRoute {
        _environment: environment,
    })
}

#[cfg(target_os = "linux")]
fn gcc_ltrans_cpu_sets() -> Option<(String, String)> {
    let mut allowed: libc::cpu_set_t = unsafe { std::mem::zeroed() };
    if unsafe { libc::sched_getaffinity(0, std::mem::size_of_val(&allowed), &mut allowed) } != 0 {
        return None;
    }
    let allowed_cpus: Vec<usize> = (0..CPU_SET_CAPACITY)
        .filter(|&cpu| unsafe { libc::CPU_ISSET(cpu, &allowed) })
        .collect();
    let &first = allowed_cpus.first()?;
    let cache_root = format!("/sys/devices/system/cpu/cpu{first}/cache");
    let mut shared = None;
    for entry in std::fs::read_dir(cache_root).ok()?.flatten() {
        if std::fs::read_to_string(entry.path().join("level"))
            .ok()
            .is_some_and(|level| level.trim() == "3")
        {
            shared = std::fs::read_to_string(entry.path().join("shared_cpu_list")).ok();
            break;
        }
    }
    let mut llc = parse_cpu_list(shared?.trim())?;
    llc.retain(|cpu| allowed_cpus.binary_search(cpu).is_ok());
    let others: Vec<usize> = allowed_cpus
        .into_iter()
        .filter(|cpu| llc.binary_search(cpu).is_err())
        .collect();
    // Do not apply the policy to a single-LLC or narrowly constrained job.
    if llc.len() < 2 || others.len() < 2 * llc.len() {
        return None;
    }
    Some((llc[0].to_string(), format_cpu_list(&others)))
}

#[cfg(not(target_os = "linux"))]
fn gcc_ltrans_cpu_sets() -> Option<(String, String)> {
    None
}

fn parse_cpu_list(list: &str) -> Option<Vec<usize>> {
    let mut out = Vec::new();
    for item in list.split(',') {
        let mut ends = item.split('-');
        let start: usize = ends.next()?.parse().ok()?;
        let end: usize = ends.next().map_or(Some(start), |v| v.parse().ok())?;
        if ends.next().is_some() || end < start || end >= CPU_SET_CAPACITY {
            return None;
        }
        out.extend(start..=end);
    }
    out.sort_unstable();
    out.dedup();
    (!out.is_empty()).then_some(out)
}

fn format_cpu_list(cpus: &[usize]) -> String {
    cpus.iter()
        .map(usize::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

/// Early dispatch used when lto-wrapper invokes `MAKE`. It must run before
/// argument parsing or pool creation: in wrapper mode Bald edits GCC's
/// generated temporary makefile and immediately execs the real make.
pub fn maybe_run_gcc_make_wrapper() -> Result<(), GccMakeWrapperError> {
    #[cfg(target_os = "linux")]
    if let Some(config) = bald_env::gcc_make_wrapper() {
        return run_gcc_make_wrapper(config);
    }
    Ok(())
}

#[derive(Debug)]
pub enum GccMakeWrapperError {
    MissingRealMake,
    Exec {
        executable: std::ffi::OsString,
        source: std::io::Error,
    },
}

impl GccMakeWrapperError {
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::MissingRealMake => 126,
            Self::Exec { .. } => 127,
        }
    }
}

impl std::fmt::Display for GccMakeWrapperError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingRealMake => formatter.write_str("missing internal make path"),
            Self::Exec { executable, source } => {
                write!(formatter, "cannot exec make {executable:?}: {source}")
            }
        }
    }
}

impl std::error::Error for GccMakeWrapperError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::MissingRealMake => None,
            Self::Exec { source, .. } => Some(source),
        }
    }
}

#[cfg(target_os = "linux")]
fn run_gcc_make_wrapper(config: bald_env::GccMakeWrapper) -> Result<(), GccMakeWrapperError> {
    use std::os::unix::process::CommandExt;

    let argv: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    if let Some(makefile) = argv
        .windows(2)
        .find(|pair| pair[0] == "-f")
        .map(|pair| std::path::PathBuf::from(&pair[1]))
        && let Ok(contents) = std::fs::read_to_string(&makefile)
        && let Some((critical, others)) = config.cpu_sets()
        && gcc_ltrans_makefile_has_cache_pressure(&contents)
        && let Some(routed) = route_gcc_ltrans_makefile(&contents, critical, others)
    {
        // This scheduling route is optional. A read-only temporary directory
        // or an unfamiliar makefile must fall back to GCC's normal schedule,
        // never make an otherwise valid link fail.
        if let Err(error) = replace_makefile_atomically(&makefile, routed.as_bytes()) {
            eprintln!(
                "bald: cannot route GCC LTO makefile {}: {error}; using GCC's default schedule",
                makefile.display()
            );
        }
    }
    let real = config.real().ok_or(GccMakeWrapperError::MissingRealMake)?;
    let source = std::process::Command::new(real)
        .args(argv)
        .env("MAKE", real)
        .env_remove(GCC_MAKE_WRAPPER)
        .env_remove(GCC_MAKE_REAL)
        .env_remove(GCC_MAKE_CRITICAL_CPUS)
        .env_remove(GCC_MAKE_OTHER_CPUS)
        .exec();
    Err(GccMakeWrapperError::Exec {
        executable: real.to_owned(),
        source,
    })
}

/// A long LTRANS tail is not enough to justify taking a complete LLC away
/// from GCC's other workers. The measured wins have a more specific shape:
/// the leading partition co-locates a very large generated function with one
/// or more large private lookup tables. GCC has already emitted the partition
/// input when it invokes MAKE, so inspect only that ELF file's section-header
/// table and name strings before deciding. Ordinary metadata sections such as
/// `.gnu.lto_.decls` do not describe the compiler's active code/data working
/// set and are deliberately excluded.
#[cfg(target_os = "linux")]
fn gcc_ltrans_makefile_has_cache_pressure(contents: &str) -> bool {
    let Some(target) = gcc_ltrans_critical_target(contents) else {
        return false;
    };
    let Some(stem) = target.strip_suffix(".ltrans.o") else {
        return false;
    };
    let Ok(file) = std::fs::File::open(format!("{stem}.o")) else {
        return false;
    };
    // SAFETY: the GCC-owned file remains live until MAKE returns. An mmap
    // avoids copying or faulting the partition body; the parser below touches
    // only the ELF header, section headers, and section-name table.
    let Ok(data) = (unsafe { memmap2::MmapOptions::new().map(&file) }) else {
        return false;
    };
    gcc_ltrans_elf_has_cache_pressure(&data)
}

fn gcc_ltrans_critical_target(contents: &str) -> Option<&str> {
    let lines: Vec<&str> = contents.lines().collect();
    let all = lines.iter().position(|line| line.starts_with("all:"))?;
    lines[all + 1..]
        .iter()
        .map(|line| line.trim().trim_end_matches('\\').trim())
        .find(|line| line.contains(".ltrans") && line.ends_with(".o"))
}

/// Parse the ELF64 little-endian layout emitted by every GCC target Bald
/// currently supports. Anything truncated, extended-indexed, or unfamiliar
/// simply declines the optional scheduling route.
#[doc(hidden)]
pub fn gcc_ltrans_elf_has_cache_pressure(data: &[u8]) -> bool {
    fn parse(data: &[u8]) -> Option<bool> {
        if data.len() < 64 || &data[..4] != b"\x7fELF" || data[4] != 2 || data[5] != 1 {
            return None;
        }
        let read_u16 = |offset: usize| bald_binary_read::read_u16_le(data, offset);
        let read_u64 = bald_binary_read::read_u64_le;
        let shoff = usize::try_from(read_u64(data, 0x28)?).ok()?;
        let shentsize = read_u16(0x3a)? as usize;
        let shnum = read_u16(0x3c)? as usize;
        let shstrndx = read_u16(0x3e)? as usize;
        if shentsize != 64 || shnum == 0 || shstrndx >= shnum {
            return None;
        }
        let sh_bytes = shnum
            .checked_mul(shentsize)
            .and_then(|bytes| shoff.checked_add(bytes))?;
        if sh_bytes > data.len() {
            return None;
        }
        let section = |index: usize| {
            let start = shoff + index * shentsize;
            &data[start..start + shentsize]
        };
        let string_header = section(shstrndx);
        let string_offset = usize::try_from(read_u64(string_header, 24)?).ok()?;
        let string_size = usize::try_from(read_u64(string_header, 32)?).ok()?;
        let string_end = string_offset.checked_add(string_size)?;
        let strings = data.get(string_offset..string_end)?;

        let mut large_payloads = 0usize;
        for index in 1..shnum {
            let header = section(index);
            let name_offset = bald_binary_read::read_u32_le(header, 0)? as usize;
            let name_tail = strings.get(name_offset..)?;
            let name_end = name_tail.iter().position(|&byte| byte == 0)?;
            let name = &name_tail[..name_end];
            let size = usize::try_from(read_u64(header, 32)?).ok()?;
            if name.starts_with(b".gnu.lto_")
                && !name.starts_with(b".gnu.lto_.")
                && size >= GCC_LTRANS_CACHE_PRESSURE_SECTION_BYTES
            {
                large_payloads += 1;
                if large_payloads >= GCC_LTRANS_CACHE_PRESSURE_SECTIONS {
                    return Some(true);
                }
            }
        }
        Some(false)
    }
    parse(data).unwrap_or(false)
}

#[cfg(target_os = "linux")]
fn replace_makefile_atomically(path: &std::path::Path, contents: &[u8]) -> std::io::Result<()> {
    use std::io::Write;

    let temporary = path.with_extension(format!("bald-route-{}", std::process::id()));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)?;
    let result = file.write_all(contents);
    drop(file);
    let result = result.and_then(|()| std::fs::rename(&temporary, path));
    if let Err(error) = result {
        return match std::fs::remove_file(&temporary) {
            Ok(()) => Err(error),
            Err(cleanup) if cleanup.kind() == std::io::ErrorKind::NotFound => Err(error),
            Err(cleanup) => Err(std::io::Error::new(
                error.kind(),
                format!(
                    "{error}; additionally failed to remove {}: {cleanup}",
                    temporary.display()
                ),
            )),
        };
    }
    Ok(())
}

#[doc(hidden)]
pub fn route_gcc_ltrans_makefile(contents: &str, critical: &str, others: &str) -> Option<String> {
    let lines: Vec<&str> = contents.lines().collect();
    let critical_target = gcc_ltrans_critical_target(contents)?;
    let mut target = "";
    let mut changed = 0usize;
    let mut out = String::with_capacity(contents.len() + 256 * lines.len());
    for line in lines {
        if !line.starts_with(char::is_whitespace) && line.ends_with(':') {
            target = line.trim_end_matches(':');
        }
        if let Some(recipe) = line.strip_prefix("\t@")
            && recipe.contains("'-fltrans'")
        {
            let cpus = if target == critical_target {
                critical
            } else {
                others
            };
            out.push_str("\t@/usr/bin/taskset -c ");
            out.push_str(cpus);
            out.push(' ');
            out.push_str(recipe);
            out.push('\n');
            changed += 1;
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }
    (changed > 1).then_some(out)
}

/// GCC cannot put slim LTO IR and ordinary machine code in one incremental
/// object: the plugin would later claim the whole file and hide the regular
/// definitions from the final linker. GNU ld asks GCC for `nolto-rel` in this
/// mixed case; do the same, while retaining IR for an all-LTO partial link.
#[doc(hidden)]
pub fn route_gcc_relocatable_options(options: &str, has_regular: bool) -> Option<String> {
    if !has_regular || options.contains("-flinker-output=") {
        return None;
    }
    Some(format!("{options} '-flinker-output=nolto-rel'"))
}
