use std::path::{Path, PathBuf};

use bald_gcc_lto_policy::{PRODUCTION as POLICY, Workload};

#[doc(hidden)]
pub(crate) const GCC_LTO_ROUTE_GLIBC_TUNABLES: &str = "glibc.malloc.hugetlb=1:glibc.malloc.mmap_threshold=67108864";
#[cfg(target_os = "linux")]
const CPU_SET_CAPACITY: usize = libc::CPU_SETSIZE as usize;
#[cfg(unix)]
const LTO_WRAPPER_NAME: &str = "lto-wrapper";
const MAKE_ROUTE_ENV: &str = bald_env::Var::InternalGccMakeRoute.name();
const LTRANS_ROUTE_NAME: &str = "ltrans-route";

/// Limit concurrent memory-heavy LTRANS workers without changing GCC's
/// partition sizes or optimization parameters. Explicit compiler choices win.
#[doc(hidden)]
pub fn route_gcc_lto_options(options: &str, cpus: usize, claimed_units: usize, claimed_bytes: usize) -> Option<String> {
    let workers = POLICY.worker_limit(Workload { cpus, claimed_units, claimed_bytes })?;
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
    Some(format!("{options} '-flto={workers}'"))
}

/// Let memory-heavy GCC LTO subprocesses back malloc arenas with transparent
/// huge pages. WPA and LTRANS both traverse large, pointer-rich compiler IR;
/// on Linux/glibc this avoids enough page-table and TLB work to matter once
/// claimed IR reaches the same 16-MiB boundary used for large-link routing.
/// Keep small LTO links on glibc's defaults, where huge-page setup costs more
/// than it saves, and never second-guess an allocator policy set by the user.
#[doc(hidden)]
pub fn route_gcc_lto_tunables(current: Option<&std::ffi::OsStr>, claimed_bytes: usize) -> Option<String> {
    if !cfg!(target_os = "linux") || !POLICY.uses_large_allocations(claimed_bytes) {
        return None;
    }
    let current = match current {
        Some(value) => value.to_str()?,
        None => "",
    };
    if current.split(':').any(|tunable| {
        tunable.starts_with("glibc.malloc.hugetlb=") || tunable.starts_with("glibc.malloc.mmap_threshold=")
    }) {
        return None;
    }
    Some(if current.is_empty() {
        GCC_LTO_ROUTE_GLIBC_TUNABLES.to_string()
    } else {
        format!("{current}:{GCC_LTO_ROUTE_GLIBC_TUNABLES}")
    })
}

/// Per-link executable proxy used as GCC's `lto-wrapper`.
///
/// GCC communicates compiler options through inherited environment variables
/// rather than its linker-plugin ABI. The proxy lets the linker leave its own
/// process environment untouched: GCC launches this executable, which applies
/// the requested values only to the real wrapper's `exec` environment.
pub struct GccLtoWrapper {
    directory: PathBuf,
    proxy: PathBuf,
    #[cfg(unix)]
    real_wrapper: PathBuf,
    #[cfg(unix)]
    bald_executable: PathBuf,
    collect_gcc_options: Option<String>,
    glibc_tunables: Option<String>,
    ltrans_route: bool,
    /// The `-flto-incremental` cache bald chose, whose partition objects
    /// the proxy hands GCC's plugin as links (see `use_incremental_cache`).
    incremental_cache: Option<PathBuf>,
}

impl GccLtoWrapper {
    pub fn create(real_wrapper: &Path) -> std::io::Result<Self> {
        #[cfg(not(unix))]
        {
            let _ = real_wrapper;
            Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "GCC LTO wrapper proxies require Unix exec semantics",
            ))
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
            use std::sync::atomic::{AtomicU32, Ordering};

            static NEXT_DIRECTORY: AtomicU32 = AtomicU32::new(0);
            let mut directory = None;
            for _ in 0..64 {
                let sequence = NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed);
                let candidate =
                    std::env::temp_dir().join(format!("bald-gcc-lto-wrapper-{}-{sequence}", std::process::id()));
                let mut builder = std::fs::DirBuilder::new();
                builder.mode(0o700);
                match builder.create(&candidate) {
                    Ok(()) => {
                        directory = Some(candidate);
                        break;
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                    Err(error) => return Err(error),
                }
            }
            let directory = directory.ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    "cannot allocate a unique GCC LTO wrapper directory",
                )
            })?;
            let setup = (|| {
                let bald_executable = std::env::current_exe()?;
                let real_wrapper = std::fs::canonicalize(real_wrapper)?;
                let proxy = directory.join(LTO_WRAPPER_NAME);
                let collect_gcc_options = match bald_env::get(bald_env::Var::CollectGccOptions) {
                    None => Some("'-flto'".to_string()),
                    Some(value) => value.into_string().ok(),
                };
                let wrapper = Self {
                    directory: directory.clone(),
                    proxy,
                    real_wrapper,
                    bald_executable,
                    collect_gcc_options,
                    glibc_tunables: None,
                    ltrans_route: false,
                    incremental_cache: None,
                };
                wrapper.write_script()?;
                std::fs::set_permissions(&wrapper.proxy, std::fs::Permissions::from_mode(0o700))?;
                Ok(wrapper)
            })();
            if setup.is_err() {
                let _cleanup_result = std::fs::remove_dir_all(&directory);
            }
            setup
        }
    }

    pub fn plugin_path(&self) -> &Path {
        &self.proxy
    }

    #[cfg(unix)]
    pub fn real_wrapper(&self) -> &Path {
        &self.real_wrapper
    }

    pub fn collect_gcc_options(&self) -> Option<&str> {
        self.collect_gcc_options.as_deref()
    }

    pub fn set_collect_gcc_options(&mut self, options: String) -> std::io::Result<()> {
        self.collect_gcc_options = Some(options);
        self.write_script()
    }

    /// Give `lto-wrapper` GCC 15's `-flto-incremental` cache at `directory`.
    /// GCC's plugin deletes each partition object it is handed unless its
    /// own environment names the cache, and bald leaves its environment as
    /// it found it, so the proxy hands the plugin links to them in the
    /// cache's `.bald-links` (the same filesystem, and outliving the proxy
    /// until bald has read them), which the plugin then deletes.
    pub fn use_incremental_cache(&mut self, directory: PathBuf) -> std::io::Result<()> {
        let path = directory.to_str().ok_or_else(|| std::io::Error::other("non-UTF-8 GCC LTO cache path"))?;
        let current = self.collect_gcc_options.as_deref().unwrap_or("'-flto'");
        self.collect_gcc_options = Some(format!("{current} '-flto-incremental={}'", path.replace('\'', "'\\''")));
        self.incremental_cache = Some(directory);
        self.write_script()
    }

    pub fn set_glibc_tunables(&mut self, tunables: String) -> std::io::Result<()> {
        self.glibc_tunables = Some(tunables);
        self.write_script()
    }

    /// Configure the optional multi-LLC LTRANS route for the proxy's child.
    /// An unsupported host or user-supplied MAKE leaves the proxy untouched.
    pub fn configure_ltrans_route(
        &mut self,
        options_routed: bool,
        final_executable: bool,
        claimed_units: usize,
        claimed_bytes: usize,
    ) -> std::io::Result<()> {
        let Some((critical_cpus, other_cpus)) =
            gcc_ltrans_route(options_routed, final_executable, claimed_units, claimed_bytes)
        else {
            return Ok(());
        };
        std::fs::write(self.directory.join(LTRANS_ROUTE_NAME), format!("{critical_cpus}\n{other_cpus}\n"))?;
        self.ltrans_route = true;
        self.write_script()
    }

    #[cfg(unix)]
    fn write_script(&self) -> std::io::Result<()> {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt as _;

        fn quoted(output: &mut Vec<u8>, value: &OsStr) {
            output.push(b'\'');
            for &byte in value.as_bytes() {
                if byte == b'\'' {
                    output.extend_from_slice(b"'\\''");
                } else {
                    output.push(byte);
                }
            }
            output.push(b'\'');
        }

        fn assign(output: &mut Vec<u8>, name: &str, value: &OsStr) {
            output.extend_from_slice(name.as_bytes());
            output.push(b'=');
            quoted(output, value);
            output.push(b'\n');
            output.extend_from_slice(b"export ");
            output.extend_from_slice(name.as_bytes());
            output.push(b'\n');
        }

        let mut script =
            b"#!/bin/sh\nif [ \"${COLLECT_GCC+x}\" != x ]; then\n  COLLECT_GCC=gcc\n  export COLLECT_GCC\nfi\n"
                .to_vec();
        if let Some(options) = &self.collect_gcc_options {
            assign(&mut script, "COLLECT_GCC_OPTIONS", OsStr::new(options));
        }
        if let Some(tunables) = &self.glibc_tunables {
            assign(&mut script, "GLIBC_TUNABLES", OsStr::new(tunables));
        }
        if self.ltrans_route {
            assign(&mut script, MAKE_ROUTE_ENV, self.directory.join(LTRANS_ROUTE_NAME).as_os_str());
            assign(&mut script, "MAKE", self.bald_executable.as_os_str());
        }
        // With bald's GCC cache the output list is rewritten, so no exec.
        script.extend_from_slice(if self.incremental_cache.is_some() { b"out=$(" } else { b"exec " });
        // The compilers belong on every CPU bald was given, not on the
        // performance cores bald keeps for its own workers.
        #[cfg(target_os = "linux")]
        if let Some(cpus) = bald_pool_topology::inherited_cpus()
            && Path::new("/usr/bin/taskset").is_file()
        {
            script.extend_from_slice(b"/usr/bin/taskset -c ");
            script.extend_from_slice(format_cpu_list(cpus).as_bytes());
            script.push(b' ');
        }
        quoted(&mut script, self.real_wrapper.as_os_str());
        script.extend_from_slice(b" \"$@\"");
        if let Some(cache) = &self.incremental_cache {
            script.extend_from_slice(b") || exit $?\n[ -n \"$out\" ] || exit 0\nmkdir -p ");
            quoted(&mut script, cache.join(".bald-links").as_os_str());
            script.extend_from_slice(
                b" || exit 1\nn=0\nprintf '%s\\n' \"$out\" | while IFS= read -r object; do\n  case $object in\n    ",
            );
            quoted(&mut script, cache.as_os_str());
            script.extend_from_slice(b"/*)\n      n=$((n + 1))\n      link=");
            quoted(&mut script, cache.join(".bald-links").as_os_str());
            script.extend_from_slice(
                b"/$$-$n.o\n      ln -f \"$object\" \"$link\" 2>/dev/null || cp -f \"$object\" \"$link\" || exit 1\n      printf '%s\\n' \"$link\" ;;\n    *) printf '%s\\n' \"$object\" ;;\n  esac\ndone",
            );
        }
        script.push(b'\n');
        std::fs::write(&self.proxy, script)
    }

    #[cfg(not(unix))]
    fn write_script(&self) -> std::io::Result<()> {
        Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "GCC LTO wrapper scripts require Unix"))
    }
}

impl Drop for GccLtoWrapper {
    fn drop(&mut self) {
        let _cleanup_result = std::fs::remove_dir_all(&self.directory);
    }
}

/// GCC orders the prerequisites in its generated LTRANS makefile by its cost
/// estimate. On a multi-CCD processor the first (and usually critical-path)
/// compiler can lose hundreds of milliseconds while sharing an LLC with the
/// other LTRANS processes. For the already-routed, very large links, reserve
/// one LLC for that first compiler and let the remaining workers use every
/// other LLC.
fn gcc_ltrans_route(
    options_routed: bool,
    final_executable: bool,
    claimed_units: usize,
    claimed_bytes: usize,
) -> Option<(String, String)> {
    if !cfg!(target_os = "linux")
        || !options_routed
        || !final_executable
        || !POLICY.heavy_volume(claimed_units, claimed_bytes)
    {
        return None;
    }
    let cpus = std::thread::available_parallelism().map_or(1, usize::from);
    if !POLICY.heavy_ltrans(Workload { cpus, claimed_units, claimed_bytes }) {
        return None;
    }
    if bald_env::get(bald_env::Var::Make).is_some()
        || !Path::new("/usr/bin/make").is_file()
        || !Path::new("/usr/bin/taskset").is_file()
    {
        return None;
    }
    gcc_ltrans_cpu_sets()
}

#[cfg(target_os = "linux")]
fn gcc_ltrans_cpu_sets() -> Option<(String, String)> {
    let allowed_cpus: Vec<usize> = match bald_pool_topology::inherited_cpus() {
        Some(cpus) => cpus.to_vec(),
        None => {
            let mut allowed: libc::cpu_set_t = unsafe { std::mem::zeroed() };
            if unsafe { libc::sched_getaffinity(0, std::mem::size_of_val(&allowed), &mut allowed) } != 0 {
                return None;
            }
            (0..CPU_SET_CAPACITY).filter(|&cpu| unsafe { libc::CPU_ISSET(cpu, &allowed) }).collect()
        }
    };
    let &first = allowed_cpus.first()?;
    let cache_root = format!("/sys/devices/system/cpu/cpu{first}/cache");
    let mut shared = None;
    for entry in std::fs::read_dir(cache_root).ok()?.flatten() {
        if std::fs::read_to_string(entry.path().join("level")).ok().is_some_and(|level| level.trim() == "3") {
            shared = std::fs::read_to_string(entry.path().join("shared_cpu_list")).ok();
            break;
        }
    }
    let mut llc = parse_cpu_list(shared?.trim())?;
    llc.retain(|cpu| allowed_cpus.binary_search(cpu).is_ok());
    let others: Vec<usize> = allowed_cpus.into_iter().filter(|cpu| llc.binary_search(cpu).is_err()).collect();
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

#[cfg(target_os = "linux")]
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

#[cfg(target_os = "linux")]
fn format_cpu_list(cpus: &[usize]) -> String {
    cpus.iter().map(usize::to_string).collect::<Vec<_>>().join(",")
}

/// Dispatch the optional GCC MAKE helper before argument parsing or pool
/// creation. The marker exists only in the LTO wrapper's child environment;
/// the parent linker never installs it.
pub fn maybe_run_gcc_make_wrapper() -> Result<(), GccWrapperError> {
    let Some(route) = bald_env::get(bald_env::Var::InternalGccMakeRoute) else {
        return Ok(());
    };
    run_gcc_make_wrapper(Path::new(&route))
}

#[derive(Debug)]
pub enum GccWrapperError {
    MissingRealMake,
    ReadConfig { path: PathBuf, source: std::io::Error },
    Exec { executable: PathBuf, source: std::io::Error },
}

impl GccWrapperError {
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::MissingRealMake | Self::ReadConfig { .. } => 126,
            Self::Exec { .. } => 127,
        }
    }
}

impl std::fmt::Display for GccWrapperError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingRealMake => formatter.write_str("missing internal make path"),
            Self::ReadConfig { path, source } => {
                write!(formatter, "cannot read GCC LTO wrapper configuration {}: {source}", path.display())
            }
            Self::Exec { executable, source } => {
                write!(formatter, "cannot exec {executable:?}: {source}")
            }
        }
    }
}

impl std::error::Error for GccWrapperError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::MissingRealMake => None,
            Self::ReadConfig { source, .. } | Self::Exec { source, .. } => Some(source),
        }
    }
}

#[cfg(unix)]
fn exec(command: &mut std::process::Command, executable: PathBuf) -> Result<(), GccWrapperError> {
    use std::os::unix::process::CommandExt as _;

    let source = command.exec();
    Err(GccWrapperError::Exec { executable, source })
}

#[cfg(not(unix))]
fn exec(_command: &mut std::process::Command, executable: PathBuf) -> Result<(), GccWrapperError> {
    Err(GccWrapperError::Exec {
        executable,
        source: std::io::Error::new(std::io::ErrorKind::Unsupported, "GCC wrapper exec requires Unix"),
    })
}

fn run_gcc_make_wrapper(route_path: &Path) -> Result<(), GccWrapperError> {
    let argv: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    #[cfg(target_os = "linux")]
    {
        let route = std::fs::read_to_string(route_path)
            .map_err(|source| GccWrapperError::ReadConfig { path: route_path.to_owned(), source })?;
        let cpu_sets = {
            let mut lines = route.lines();
            lines.next().zip(lines.next())
        };
        if let Some(makefile) = argv.windows(2).find(|pair| pair[0] == "-f").map(|pair| PathBuf::from(&pair[1]))
            && let Ok(contents) = std::fs::read_to_string(&makefile)
            && let Some((critical, others)) = cpu_sets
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
    }
    #[cfg(not(target_os = "linux"))]
    let _ = route_path;
    let real = PathBuf::from("/usr/bin/make");
    if !real.is_file() {
        return Err(GccWrapperError::MissingRealMake);
    }
    let mut command = std::process::Command::new(&real);
    command.args(argv).env("MAKE", &real).env_remove(MAKE_ROUTE_ENV);
    exec(&mut command, real)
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

// Only the Linux routing and the tests use it.
#[cfg(any(target_os = "linux", test))]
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
// Only the Linux routing and the tests use it.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn gcc_ltrans_elf_has_cache_pressure(data: &[u8]) -> bool {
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
        let sh_bytes = shnum.checked_mul(shentsize).and_then(|bytes| shoff.checked_add(bytes))?;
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
            if name.starts_with(b".gnu.lto_") && !name.starts_with(b".gnu.lto_.") && POLICY.cache_pressure_section(size)
            {
                large_payloads += 1;
                if POLICY.enough_cache_pressure_sections(large_payloads) {
                    return Some(true);
                }
            }
        }
        Some(false)
    }
    parse(data).unwrap_or(false)
}

#[cfg(target_os = "linux")]
fn replace_makefile_atomically(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    use std::io::Write;

    let temporary = path.with_extension(format!("bald-route-{}", std::process::id()));
    let mut file = std::fs::OpenOptions::new().write(true).create_new(true).open(&temporary)?;
    let result = file.write_all(contents);
    drop(file);
    let result = result.and_then(|()| std::fs::rename(&temporary, path));
    if let Err(error) = result {
        return match std::fs::remove_file(&temporary) {
            Ok(()) => Err(error),
            Err(cleanup) if cleanup.kind() == std::io::ErrorKind::NotFound => Err(error),
            Err(cleanup) => Err(std::io::Error::new(
                error.kind(),
                format!("{error}; additionally failed to remove {}: {cleanup}", temporary.display()),
            )),
        };
    }
    Ok(())
}

#[doc(hidden)]
// Only the Linux routing and the tests use it.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn route_gcc_ltrans_makefile(contents: &str, critical: &str, others: &str) -> Option<String> {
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
            let cpus = if target == critical_target { critical } else { others };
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
    if options.contains("-flinker-output=") {
        return None;
    }
    Some(format!("{options} '-flinker-output={}'", if has_regular { "nolto-rel" } else { "rel" }))
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use super::GccLtoWrapper;
    #[cfg(target_os = "linux")]
    use super::{GCC_LTO_ROUTE_GLIBC_TUNABLES, route_gcc_lto_tunables};
    use super::{
        gcc_ltrans_elf_has_cache_pressure, route_gcc_lto_options, route_gcc_ltrans_makefile,
        route_gcc_relocatable_options,
    };
    use bald_binary_read::endian::{ByteOrder, Le};

    fn ltrans_shape_elf(second_payload: bool) -> Vec<u8> {
        let mut names = b"\0.shstrtab\0".to_vec();
        let first_name = names.len() as u32;
        names.extend_from_slice(b".gnu.lto_large_function\0");
        let second_name = names.len() as u32;
        names.extend_from_slice(if second_payload { b".gnu.lto_large_table\0" } else { b".gnu.lto_.decls\0" });

        let section_offset = 64usize;
        let string_offset = section_offset + 4 * 64;
        let mut data = vec![0u8; string_offset];
        data.extend_from_slice(&names);
        data[..4].copy_from_slice(b"\x7fELF");
        data[4] = 2;
        data[5] = 1;
        Le::put_at::<u64>(&mut data, 0x28, section_offset as u64);
        Le::put_at::<u16>(&mut data, 0x3a, 64);
        Le::put_at::<u16>(&mut data, 0x3c, 4);
        Le::put_at::<u16>(&mut data, 0x3e, 1);

        let string_header = section_offset + 64;
        Le::put_at::<u32>(&mut data, string_header, 1);
        Le::put_at::<u64>(&mut data, string_header + 24, string_offset as u64);
        Le::put_at::<u64>(&mut data, string_header + 32, names.len() as u64);
        for (index, name) in [(2usize, first_name), (3, second_name)] {
            let header = section_offset + index * 64;
            Le::put_at::<u32>(&mut data, header, name);
            Le::put_at::<u64>(&mut data, header + 32, (512 << 10) as u64);
        }
        data
    }

    #[test]
    fn isolates_only_co_located_large_lto_payloads() {
        assert!(gcc_ltrans_elf_has_cache_pressure(&ltrans_shape_elf(true)));
        assert!(!gcc_ltrans_elf_has_cache_pressure(&ltrans_shape_elf(false)));
    }

    #[test]
    fn isolates_gccs_first_ltrans_make_target() {
        let makefile = concat!(
            "/tmp/x.ltrans0.ltrans.o:\n",
            "\t@/usr/bin/g++ '-fltrans' '-o' '/tmp/x.ltrans0.ltrans.o'\n",
            "/tmp/x.ltrans1.ltrans.o:\n",
            "\t@/usr/bin/g++ '-fltrans' '-o' '/tmp/x.ltrans1.ltrans.o'\n",
            "all: \\\n",
            "\t/tmp/x.ltrans1.ltrans.o \\\n",
            "\t/tmp/x.ltrans0.ltrans.o\n",
        );
        let routed = route_gcc_ltrans_makefile(makefile, "0", "1-7").unwrap();
        assert!(routed.contains(
            "\t@/usr/bin/taskset -c 0 /usr/bin/g++ '-fltrans' '-o' \
             '/tmp/x.ltrans1.ltrans.o'"
        ));
        assert!(routed.contains(
            "\t@/usr/bin/taskset -c 1-7 /usr/bin/g++ '-fltrans' '-o' \
             '/tmp/x.ltrans0.ltrans.o'"
        ));
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn routes_large_lto_malloc_without_overriding_the_user() {
        assert_eq!(route_gcc_lto_tunables(None, 22_253_392).as_deref(), Some(GCC_LTO_ROUTE_GLIBC_TUNABLES));
        assert_eq!(
            route_gcc_lto_tunables(Some(std::ffi::OsStr::new("glibc.cpu.hwcaps=-AVX512F")), 22_253_392,).as_deref(),
            Some(concat!("glibc.cpu.hwcaps=-AVX512F:", "glibc.malloc.hugetlb=1:glibc.malloc.mmap_threshold=67108864"))
        );
        assert_eq!(route_gcc_lto_tunables(None, (16 << 20) - 1), None);
        for existing in ["glibc.malloc.hugetlb=0", "glibc.malloc.mmap_threshold=131072"] {
            assert_eq!(
                route_gcc_lto_tunables(Some(std::ffi::OsStr::new(existing)), 22_253_392),
                None,
                "overrode {existing}"
            );
        }
        use std::os::unix::ffi::OsStrExt;
        assert_eq!(route_gcc_lto_tunables(Some(std::ffi::OsStr::from_bytes(b"other=\xff")), 22_253_392), None);
    }

    #[test]
    fn limits_saturated_lto_backend_concurrency() {
        let options = "'-O3' '-flto=auto'";
        assert_eq!(
            route_gcc_lto_options(options, 96, 168, 145_108_448).as_deref(),
            Some("'-O3' '-flto=auto' '-flto=48'")
        );
        assert_eq!(route_gcc_lto_options(options, 48, 168, 145_108_448).as_deref(), None);
        assert_eq!(route_gcc_lto_options(options, 96, 127, 145_108_448).as_deref(), None);
        assert_eq!(route_gcc_lto_options(options, 96, 168, (128 << 20) - 1).as_deref(), None);
    }

    #[test]
    fn leaves_explicit_lto_partition_routing_alone() {
        for options in [
            "'-flto=auto' '-flto-partition=1to1'",
            "'-flto=auto' '--param=lto-min-partition=4000'",
            "'-flto=auto' '--param=lto-partitions=64'",
            "'-flto=8'",
        ] {
            assert_eq!(route_gcc_lto_options(options, 96, 168, 145_108_448), None, "unexpected route for {options}");
        }
    }

    #[test]
    fn honors_the_effective_lto_mode() {
        assert_eq!(route_gcc_lto_options("'-flto=auto' '-flto=8'", 96, 168, 145_108_448), None);
        assert!(route_gcc_lto_options("'-flto=8' '-flto=auto'", 96, 168, 145_108_448).is_some());
    }

    #[test]
    fn routes_only_implicit_mixed_relocatable_lto() {
        assert_eq!(
            route_gcc_relocatable_options("'-O2' '-flto'", true).as_deref(),
            Some("'-O2' '-flto' '-flinker-output=nolto-rel'")
        );
        assert_eq!(route_gcc_relocatable_options("'-flto'", false).as_deref(), Some("'-flto' '-flinker-output=rel'"));
        assert_eq!(route_gcc_relocatable_options("'-flto' '-flinker-output=rel'", true), None);
    }

    #[test]
    fn leaves_small_or_low_parallelism_lto_alone() {
        let options = "'-flto=auto'";
        assert_eq!(route_gcc_lto_options(options, 31, 34, 4_747_472), None);
        assert_eq!(route_gcc_lto_options(options, 96, 7, 4_747_472), None);
        assert_eq!(route_gcc_lto_options(options, 96, 34, 262_143), None);
    }

    #[cfg(unix)]
    /// Run a script the test just wrote. A parallel test's fork inherits its
    /// write descriptor until that child execs, and exec fails meanwhile.
    fn run_written(path: &std::path::Path, configure: impl Fn(&mut std::process::Command)) -> std::process::Output {
        for _ in 0..200 {
            let mut command = std::process::Command::new(path);
            configure(&mut command);
            match command.output() {
                Err(error) if error.kind() == std::io::ErrorKind::ExecutableFileBusy => {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                output => return output.unwrap(),
            }
        }
        panic!("{} stayed busy", path.display())
    }

    #[cfg(unix)]
    #[test]
    fn lto_wrapper_applies_quoted_values_only_to_its_child() {
        let mut wrapper = GccLtoWrapper::create(std::path::Path::new("/usr/bin/env")).unwrap();
        let options = "'-flto=auto' 'define=a'\\''b' '$HOME' `literal`";
        let tunables = "glibc.cpu.hwcaps=-AVX512F:quoted='yes'";
        wrapper.set_collect_gcc_options(options.to_string()).unwrap();
        wrapper.set_glibc_tunables(tunables.to_string()).unwrap();
        let directory = wrapper.directory.clone();
        let output = run_written(wrapper.plugin_path(), |command| {
            command.env_remove("COLLECT_GCC").env_remove("COLLECT_GCC_OPTIONS").env_remove("GLIBC_TUNABLES");
        });
        assert!(output.status.success());
        let environment = String::from_utf8(output.stdout).unwrap();
        assert!(environment.lines().any(|line| line == "COLLECT_GCC=gcc"));
        assert!(environment.lines().any(|line| line == format!("COLLECT_GCC_OPTIONS={options}")));
        assert!(environment.lines().any(|line| line == format!("GLIBC_TUNABLES={tunables}")));
        drop(wrapper);
        assert!(!directory.exists());
    }

    #[cfg(unix)]
    #[test]
    fn cached_partitions_reach_the_plugin_as_links_it_may_delete() {
        use std::os::unix::fs::PermissionsExt as _;
        let scratch = std::env::temp_dir().join(format!("bald-gcc-cache-test-{}", std::process::id()));
        let cache = scratch.join("my cache");
        std::fs::create_dir_all(&cache).unwrap();
        let cached = cache.join("ltrans0001.ltrans.o");
        std::fs::write(&cached, b"cached object").unwrap();
        let real = scratch.join("lto-wrapper");
        let script = format!("#!/bin/sh\nprintf '%s\\n' '{}' /elsewhere/fresh.o\n", cached.display());
        std::fs::write(&real, script).unwrap();
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut wrapper = GccLtoWrapper::create(&real).unwrap();
        wrapper.use_incremental_cache(cache.clone()).unwrap();
        assert!(wrapper.collect_gcc_options().unwrap().ends_with(&format!("'-flto-incremental={}'", cache.display())));
        let output = run_written(wrapper.plugin_path(), |_| {});
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        let listed = String::from_utf8(output.stdout).unwrap();
        let lines: Vec<&str> = listed.lines().collect();
        assert_eq!(lines.len(), 2, "{listed}");
        assert!(lines[0].starts_with(cache.join(".bald-links").to_str().unwrap()), "{listed}");
        assert_eq!(lines[1], "/elsewhere/fresh.o");
        assert_eq!(std::fs::read(lines[0]).unwrap(), b"cached object");
        // The plugin deletes what it was handed; the cache keeps its object.
        drop(wrapper);
        assert!(std::path::Path::new(lines[0]).is_file(), "bald reads the link after dropping the proxy");
        std::fs::remove_file(lines[0]).unwrap();
        assert!(cached.is_file());
        std::fs::remove_dir_all(&scratch).unwrap();
    }
}
