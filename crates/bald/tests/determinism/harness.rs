//! Link a case repeatedly and compare the bytes.

use std::ffi::OsString;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::SystemTime;

/// How a flavor spells a worker count.
#[derive(Clone, Copy)]
pub enum Threads {
    /// `--threads=N` (ELF, MinGW, Wasm).
    Gnu,
    /// `-thread_count N` (ld64).
    Ld64,
}

impl Threads {
    fn args(self, n: usize) -> Vec<String> {
        match self {
            Threads::Gnu => vec![format!("--threads={n}")],
            Threads::Ld64 => vec!["-thread_count".into(), n.to_string()],
        }
    }
}

/// A link to repeat: `bald args` in `dir`, writing `output` and `extra`
/// files (a map, an import library) that must be deterministic too.
pub struct Link {
    pub name: String,
    pub dir: PathBuf,
    pub args: Vec<String>,
    pub output: PathBuf,
    pub extra: Vec<PathBuf>,
    pub threads: Threads,
}

/// How hard to look.
pub struct Mode {
    pub long: bool,
}

impl Mode {
    pub fn from_env() -> Mode {
        Mode {
            long: std::env::var_os("BALD_DETERMINISM_LONG").is_some_and(|v| v != "0"),
        }
    }

    fn thread_counts(&self) -> &'static [usize] {
        if self.long {
            &[1, 2, 3, 7, 16, 32, 64]
        } else {
            &[1, 2, 7, 32]
        }
    }

    fn repeats(&self) -> usize {
        if self.long { 6 } else { 1 }
    }
}

enum Cache {
    Off,
    At(PathBuf),
}

/// One link's settings beyond the case's arguments.
struct Run {
    threads: Option<usize>,
    /// Workers through RAYON_NUM_THREADS rather than the option.
    env_threads: bool,
    no_fork: bool,
    cache: Cache,
}

impl Run {
    fn fresh(threads: Option<usize>) -> Run {
        Run {
            threads,
            env_threads: false,
            no_fork: false,
            cache: Cache::Off,
        }
    }
}

/// The bytes of a link's outputs, or why there are none.
type Outputs = Result<Vec<Vec<u8>>, String>;

/// Every difference found, with what reproduces it.
#[derive(Default)]
pub struct Findings {
    pub failures: Vec<String>,
    /// Links compared with their case's reference.
    pub compared: usize,
}

impl Findings {
    /// Panic with every finding, if any.
    pub fn check(self) {
        eprintln!(
            "determinism: {} links compared, {} differ",
            self.compared,
            self.failures.len()
        );
        assert!(
            self.failures.is_empty(),
            "{} nondeterministic link(s):\n{}",
            self.failures.len(),
            self.failures.join("\n")
        );
    }
}

fn bald() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_bald"))
}

impl Link {
    fn command(&self, run: &Run) -> Command {
        let mut command = Command::new(bald());
        command.current_dir(&self.dir);
        for (key, _) in std::env::vars_os() {
            if key.to_string_lossy().starts_with("BALD_") || key == "RAYON_NUM_THREADS" {
                command.env_remove(key);
            }
        }
        // After the case's arguments: a Wasm link must start with --wasm.
        command.args(&self.args);
        // Wasm links never fork, and take no --no-fork.
        if run.no_fork && self.args.first().is_none_or(|first| first != "--wasm") {
            command.arg("--no-fork");
        }
        if let Some(n) = run.threads {
            if run.env_threads {
                command.env("RAYON_NUM_THREADS", n.to_string());
            } else {
                command.args(self.threads.args(n));
            }
        }
        match &run.cache {
            Cache::Off => command.env("BALD_CACHE", "0"),
            Cache::At(path) => command.env("BALD_CACHE", path),
        };
        command
    }

    fn link(&self, run: &Run) -> Outputs {
        let out = self.command(run).output().unwrap();
        if !out.status.success() {
            return Err(format!(
                "link failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        std::iter::once(&self.output)
            .chain(&self.extra)
            .map(|path| std::fs::read(path).map_err(|e| format!("{}: {e}", path.display())))
            .collect()
    }

    fn remove_outputs(&self) {
        for path in std::iter::once(&self.output).chain(&self.extra) {
            let _ = std::fs::remove_file(path);
        }
    }

    /// A shell line that reruns `run`.
    fn repro(&self, run: &Run) -> String {
        let command = self.command(run);
        let mut line = format!("cd {} && ", self.dir.display());
        for (key, value) in command.get_envs() {
            if let Some(value) = value {
                let _ = write!(line, "{}={} ", key.display(), value.display());
            }
        }
        line.push_str(&bald().display().to_string());
        for arg in command.get_args() {
            let _ = write!(line, " '{}'", arg.display());
        }
        line
    }

    /// Compare `got` with `reference`; keep both and a repro on a mismatch.
    fn compare(
        &self,
        findings: &mut Findings,
        variant: &str,
        reference: &[Vec<u8>],
        got: Outputs,
        run: &Run,
    ) {
        findings.compared += 1;
        let problem = match got {
            Err(error) => error,
            Ok(got) => {
                let Some((index, (want, have))) = reference
                    .iter()
                    .zip(&got)
                    .enumerate()
                    .find(|(_, (want, have))| want != have)
                else {
                    return;
                };
                let file = if index == 0 {
                    &self.output
                } else {
                    &self.extra[index - 1]
                };
                let first = want
                    .iter()
                    .zip(have.iter())
                    .position(|(a, b)| a != b)
                    .unwrap_or(want.len().min(have.len()));
                let keep = keep_dir(&self.name, variant);
                let stem = file.file_name().unwrap().to_string_lossy().into_owned();
                std::fs::write(keep.join(format!("{stem}.reference")), want).unwrap();
                std::fs::write(keep.join(format!("{stem}.got")), have).unwrap();
                format!(
                    "{stem} differs at byte {first:#x} ({} vs {} bytes); both kept in {}",
                    want.len(),
                    have.len(),
                    keep.display()
                )
            }
        };
        let repro = self.repro(run);
        let keep = keep_dir(&self.name, variant);
        std::fs::write(keep.join("repro.sh"), format!("{repro}\n")).unwrap();
        findings.failures.push(format!(
            "[{}] {variant}: {problem}\n    repro: {repro}",
            self.name
        ));
    }
}

/// `$TMPDIR/bald-determinism/<case>/<variant>`, kept after the test.
fn keep_dir(case: &str, variant: &str) -> PathBuf {
    let dir = std::env::temp_dir()
        .join("bald-determinism")
        .join(case)
        .join(variant.replace(['/', ' ', '='], "_"));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// `len` bytes of xorshift garbage.
fn garbage(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed | 1;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as u8
        })
        .collect()
}

/// Overwrite `path` with garbage of `len` bytes, keeping its mtime when
/// `keep_mtime` (a build tool that restores timestamps). An edit that
/// restores the mtime within the clock tick of the link's last write keeps
/// the old ctime too, which bald documents as undetectable, so that case
/// first waits longer than any kernel's tick.
fn clobber(path: &Path, len: usize, keep_mtime: bool) {
    if keep_mtime {
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let mtime: Option<SystemTime> = std::fs::metadata(path).and_then(|m| m.modified()).ok();
    std::fs::write(path, garbage(len, len as u64)).unwrap();
    if keep_mtime && let Some(mtime) = mtime {
        std::fs::File::options()
            .write(true)
            .open(path)
            .unwrap()
            .set_modified(mtime)
            .unwrap();
    }
}

/// Link `link` at every thread count (repeatedly, in long mode) and over
/// garbage outputs, with and without the relink cache; record every link
/// whose bytes differ from the first fresh one.
pub fn check(link: &Link, mode: &Mode, findings: &mut Findings) {
    std::fs::create_dir_all(link.output.parent().unwrap()).unwrap();
    link.remove_outputs();
    let first = Run::fresh(Some(1));
    let reference = match link.link(&first) {
        Ok(reference) => reference,
        Err(error) => {
            link.compare(findings, "reference", &[], Err(error), &first);
            return;
        }
    };
    for repeat in 0..mode.repeats() {
        for &n in mode.thread_counts() {
            let run = Run {
                threads: Some(n),
                env_threads: mode.long && repeat % 3 == 1,
                no_fork: mode.long && repeat % 3 == 2,
                cache: Cache::Off,
            };
            link.remove_outputs();
            let got = link.link(&run);
            let how = if run.env_threads {
                "RAYON_NUM_THREADS"
            } else if run.no_fork {
                "threads, --no-fork"
            } else {
                "threads"
            };
            link.compare(
                findings,
                &format!("{how}={n} #{repeat}"),
                &reference,
                got,
                &run,
            );
        }
    }

    let size = reference[0].len();
    let sizes = [
        ("same-size", size),
        ("larger", size * 2 + 4097),
        ("smaller", size / 3),
    ];
    // Over an existing file, with no cache to consult.
    for (what, len) in sizes {
        link.remove_outputs();
        clobber(&link.output, len, false);
        let run = Run::fresh(None);
        let got = link.link(&run);
        link.compare(
            findings,
            &format!("over {what} garbage"),
            &reference,
            got,
            &run,
        );
    }
    // Relinks through the cache after something else wrote the output.
    let cache = link.dir.join(format!("{}.cache", link.name));
    let cached = || Run {
        threads: None,
        env_threads: false,
        no_fork: false,
        cache: Cache::At(cache.clone()),
    };
    let _ = std::fs::remove_file(&cache);
    let _ = std::fs::remove_dir_all(&cache);
    link.remove_outputs();
    let got = link.link(&cached());
    link.compare(findings, "cached first link", &reference, got, &cached());
    let got = link.link(&cached());
    link.compare(findings, "cached null relink", &reference, got, &cached());
    for (what, len) in sizes {
        for keep_mtime in [false, true] {
            clobber(&link.output, len, keep_mtime);
            let got = link.link(&cached());
            let variant = format!(
                "cached relink over {what} garbage{}",
                if keep_mtime { " (mtime kept)" } else { "" }
            );
            link.compare(findings, &variant, &reference, got, &cached());
        }
    }
    let _ = std::fs::remove_file(&cache);
    let _ = std::fs::remove_dir_all(&cache);
}

/// The arguments as owned strings.
pub fn strings<S: AsRef<std::ffi::OsStr>>(args: &[S]) -> Vec<String> {
    args.iter()
        .map(|arg| OsString::from(arg.as_ref()).into_string().unwrap())
        .collect()
}
