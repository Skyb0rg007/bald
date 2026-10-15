use crate::options::Options;
use anyhow::{Context, Result, ensure};
use std::{
    ffi::OsString,
    path::{Path, PathBuf},
    process::Command,
};

pub struct Built {
    pub path: PathBuf,
    pub version: String,
}

struct Sdk<'a>(&'a Options);

impl Sdk<'_> {
    fn config(&self, args: &[&str]) -> Result<String> {
        let output = Command::new(&self.0.llvm_config)
            .args(args)
            .output()
            .with_context(|| format!("cannot run {:?}", self.0.llvm_config))?;
        ensure!(
            output.status.success(),
            "{:?} {} failed: {}",
            self.0.llvm_config,
            args.join(" "),
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(String::from_utf8(output.stdout)?.trim().to_owned())
    }

    fn flags(&self) -> Result<Vec<OsString>> {
        #[cfg(windows)]
        {
            let libdir = PathBuf::from(self.config(&["--libdir"])?);
            let mut flags: Vec<OsString> = vec![
                format!("-I{}", self.config(&["--includedir"])?).into(),
                "-D__STDC_CONSTANT_MACROS".into(),
                "-D__STDC_FORMAT_MACROS".into(),
                "-D__STDC_LIMIT_MACROS".into(),
                "-fms-runtime-lib=dll".into(),
                "-Xclang".into(),
                "-fno-dllexport-inlines".into(),
                "-Xlinker".into(),
                "/nodefaultlib:libcmt".into(),
            ];
            for name in self
                .config(&["--libnames", "lto", "all-targets"])?
                .split_whitespace()
            {
                flags.push(libdir.join(Path::new(name).with_extension("lib")).into());
            }
            flags.extend(
                self.config(&["--system-libs"])?
                    .split_whitespace()
                    .map(Into::into),
            );
            Ok(flags)
        }
        #[cfg(not(windows))]
        {
            let text = self.config(&[
                "--cxxflags",
                "--ldflags",
                "--system-libs",
                "--libs",
                "--link-shared",
                "lto",
                "all-targets",
            ])?;
            let mut flags: Vec<OsString> = shlex::split(&text)
                .context("llvm-config returned malformed shell quoting")?
                .into_iter()
                .map(Into::into)
                .collect();
            flags.extend([
                "-Xlinker".into(),
                "-rpath".into(),
                "-Xlinker".into(),
                self.config(&["--libdir"])?.into(),
            ]);
            if cfg!(target_os = "macos") {
                flags.push("-Wl,-headerpad_max_install_names".into());
            }
            Ok(flags)
        }
    }
}

pub fn helper(
    options: &Options,
    verify: impl FnOnce(&Path, &str, &Path) -> Result<()>,
) -> Result<Built> {
    let sdk = Sdk(options);
    let version = sdk.config(&["--version"])?;
    let major: u32 = version
        .split('.')
        .next()
        .context("missing LLVM version")?
        .parse()
        .context("invalid LLVM major version")?;
    ensure!(
        sdk.config(&["--shared-mode", "lto", "all-targets"])? == "shared",
        "the helper must share the LLVM runtime with libLTO; use a shared LLVM SDK"
    );
    let name = format!(
        "{}bald-lto-{major}{}",
        std::env::consts::DLL_PREFIX,
        std::env::consts::DLL_SUFFIX
    );
    let output = match &options.install_dir {
        Some(dir) => dir.join(&name),
        None => options.output.clone().unwrap_or_else(|| {
            PathBuf::from(format!(
                "target/ci-test/{}bald-lto{}",
                std::env::consts::DLL_PREFIX,
                std::env::consts::DLL_SUFFIX
            ))
        }),
    };
    let output = std::path::absolute(output)?;
    let parent = output
        .parent()
        .context("helper output has no parent directory")?;
    std::fs::create_dir_all(parent)?;
    let output = if output.exists() {
        output.canonicalize()?
    } else {
        parent.canonicalize()?.join(
            output
                .file_name()
                .context("helper output has no file name")?,
        )
    };
    let temporary_dir = tempfile::Builder::new()
        .prefix(".bald-lto-build-")
        .tempdir_in(output.parent().unwrap())?;
    let temporary = temporary_dir.path().join(&name);
    let bindir = PathBuf::from(sdk.config(&["--bindir"])?);
    let compiler = options.cxx.clone().unwrap_or_else(|| {
        bindir
            .join(format!("clang++{}", std::env::consts::EXE_SUFFIX))
            .into()
    });
    let sources = match &options.sources {
        Some(sources) => sources.clone(),
        None => {
            let sources = temporary_dir.path().join("adapter");
            crate::sources::write(&sources)?;
            sources
        }
    };
    let mut command = Command::new(&compiler);
    command.args([sources.join("main.cpp"), sources.join("metadata.cpp")]);
    command.args(sdk.flags()?).args(["-std=c++17", "-O2"]);
    if cfg!(target_os = "macos") {
        command
            .arg("-dynamiclib")
            .arg("-fPIC")
            .arg(format!("-Wl,-install_name,@rpath/{name}"));
    } else {
        command.arg("-shared");
        if !cfg!(windows) {
            command.arg("-fPIC");
        }
    }
    command.arg("-o").arg(&temporary);
    let (status, diagnostics) = if options.quiet {
        let result = command.output();
        let result = result.with_context(|| format!("cannot run C++ compiler {compiler:?}"))?;
        let text = String::from_utf8_lossy(&result.stderr).into_owned();
        (result.status, text)
    } else {
        let status = command.status();
        let status = status.with_context(|| format!("cannot run C++ compiler {compiler:?}"))?;
        (status, String::new())
    };
    ensure!(
        status.success(),
        "C++ compiler {compiler:?} failed ({status}){}{diagnostics}",
        if diagnostics.is_empty() { "" } else { ":\n" }
    );
    verify(&temporary, &version, &bindir)?;
    std::fs::rename(&temporary, &output)
        .with_context(|| format!("cannot install {}", output.display()))?;
    Ok(Built {
        path: output,
        version,
    })
}
