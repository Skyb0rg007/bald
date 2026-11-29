use std::sync::LazyLock;

use serde::Deserialize;

#[derive(Deserialize)]
pub(crate) struct Platform {
    pub(crate) key: String,
    pub(crate) os: String,
    pub(crate) cpu: String,
    pub(crate) libc: Option<String>,
    pub(crate) target: String,
}

impl Platform {
    pub(crate) fn executable(&self, name: &str) -> String {
        if self.os == "win32" { format!("{name}.exe") } else { name.to_owned() }
    }
}

#[derive(Deserialize)]
pub(crate) struct Frontend {
    pub(crate) name: String,
    binaries: Vec<String>,
    /// Shipped only to glibc Linux, the one platform that runs them.
    #[serde(default)]
    glibc_binaries: Vec<String>,
}

impl Frontend {
    /// The binaries this frontend ships to `platform`.
    pub(crate) fn binaries(&self, platform: &Platform) -> impl Iterator<Item = &String> {
        let glibc = platform.libc.as_deref() == Some("glibc");
        self.binaries.iter().chain(self.glibc_binaries.iter().filter(move |_| glibc))
    }

    /// The binaries this frontend ships to any platform.
    pub(crate) fn all_binaries(&self) -> impl Iterator<Item = &String> {
        self.binaries.iter().chain(&self.glibc_binaries)
    }
}

#[derive(Deserialize)]
pub(crate) struct Distribution {
    pub(crate) platforms: Vec<Platform>,
    pub(crate) frontends: Vec<Frontend>,
}

pub(crate) const PLATFORM_DATA: &str = include_str!("../../../npm/platforms.json");
pub(crate) static DISTRIBUTION: LazyLock<Distribution> =
    LazyLock::new(|| serde_json::from_str(PLATFORM_DATA).expect("valid npm/platforms.json"));

pub fn frontend_names() -> impl Iterator<Item = &'static str> {
    DISTRIBUTION.frontends.iter().map(|frontend| frontend.name.as_str())
}

pub fn platform_names() -> impl Iterator<Item = &'static str> {
    DISTRIBUTION.platforms.iter().map(|platform| platform.key.as_str())
}
