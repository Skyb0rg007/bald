//! Target applicability shared by argument collection and target validation.
#[derive(Clone, Copy, Debug)]
pub enum Family {
    Arm,
    Aarch64,
    Riscv,
    Ppc64,
    S390,
    X86,
    X86_64,
}

impl Family {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Arm => "arm",
            Self::Aarch64 => "aarch64",
            Self::Riscv => "riscv",
            Self::Ppc64 => "ppc64",
            Self::S390 => "s390x",
            Self::X86 => "x86",
            Self::X86_64 => "x86-64",
        }
    }
}

// A single table expands to a string match, so ordinary options do not scan
// an architecture list on the parsing path.
macro_rules! target_options {
    ($($name:literal $([$negative:literal])? => $family:ident),* $(,)?) => {
        /// Canonical long options and `-z` keyword names with a target policy.
        pub fn option(value: &str) -> Option<(&'static str, Family)> {
            match value.split('=').next()? {
                $($name => Some(($name, Family::$family)),)*
                _ => None,
            }
        }
        /// A disabling long spelling removes the corresponding active request.
        pub fn negative_option(value: &str) -> Option<&'static str> {
            match value {
                $($($negative => Some($name),)?)*
                _ => None,
            }
        }
    };
}
target_options! {
    "--s390-pgste" => S390,
    "--fix-cortex-a8" ["--no-fix-cortex-a8"] => Arm,
    "--be8" => Arm,
    "--be32" => Arm,
    "--execute-only" ["--no-execute-only"] => Aarch64,
    "--cmse-implib" => Arm,
    "--fix-cortex-a53-843419" ["--no-fix-cortex-a53-843419"] => Aarch64,
    "--fix-cortex-a53-835769" ["--no-fix-cortex-a53-835769"] => Aarch64,
    "--relax-gp" ["--no-relax-gp"] => Riscv,
    "--toc-optimize" ["--no-toc-optimize"] => Ppc64,
    "--pcrel-optimize" ["--no-pcrel-optimize"] => Ppc64,
    "force-bti" => Aarch64,
    "pac-plt" => Aarch64,
    "pauth-report" => Aarch64,
    "bti-report" => Aarch64,
    "gcs" => Aarch64,
    "gcs-report" => Aarch64,
    "gcs-report-dynamic" => Aarch64,
    "zicfilp" => Riscv,
    "zicfiss" => Riscv,
    "zicfiss-report" => Riscv,
    "zicfilp-unlabeled-report" => Riscv,
    "ibt" => X86,
    "ibtplt" => X86,
    "shstk" => X86,
    "cet-report" => X86,
    "mark-plt" => X86,
    "nomark-plt" => X86,
    "call-nop" => X86,
    "x86-64-baseline" => X86,
    "x86-64-v2" => X86,
    "x86-64-v3" => X86,
    "x86-64-v4" => X86,
    "isa-level-report" => X86,
    "rewrite-endbr" => X86_64,
    "norewrite-endbr" => X86_64,
    "indirect-extern-access" => X86,
    "noindirect-extern-access" => X86,
    "noextern-protected-data" => X86,
    "noreloc-overflow" => X86_64,
    "lam-u48" => X86_64,
    "lam-u57" => X86_64,
    "lam-report" => X86_64,
    "lam-u48-report" => X86_64,
    "lam-u57-report" => X86_64,
}
