//! `--name=value` for options whose arm reads the value as the next word.
//!
//! getopt accepts the joined spelling for every long option that takes a
//! value, so ld, lld and mold all read `--dynamic-linker=/lib/ld.so` or
//! `--output=a.out`. The arms here take the separated form; this adapter
//! splits the joined one and hands the value back as the next argument.

/// Value-taking options whose arms read the value from the next argument.
const SEPARATED_VALUE: &[&str] = &[
    "architecture",
    "assert",
    "chroot",
    "discard-section",
    "dynamic-linker",
    "filler",
    "fini",
    "gpsize",
    "init",
    "library",
    "library-path",
    "Map",
    "mri-script",
    "no-discard-section",
    "output",
    "physical-image-base",
    "plugin",
    "section-align",
    "section-order",
    "split-stack-adjust-size",
    "task-link",
    "version-exports-section",
];

pub(crate) struct JoinedValues<'a, 'arg, I> {
    rest: &'a mut I,
    value: Option<&'arg str>,
}

impl<'a, 'arg, I: Iterator<Item = &'arg str>> JoinedValues<'a, 'arg, I> {
    pub(crate) fn new(rest: &'a mut I) -> Self {
        Self { rest, value: None }
    }

    /// The option part of a joined `--name=value`, queueing the value as
    /// the next argument; anything else unchanged.
    pub(crate) fn split(&mut self, arg: &'arg str) -> &'arg str {
        let dashes = if arg.starts_with("--") { 2 } else { 1 };
        let Some((name, value)) = arg[dashes.min(arg.len())..].split_once('=') else {
            return arg;
        };
        if !SEPARATED_VALUE.contains(&name) {
            return arg;
        }
        self.value = Some(value);
        &arg[..dashes + name.len()]
    }
}

impl<'arg, I: Iterator<Item = &'arg str>> Iterator for JoinedValues<'_, 'arg, I> {
    type Item = &'arg str;

    fn next(&mut self) -> Option<&'arg str> {
        self.value.take().or_else(|| self.rest.next())
    }
}
