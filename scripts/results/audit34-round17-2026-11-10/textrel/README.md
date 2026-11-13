> Raw audit artifacts referenced here are archived outside Git. See [archive retrieval](../../../../docs/audit34/ARTIFACTS.md).

# Text-relocation and load-bias-anchor verification

The baseline is immutable `4864b8ef41`; the relevant relocation-recovery and
dynamic-symbol paths are unchanged in the newly reported `2fced2a5de` batch.

`i386-baseline.log` records a real qemu-i386 runtime failure: bald in LLD mode
segfaults after omitting both GOT-address RELATIVE words. GNU ld 2.44, intact
LLD 23.1.1 and bald GNU mode all exit 0, retaining two RELATIVE records and two
TLS TPOFF slots. The extracted i386 glibc loader is 2.41; qemu-i386 is 10.0.13.
The pinned LLD executable's SHA256 is
`acf9413ba755c639cd394ba156cdaabd3a859138ce7885dfe0b9f6bf3f287278`.

`load-bias-baseline.log` records nameless hidden GLOBAL dynamic symbols in all
four PPC64/PPC32/SPARC cases. GNU reference outputs instead use local section
symbols. The report's claimed GNU consumer rejection **does not reproduce on
Debian GNU ld 2.44**: all four exact empty-consumer commands succeed; consumers
with required get/tab references also succeeded. The repair addresses the
explicit no-nameless-global table contract and retains the 4/1/1/1 required
loader fixups. It does not claim a reproduced Debian consumer failure.

Private tools are configured by sourcing `round16-env.sh` and then
`/workspace/.bald-tools/round17-textrel-env.sh`. Reproduction scripts take a
candidate executable path as their first argument; add `--expect-fixed` for
post-repair assertions. They use the recorded private reference paths and
`audit34_textrelrun.rs` fixture sources. No global loader installation is needed.

Fresh all-cohort candidate verification passes (`/dev/shm/round17-cohort-candidate`).
`i386-after.log` records four successful executions, including both reference
linkers and both repaired personalities, plus exact 2 RELATIVE / 2 TPOFF checks.
`load-bias-after.log` records four repaired anchor variants without nameless
globals; all retain the required 4/1/1/1 loader words and GNU consumers accept
them. The scripts assert these counts rather than merely printing them.
