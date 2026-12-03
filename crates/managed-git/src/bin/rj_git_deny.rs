//! `rj-git-deny`: Native refusal helper for `core.sshCommand` and `diff.external` (01 §6).

use std::process::ExitCode;

fn main() -> ExitCode {
    eprintln!("rj-git-deny: external ssh/diff helper blocked by RJDeskTop managed Git policy");
    ExitCode::from(126)
}
