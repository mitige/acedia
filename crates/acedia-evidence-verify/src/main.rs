#![forbid(unsafe_code)]

use acedia_evidence_verify::VerifyArgs;
use clap::Parser;
use std::io;
use std::process::ExitCode;

fn main() -> io::Result<ExitCode> {
    // Also accept the pinned command's single-dash, long option names. Leave
    // non-UTF-8 paths, unknown arguments and paths following `--` untouched.
    let mut options = true;
    let args = std::env::args_os().map(|arg| {
        if arg == "--" {
            options = false;
        }
        if let Some(text) = arg.to_str()
            && options
            && matches!(
                text.split('=').next(),
                Some(
                    "-json"
                        | "-sha256"
                        | "-require-bindings"
                        | "-max-archive-bytes"
                        | "-max-entries"
                        | "-max-manifest-bytes"
                        | "-max-expanded-bytes"
                )
            )
        {
            return format!("-{text}").into();
        }
        arg
    });
    VerifyArgs::parse_from(args).run(io::stdout().lock())
}
