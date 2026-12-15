/*
 * [INPUT]: Receives a fixed engine mode, including macOS paired recovery startup, and resolves the enclosing macOS bundle.
 * [OUTPUT]: Replaces the launcher with the bundled engine or reports a fixed error.
 * [POS]: Tauri sidecar entrypoint. Unix exec preserves the supervised PID and stdio.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */

use std::env;
use std::ffi::OsStr;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, ExitCode};

fn launch() -> Result<(), &'static str> {
    let mut args = env::args_os().skip(1);
    let mode = match (args.next(), args.next()) {
        (None, None) => None,
        (Some(arg), None)
            if [
                "--model-smoke",
                "--backup-export",
                "--backup-recover",
                "--import-legacy-copy",
                "--recovered-workspace",
            ]
            .iter()
            .any(|mode| arg.as_os_str() == OsStr::new(mode)) =>
        {
            Some(arg)
        }
        #[cfg(target_os = "macos")]
        (Some(arg), None)
            if arg == OsStr::new("--capture-rollback-set")
                || arg == OsStr::new("--verify-rollback-set")
                || arg == OsStr::new("--replay-rollback-set")
                || arg == OsStr::new("--paired-recovery-workspace")
                || arg == OsStr::new("--inspect-rollback-set")
                || arg == OsStr::new("--verify-rollback-installer") =>
        {
            Some(arg)
        }
        _ => return Err("invalid launch arguments"),
    };

    let launcher = env::current_exe().map_err(|_| "could not locate the launcher")?;
    let contents = launcher
        .parent()
        .filter(|dir| dir.file_name() == Some(OsStr::new("MacOS")))
        .and_then(Path::parent)
        .filter(|dir| dir.file_name() == Some(OsStr::new("Contents")))
        .ok_or("invalid application bundle layout")?;
    let runtime = contents.join("Resources/sidecar/runtime");

    let mut command = Command::new(runtime.join("drishtinet-engine"));
    command.current_dir(&runtime);
    if let Some(mode) = mode {
        command.arg(mode);
    }

    let _ = command.exec();
    Err("could not execute the bundled engine")
}

fn main() -> ExitCode {
    if let Err(message) = launch() {
        eprintln!("drishtinet-sidecar: {message}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
