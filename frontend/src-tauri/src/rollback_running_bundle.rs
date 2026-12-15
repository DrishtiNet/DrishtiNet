//! [INPUT]: Uses the executing process, its enclosing app, and one release selected by rollback_trust.
//! [OUTPUT]: Verifies the approved Developer ID, app identity and exact arm64 CodeDirectory of the app and live process.
//! [POS]: Checks the media-derived code hash before replay consent in the prior bundle.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::{
    ffi::OsStr,
    io::Read,
    os::unix::{ffi::OsStrExt, io::AsRawFd},
    path::Path,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use crate::{rollback_installer::ReleaseApproval, rollback_trust::ApprovedRelease};

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum BundleError {
    MissingApproval,
    InvalidBundle,
    IdentityMismatch,
    SystemCheckFailed,
    TimedOut,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct RunningBundleIdentity<'a> {
    bundle_identifier: &'a str,
    team_id: &'a str,
    version: &'a str,
}

pub(crate) fn verify_running_bundle<'a>(
    selected: &ApprovedRelease<'a>,
    media_cdhash: &str,
) -> Result<RunningBundleIdentity<'a>, BundleError> {
    let executable = std::env::current_exe().map_err(|_| BundleError::InvalidBundle)?;
    if !executable.is_absolute()
        || executable.canonicalize().ok().as_deref() != Some(executable.as_path())
    {
        return Err(BundleError::InvalidBundle);
    }
    let deadline = Instant::now() + Duration::from_secs(60);
    verify(
        &executable,
        &selected.approval(),
        media_cdhash,
        |tool, args, output| run(tool, args, output, deadline),
    )
}

#[derive(Clone, Copy)]
enum Tool {
    Codesign,
    Spctl,
    Plutil,
}

fn verify<'a>(
    executable: &Path,
    approval: &ReleaseApproval<'a>,
    media_cdhash: &str,
    mut check: impl FnMut(Tool, &[&OsStr], bool) -> Result<Vec<u8>, BundleError>,
) -> Result<RunningBundleIdentity<'a>, BundleError> {
    if [
        approval.release_id,
        approval.bundle_identifier,
        approval.team_id,
        approval.version,
    ]
    .contains(&"")
    {
        return Err(BundleError::MissingApproval);
    }
    if media_cdhash.len() != 40
        || !media_cdhash
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(BundleError::MissingApproval);
    }
    let macos = executable.parent().ok_or(BundleError::InvalidBundle)?;
    let contents = macos.parent().ok_or(BundleError::InvalidBundle)?;
    let bundle = contents.parent().ok_or(BundleError::InvalidBundle)?;
    if !macos.ends_with("MacOS")
        || !contents.ends_with("Contents")
        || bundle.extension() != Some(OsStr::new("app"))
    {
        return Err(BundleError::InvalidBundle);
    }
    let app = bundle.as_os_str();
    // The policy parser restricts every interpolated value to its ASCII identifier alphabet.
    let requirement = format!(
        "=anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists \
         and certificate leaf[field.1.2.840.113635.100.6.1.13] exists \
         and certificate leaf[subject.OU] = \"{}\" and identifier \"{}\" \
         and info[CFBundleShortVersionString] = \"{}\"",
        approval.team_id, approval.bundle_identifier, approval.version
    );
    check(
        Tool::Codesign,
        &[
            "--verify".as_ref(),
            "--deep".as_ref(),
            "--strict".as_ref(),
            "--all-architectures".as_ref(),
            app,
        ],
        false,
    )?;
    check(
        Tool::Codesign,
        &[
            "--verify".as_ref(),
            "--strict".as_ref(),
            "--all-architectures".as_ref(),
            "-R".as_ref(),
            requirement.as_ref(),
            app,
        ],
        false,
    )?;

    let info = contents.join("Info.plist");
    let name = executable.file_name().ok_or(BundleError::InvalidBundle)?;
    for (key, expected) in [
        ("CFBundleExecutable", name.as_bytes()),
        ("CFBundleIdentifier", approval.bundle_identifier.as_bytes()),
        ("CFBundleShortVersionString", approval.version.as_bytes()),
    ] {
        let bytes = check(
            Tool::Plutil,
            &[
                "-extract".as_ref(),
                key.as_ref(),
                "raw".as_ref(),
                "-expect".as_ref(),
                "string".as_ref(),
                "-n".as_ref(),
                "-o".as_ref(),
                "-".as_ref(),
                info.as_os_str(),
            ],
            true,
        )?;
        if bytes != expected {
            return Err(BundleError::IdentityMismatch);
        }
    }
    if check(Tool::Spctl, &["--status".as_ref()], true)? != b"assessments enabled\n" {
        return Err(BundleError::SystemCheckFailed);
    }
    check(
        Tool::Spctl,
        &[
            "--assess".as_ref(),
            "--type".as_ref(),
            "execute".as_ref(),
            "--ignore-cache".as_ref(),
            app,
        ],
        false,
    )?;
    // Validate live code as well as the static app currently occupying the executable's path.
    let live_requirement = format!(r#"{requirement} and cdhash H"{media_cdhash}""#);
    check(
        Tool::Codesign,
        &[
            "--verify".as_ref(),
            "--strict".as_ref(),
            "--architecture".as_ref(),
            "arm64".as_ref(),
            "-R".as_ref(),
            live_requirement.as_ref(),
            app,
        ],
        false,
    )?;
    let pid = format!("+{}", std::process::id());
    check(
        Tool::Codesign,
        &[
            "--verify".as_ref(),
            "--verbose".as_ref(),
            "-R".as_ref(),
            live_requirement.as_ref(),
            pid.as_ref(),
        ],
        false,
    )?;
    Ok(RunningBundleIdentity {
        bundle_identifier: approval.bundle_identifier,
        team_id: approval.team_id,
        version: approval.version,
    })
}

fn run(
    tool: Tool,
    args: &[&OsStr],
    output: bool,
    deadline: Instant,
) -> Result<Vec<u8>, BundleError> {
    let program = match tool {
        Tool::Codesign => "/usr/bin/codesign",
        Tool::Spctl => "/usr/sbin/spctl",
        Tool::Plutil => "/usr/bin/plutil",
    };
    let mut child = Command::new(program)
        .args(args)
        .env_clear()
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(if output {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .spawn()
        .map_err(|_| BundleError::SystemCheckFailed)?;
    let result = loop {
        if Instant::now() >= deadline {
            break Err(BundleError::TimedOut);
        }
        match child.try_wait() {
            Ok(Some(status)) if status.success() => break Ok(()),
            Ok(Some(_)) | Err(_) => break Err(BundleError::SystemCheckFailed),
            Ok(None) => thread::sleep(Duration::from_millis(25)),
        }
    };
    if let Err(error) = result {
        let _ = child.kill();
        let _ = child.wait();
        return Err(error);
    }
    let mut bytes = Vec::new();
    if let Some(stdout) = child.stdout.take() {
        // A descendant retaining the pipe must never keep the verification thread blocked.
        if unsafe { libc::fcntl(stdout.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) } < 0 {
            return Err(BundleError::SystemCheckFailed);
        }
        stdout
            .take(513)
            .read_to_end(&mut bytes)
            .map_err(|_| BundleError::SystemCheckFailed)?;
        if bytes.len() > 512 {
            return Err(BundleError::SystemCheckFailed);
        }
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    const HASH: &str = "0123456789abcdef0123456789abcdef01234567";
    const EXE: &str = "/Applications/Fixture.app/Contents/MacOS/fixture";
    const APPROVAL: ReleaseApproval<'static> = ReleaseApproval {
        release_id: "prior",
        version: "1.2.3",
        workspace_schema: 1,
        bundle_identifier: "org.example.fixture",
        team_id: "TEAM123456",
    };

    fn passing(tool: Tool, args: &[&OsStr], _: bool) -> Result<Vec<u8>, BundleError> {
        match tool {
            Tool::Plutil if args[1] == "CFBundleExecutable" => Ok(b"fixture".to_vec()),
            Tool::Plutil if args[1] == "CFBundleIdentifier" => Ok(b"org.example.fixture".to_vec()),
            Tool::Plutil if args[1] == "CFBundleShortVersionString" => Ok(b"1.2.3".to_vec()),
            Tool::Spctl if args[0] == "--status" => Ok(b"assessments enabled\n".to_vec()),
            Tool::Spctl if args[0] == "--assess" => Ok(vec![]),
            Tool::Codesign => Ok(vec![]),
            _ => Err(BundleError::SystemCheckFailed),
        }
    }

    #[test]
    fn composes_only_signed_identity_after_all_checks() {
        let mut checks = 0;
        let identity = verify(Path::new(EXE), &APPROVAL, HASH, |tool, args, output| {
            checks += 1;
            if let Some(index) = args.iter().position(|arg| *arg == "-R") {
                let requirement = args[index + 1].to_str().unwrap();
                assert!(requirement.contains("certificate leaf[subject.OU] = \"TEAM123456\""));
                assert!(requirement.contains("identifier \"org.example.fixture\""));
                assert!(requirement.contains("1.2.840.113635.100.6.1.13"));
                if args.contains(&OsStr::new("--architecture"))
                    || args.last().unwrap().as_bytes().starts_with(b"+")
                {
                    assert!(requirement.contains(&format!(r#"cdhash H"{HASH}""#)));
                }
            }
            passing(tool, args, output)
        })
        .unwrap();
        assert_eq!(checks, 9);
        assert_eq!(
            identity,
            RunningBundleIdentity {
                bundle_identifier: APPROVAL.bundle_identifier,
                team_id: APPROVAL.team_id,
                version: APPROVAL.version,
            }
        );
    }

    #[test]
    fn rejects_version_mismatch_and_absent_approval() {
        let different = ReleaseApproval {
            version: "1.2.4",
            ..APPROVAL
        };
        assert_eq!(
            verify(Path::new(EXE), &different, HASH, passing),
            Err(BundleError::IdentityMismatch)
        );
        let missing = ReleaseApproval {
            team_id: "",
            ..APPROVAL
        };
        assert_eq!(
            verify(Path::new(EXE), &missing, HASH, passing),
            Err(BundleError::MissingApproval)
        );
    }

    #[test]
    fn disabled_assessments_block_evidence_even_on_zero_exit() {
        let result = verify(Path::new(EXE), &APPROVAL, HASH, |tool, args, output| {
            if matches!(tool, Tool::Spctl) && args[0] == "--status" {
                return Ok(b"assessments disabled\n".to_vec());
            }
            passing(tool, args, output)
        });
        assert_eq!(result, Err(BundleError::SystemCheckFailed));
    }

    #[test]
    fn propagates_system_rejection_and_timeout_at_each_gate() {
        for gate in 0..9 {
            for timeout in [false, true] {
                let mut index = 0;
                let result = verify(Path::new(EXE), &APPROVAL, HASH, |tool, args, output| {
                    if index == gate {
                        return Err(if timeout {
                            BundleError::TimedOut
                        } else {
                            BundleError::SystemCheckFailed
                        });
                    }
                    index += 1;
                    passing(tool, args, output)
                });
                assert!(result.is_err());
            }
        }
    }
}
