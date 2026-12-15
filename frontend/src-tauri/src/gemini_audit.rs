//! [INPUT]: Uses the native workspace profile directory and one approved provider operation.
//! [OUTPUT]: Publishes a bounded private journal of operation and outcome codes.
//! [POS]: Records admission before transport and records its outcome afterward. The journal stays outside workspace exports.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::{ffi::CStr, future::Future, io, path::Path, sync::Mutex, time::Instant};

use serde::{Deserialize, Serialize};

use crate::{
    byok_provider::ProviderKind,
    gemini_profile::{ensure_profile_directory, publish_private_record, read_private_record},
};

#[cfg(test)]
const AUDIT_NAME: &CStr = c"gemini-audit.json";
const OLLAMA_ADVISORY_AUDIT_NAME: &CStr = c"ollama-advisory-audit.json";
const VERSION: u8 = 1;
const MAX_EVENTS: usize = 128;
const MAX_BYTES: usize = 16 * 1024;
static AUDIT_WRITE: Mutex<()> = Mutex::new(());

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Operation {
    CheckConnection,
    GenerateText,
    AdvisoryProposal,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Outcome {
    Admitted,
    Completed,
    Validated,
    Cancelled,
    Denied,
    Failed,
}

#[derive(Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
struct Event {
    operation: Operation,
    outcome: Outcome,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Audit {
    version: u8,
    events: Vec<Event>,
}

/// The broker owns the workspace's exclusive provider operation until this returns.
pub(super) async fn dispatch<T>(
    data_root: &Path,
    scope: &str,
    provider: ProviderKind,
    operation: Operation,
    send: impl Future<Output = Result<T, &'static str>>,
) -> Result<T, &'static str> {
    persist(
        data_root,
        scope,
        provider.audit_file(),
        operation,
        Outcome::Admitted,
        None,
    )
    .await
    .map_err(|_| provider.code("audit_unavailable"))?;
    let result = send.await;
    let outcome = match result {
        Ok(_) => Outcome::Completed,
        Err(code) if code == "cancelled" || code == provider.code("cancelled") => {
            Outcome::Cancelled
        }
        Err(code) if code == provider.code("denied") => Outcome::Denied,
        Err(_) => Outcome::Failed,
    };
    persist(
        data_root,
        scope,
        provider.audit_file(),
        operation,
        outcome,
        None,
    )
    .await
    .map_err(|_| provider.code("audit_outcome_unavailable"))?;
    result
}

pub(super) async fn dispatch_ollama_advisory<T>(
    data_root: &Path,
    scope: &str,
    deadline: Instant,
    work: impl Future<Output = Result<T, &'static str>>,
) -> Result<T, &'static str> {
    const FILE: &CStr = OLLAMA_ADVISORY_AUDIT_NAME;
    const OPERATION: Operation = Operation::AdvisoryProposal;
    let admitted = persist(
        data_root,
        scope,
        FILE,
        OPERATION,
        Outcome::Admitted,
        Some(deadline),
    )
    .await;
    match admitted {
        Err(error) if error.kind() == io::ErrorKind::TimedOut => return Err("deadline_exceeded"),
        Err(_) => return Err("advisory_audit_unavailable"),
        Ok(()) => {}
    }
    let result = work.await.and_then(|reply| {
        if Instant::now() >= deadline {
            Err("deadline_exceeded")
        } else {
            Ok(reply)
        }
    });
    let outcome = match &result {
        Ok(_) => Outcome::Validated,
        Err(code) if *code == "cancelled" => Outcome::Cancelled,
        Err(_) => Outcome::Failed,
    };
    persist(data_root, scope, FILE, OPERATION, outcome, None)
        .await
        .map_err(|_| "advisory_audit_outcome_unavailable")?;
    result
}

async fn persist(
    data_root: &Path,
    scope: &str,
    name: &'static CStr,
    operation: Operation,
    outcome: Outcome,
    deadline: Option<Instant>,
) -> io::Result<()> {
    let root = data_root.to_path_buf();
    let scope = scope.to_owned();
    tauri::async_runtime::spawn_blocking(move || {
        append_before(&root, &scope, name, Event { operation, outcome }, deadline)
    })
    .await
    .map_err(io::Error::other)?
}

#[cfg(test)]
fn append(data_root: &Path, scope: &str, name: &CStr, event: Event) -> io::Result<()> {
    append_before(data_root, scope, name, event, None)
}

fn append_before(
    data_root: &Path,
    scope: &str,
    name: &CStr,
    event: Event,
    deadline: Option<Instant>,
) -> io::Result<()> {
    let _write = AUDIT_WRITE
        .lock()
        .map_err(|_| io::Error::other("Provider audit writer unavailable"))?;
    if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
        return Err(io::ErrorKind::TimedOut.into());
    }
    let directory = ensure_profile_directory(data_root, scope)?;
    let mut audit = match read_private_record(&directory, name, MAX_BYTES)? {
        Some(bytes) => serde_json::from_slice::<Audit>(&bytes).map_err(io::Error::other)?,
        None => Audit {
            version: VERSION,
            events: Vec::new(),
        },
    };
    let local_advisory = name == OLLAMA_ADVISORY_AUDIT_NAME;
    if audit.version != VERSION
        || audit.events.len() > MAX_EVENTS
        || audit.events.iter().any(|event| {
            (event.operation == Operation::AdvisoryProposal) != local_advisory
                || (!local_advisory && event.outcome == Outcome::Validated)
        })
        || (event.operation == Operation::AdvisoryProposal) != local_advisory
    {
        return Err(io::Error::other("Invalid provider audit record"));
    }
    if audit.events.len() == MAX_EVENTS {
        audit.events.remove(0);
    }
    audit.events.push(event);
    let record = serde_json::to_vec(&audit).map_err(io::Error::other)?;
    if record.len() > MAX_BYTES {
        return Err(io::Error::other("Provider audit exceeds its size limit"));
    }
    if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
        return Err(io::ErrorKind::TimedOut.into());
    }
    publish_private_record(&directory, name, &record)?;
    directory.sync_all()
}

#[cfg(test)]
mod tests {
    use std::{
        fs::{self, DirBuilder},
        os::unix::fs::{symlink, DirBuilderExt, PermissionsExt},
        path::PathBuf,
        sync::atomic::{AtomicBool, Ordering},
    };

    use super::*;
    use crate::gemini_api::{GeminiResponse, GeneratedText};

    const SCOPE: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> Self {
            let mut random = [0; 16];
            getrandom::fill(&mut random).unwrap();
            let root =
                std::env::temp_dir().join(format!("dn-audit-{:032x}", u128::from_ne_bytes(random)));
            DirBuilder::new().mode(0o700).create(&root).unwrap();
            Self(root.canonicalize().unwrap())
        }

        fn record(&self) -> PathBuf {
            self.0
                .join("provider-profiles")
                .join(SCOPE)
                .join("gemini-audit.json")
        }

        fn ollama_record(&self) -> PathBuf {
            self.record().with_file_name("ollama-advisory-audit.json")
        }
    }

    #[tokio::test]
    async fn advisory_uses_a_private_operation_and_outcome_only_journal() {
        let fixture = Fixture::new();
        let result = dispatch_ollama_advisory(
            &fixture.0, SCOPE, Instant::now() + std::time::Duration::from_secs(5), async {
                assert_eq!(fs::read_to_string(fixture.ollama_record()).unwrap(),
                    r#"{"version":1,"events":[{"operation":"advisory_proposal","outcome":"admitted"}]}"#);
                Ok("private advisory fixture")
            },
        ).await;
        assert_eq!(result, Ok("private advisory fixture"));
        assert_eq!(
            fs::read_to_string(fixture.ollama_record()).unwrap(),
            r#"{"version":1,"events":[{"operation":"advisory_proposal","outcome":"admitted"},{"operation":"advisory_proposal","outcome":"validated"}]}"#
        );
        assert_eq!(
            fs::metadata(fixture.ollama_record())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert!(!fixture.record().exists());
    }

    #[tokio::test]
    async fn advisory_retains_legacy_outcomes_and_records_transport_cancellation() {
        let fixture = Fixture::new();
        let directory = ensure_profile_directory(&fixture.0, SCOPE).unwrap();
        // Existing records keep their original meaning when read by the new writer.
        publish_private_record(
            &directory,
            OLLAMA_ADVISORY_AUDIT_NAME,
            br#"{"version":1,"events":[{"operation":"advisory_proposal","outcome":"completed"}]}"#,
        )
        .unwrap();
        let result = dispatch_ollama_advisory(
            &fixture.0,
            SCOPE,
            Instant::now() + std::time::Duration::from_secs(5),
            async { Err::<(), _>("cancelled") },
        )
        .await;
        assert_eq!(result, Err("cancelled"));
        assert_eq!(
            fs::read_to_string(fixture.ollama_record()).unwrap(),
            r#"{"version":1,"events":[{"operation":"advisory_proposal","outcome":"completed"},{"operation":"advisory_proposal","outcome":"admitted"},{"operation":"advisory_proposal","outcome":"cancelled"}]}"#
        );
    }

    #[tokio::test]
    async fn advisory_expiry_or_invalid_admission_prevents_polling_transport() {
        async fn unexpected_transport() -> Result<(), &'static str> {
            panic!("advisory transport ran without audit admission")
        }

        let fixture = Fixture::new();
        let expired =
            dispatch_ollama_advisory(&fixture.0, SCOPE, Instant::now(), unexpected_transport())
                .await;
        assert_eq!(expired, Err("deadline_exceeded"));
        assert!(!fixture.ollama_record().exists());

        ensure_profile_directory(&fixture.0, SCOPE).unwrap();
        let target = fixture.0.join("untouched");
        fs::write(&target, b"fixture").unwrap();
        symlink(&target, fixture.ollama_record()).unwrap();
        let blocked = dispatch_ollama_advisory(
            &fixture.0,
            SCOPE,
            Instant::now() + std::time::Duration::from_secs(5),
            unexpected_transport(),
        )
        .await;
        assert_eq!(blocked, Err("advisory_audit_unavailable"));
        assert_eq!(fs::read(target).unwrap(), b"fixture");
    }

    #[tokio::test]
    async fn advisory_suppresses_result_if_terminal_journal_fails() {
        let fixture = Fixture::new();
        let result = dispatch_ollama_advisory(
            &fixture.0,
            SCOPE,
            Instant::now() + std::time::Duration::from_secs(5),
            async {
                fs::remove_file(fixture.ollama_record()).unwrap();
                symlink(fixture.record(), fixture.ollama_record()).unwrap();
                Ok("private result")
            },
        )
        .await;
        assert_eq!(result, Err("advisory_audit_outcome_unavailable"));
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[tokio::test]
    async fn records_admission_before_polling_transport_and_then_only_the_outcome() {
        let fixture = Fixture::new();
        let result = dispatch(
            &fixture.0,
            SCOPE,
            ProviderKind::Gemini,
            Operation::GenerateText,
            async {
                let record = fs::read_to_string(fixture.record()).unwrap();
                assert_eq!(
                    record,
                    r#"{"version":1,"events":[{"operation":"generate_text","outcome":"admitted"}]}"#
                );
                Ok(GeminiResponse::Text(GeneratedText {
                    text: "private response fixture".to_owned(),
                    usage: None,
                }))
            },
        )
        .await;
        assert!(matches!(result, Ok(GeminiResponse::Text(_))));
        let record = fs::read_to_string(fixture.record()).unwrap();
        assert_eq!(
            record,
            r#"{"version":1,"events":[{"operation":"generate_text","outcome":"admitted"},{"operation":"generate_text","outcome":"completed"}]}"#
        );
        assert_eq!(
            fs::metadata(fixture.record()).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[tokio::test]
    async fn invalid_audit_file_blocks_transport_and_preserves_the_target() {
        let fixture = Fixture::new();
        ensure_profile_directory(&fixture.0, SCOPE).unwrap();
        let target = fixture.0.join("untouched");
        fs::write(&target, b"fixture").unwrap();
        symlink(&target, fixture.record()).unwrap();
        let polled = AtomicBool::new(false);
        let result = dispatch(
            &fixture.0,
            SCOPE,
            ProviderKind::Gemini,
            Operation::CheckConnection,
            async {
                polled.store(true, Ordering::Relaxed);
                Err::<(), _>("gemini_cancelled")
            },
        )
        .await;
        assert!(matches!(result, Err("gemini_audit_unavailable")));
        assert!(!polled.load(Ordering::Relaxed));
        assert_eq!(fs::read(target).unwrap(), b"fixture");
    }

    #[test]
    fn removes_oldest_event_at_the_retention_limit() {
        let fixture = Fixture::new();
        let directory = ensure_profile_directory(&fixture.0, SCOPE).unwrap();
        let events = (0..MAX_EVENTS)
            .map(|index| Event {
                operation: Operation::CheckConnection,
                outcome: if index == 0 {
                    Outcome::Denied
                } else {
                    Outcome::Completed
                },
            })
            .collect();
        let record = serde_json::to_vec(&Audit {
            version: VERSION,
            events,
        })
        .unwrap();
        publish_private_record(&directory, AUDIT_NAME, &record).unwrap();
        append(
            &fixture.0,
            SCOPE,
            AUDIT_NAME,
            Event {
                operation: Operation::GenerateText,
                outcome: Outcome::Cancelled,
            },
        )
        .unwrap();
        let updated: Audit = serde_json::from_slice(&fs::read(fixture.record()).unwrap()).unwrap();
        assert_eq!(updated.events.len(), MAX_EVENTS);
        assert_eq!(updated.events[0].outcome, Outcome::Completed);
        assert_eq!(updated.events[MAX_EVENTS - 1].outcome, Outcome::Cancelled);
    }

    #[tokio::test]
    async fn concurrent_writes_do_not_drop_events() {
        let fixture = Fixture::new();
        let (first, second) = tokio::join!(
            persist(
                &fixture.0,
                SCOPE,
                AUDIT_NAME,
                Operation::CheckConnection,
                Outcome::Admitted,
                None,
            ),
            persist(
                &fixture.0,
                SCOPE,
                AUDIT_NAME,
                Operation::GenerateText,
                Outcome::Completed,
                None,
            ),
        );
        first.unwrap();
        second.unwrap();
        let audit: Audit = serde_json::from_slice(&fs::read(fixture.record()).unwrap()).unwrap();
        assert_eq!(audit.events.len(), 2);
        assert!(audit.events.contains(&Event {
            operation: Operation::CheckConnection,
            outcome: Outcome::Admitted
        }));
        assert!(audit.events.contains(&Event {
            operation: Operation::GenerateText,
            outcome: Outcome::Completed
        }));
    }
}
