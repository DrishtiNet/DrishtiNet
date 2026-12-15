//! [INPUT]: A numeric loopback endpoint, an explicit protocol version policy, cancellation, and a fixed native transport adapter.
//! [OUTPUT]: Returns a local Ollama catalog with unverified fit and locality, or a bounded probe error.
//! [POS]: Orders explicit metadata checks behind the daemon containment and transport boundaries.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::{
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

use serde::Deserialize;

use crate::{
    ollama_catalog::{parse_catalog, OllamaCatalog, OllamaCatalogError, MAX_CATALOG_BYTES},
    ollama_endpoint::{OllamaEndpoint, OllamaOperation},
};

const PROBE_TIMEOUT: Duration = Duration::from_secs(15);
const METADATA_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum OllamaProbeError {
    Cancelled,
    ContainmentUnavailable,
    DeadlineExceeded,
    TransportUnavailable,
    InvalidResponse,
    ResponseTooLarge,
    InvalidVersion,
    UnsupportedVersion,
    InvalidCatalog(OllamaCatalogError),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VersionResponse {
    version: String,
}

/// The native exchange must enforce the supplied deadline and byte budget while reading.
/// The containment check must verify the daemon for the exact endpoint before any exchange.
pub(crate) fn probe_catalog(
    endpoint: OllamaEndpoint,
    version_allowed: impl FnOnce(&str) -> bool,
    cancelled: &AtomicBool,
    mut containment_verified: impl FnMut(OllamaEndpoint) -> bool,
    mut exchange: impl FnMut(
        OllamaEndpoint,
        OllamaOperation,
        Instant,
        usize,
    ) -> Result<Vec<u8>, OllamaProbeError>,
) -> Result<OllamaCatalog, OllamaProbeError> {
    let deadline = Instant::now() + PROBE_TIMEOUT;
    let mut budget = MAX_CATALOG_BYTES;
    let mut request = |operation| {
        checkpoint(cancelled, deadline)?;
        if !containment_verified(endpoint) {
            return Err(OllamaProbeError::ContainmentUnavailable);
        }
        let request_deadline = deadline.min(Instant::now() + METADATA_REQUEST_TIMEOUT);
        checkpoint(cancelled, request_deadline)?;
        let response = exchange(endpoint, operation, request_deadline, budget);
        checkpoint(cancelled, request_deadline)?;
        let bytes = response?;
        budget = budget
            .checked_sub(bytes.len())
            .ok_or(OllamaProbeError::ResponseTooLarge)?;
        Ok(bytes)
    };

    let raw_version = request(OllamaOperation::Version)?;
    let VersionResponse { version } =
        serde_json::from_slice(&raw_version).map_err(|_| OllamaProbeError::InvalidVersion)?;
    if version.is_empty()
        || version.len() > 64
        || !version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".+-_".contains(&b))
    {
        return Err(OllamaProbeError::InvalidVersion);
    }
    if !version_allowed(&version) {
        return Err(OllamaProbeError::UnsupportedVersion);
    }

    let catalog = parse_catalog(&request(OllamaOperation::Tags)?)
        .map_err(OllamaProbeError::InvalidCatalog)?;
    if !containment_verified(endpoint) {
        return Err(OllamaProbeError::ContainmentUnavailable);
    }
    checkpoint(cancelled, deadline)?;
    Ok(catalog)
}

pub(crate) fn checkpoint(
    cancelled: &AtomicBool,
    deadline: Instant,
) -> Result<(), OllamaProbeError> {
    if cancelled.load(Ordering::Acquire) {
        return Err(OllamaProbeError::Cancelled);
    }
    if Instant::now() >= deadline {
        return Err(OllamaProbeError::DeadlineExceeded);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn endpoint() -> OllamaEndpoint {
        OllamaEndpoint::new("127.0.0.1", 11434).unwrap()
    }

    #[test]
    fn does_not_dispatch_before_containment_or_after_cancellation() {
        let cancel = AtomicBool::new(false);
        let denied = probe_catalog(
            endpoint(),
            |version| version == "fixture",
            &cancel,
            |_| false,
            |_, _, _, _| panic!("request without containment"),
        );
        assert_eq!(denied, Err(OllamaProbeError::ContainmentUnavailable));
        let result = probe_catalog(
            endpoint(),
            |version| version == "fixture",
            &cancel,
            |_| true,
            |_, operation, _, _| {
                assert_eq!(operation, OllamaOperation::Version);
                cancel.store(true, Ordering::Release);
                Ok(br#"{"version":"fixture"}"#.to_vec())
            },
        );
        assert_eq!(result, Err(OllamaProbeError::Cancelled));
    }

    #[test]
    fn spends_one_byte_budget_across_explicit_metadata_routes() {
        let version = br#"{"version":"fixture"}"#;
        let cancel = AtomicBool::new(false);
        let mut routes = Vec::new();
        let result = probe_catalog(
            endpoint(),
            |version| version == "fixture",
            &cancel,
            |_| true,
            |destination, operation, deadline, budget| {
                assert_eq!(destination, endpoint());
                assert!(deadline <= Instant::now() + METADATA_REQUEST_TIMEOUT);
                routes.push(operation);
                match operation {
                    OllamaOperation::Version => {
                        assert_eq!(budget, MAX_CATALOG_BYTES);
                        Ok(version.to_vec())
                    }
                    OllamaOperation::Tags => {
                        assert_eq!(budget, MAX_CATALOG_BYTES - version.len());
                        Ok(br#"{"models":[]}"#.to_vec())
                    }
                    _ => Err(OllamaProbeError::TransportUnavailable),
                }
            },
        );
        assert_eq!(routes, [OllamaOperation::Version, OllamaOperation::Tags]);
        assert!(result.unwrap().models.is_empty());
    }

    #[test]
    fn stops_after_an_unqualified_version_or_retired_containment() {
        let cancel = AtomicBool::new(false);
        let unsupported = probe_catalog(
            endpoint(),
            |version| version == "other",
            &cancel,
            |_| true,
            |_, operation, _, _| {
                assert_eq!(operation, OllamaOperation::Version);
                Ok(br#"{"version":"fixture"}"#.to_vec())
            },
        );
        assert_eq!(unsupported, Err(OllamaProbeError::UnsupportedVersion));

        let mut checks = 0;
        let retired = probe_catalog(
            endpoint(),
            |version| version == "fixture",
            &cancel,
            |_| {
                checks += 1;
                checks == 1
            },
            |_, operation, _, _| {
                assert_eq!(operation, OllamaOperation::Version);
                Ok(br#"{"version":"fixture"}"#.to_vec())
            },
        );
        assert_eq!(retired, Err(OllamaProbeError::ContainmentUnavailable));
    }
}
