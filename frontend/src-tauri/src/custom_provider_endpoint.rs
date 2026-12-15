//! [INPUT]: Parses native endpoint text with Tauri's URL parser.
//! [OUTPUT]: Provides the canonical destination and fixed Models and Chat Completions paths.
//! [POS]: Validates the custom provider base before native approval and transport.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use tauri::Url;

const SCHEME: &str = "https";
const HTTPS_PORT: u16 = 443;
const MAX_HOST_BYTES: usize = 253;
const MAX_BASE_PATH_BYTES: usize = 512;
const MAX_AUTHORITY_BYTES: usize = MAX_HOST_BYTES + ":65535".len();
pub(crate) const MAX_ENDPOINT_BYTES: usize =
    "https://".len() + MAX_AUTHORITY_BYTES + MAX_BASE_PATH_BYTES;

#[derive(Clone, PartialEq, Eq)]
#[cfg_attr(test, derive(Debug))]
pub(crate) struct CustomProviderEndpoint {
    host: String,
    explicit_port: Option<u16>,
    base_path: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CustomProviderEndpointError;

impl CustomProviderEndpointError {
    pub(crate) const fn code(self) -> &'static str {
        "custom_invalid_endpoint"
    }
}

impl CustomProviderEndpoint {
    pub(crate) fn parse(input: &str) -> Result<Self, CustomProviderEndpointError> {
        let invalid = CustomProviderEndpointError;
        if input.len() > MAX_ENDPOINT_BYTES {
            return Err(invalid);
        }
        let (scheme, remainder) = input.split_once("://").ok_or(invalid)?;
        if !scheme.eq_ignore_ascii_case(SCHEME) {
            return Err(invalid);
        }

        let (authority, base_path) = remainder
            .find('/')
            .map_or((remainder, "/"), |index| remainder.split_at(index));
        if authority.len() > MAX_AUTHORITY_BYTES || !valid_base_path(base_path) {
            return Err(invalid);
        }

        // The URL parser drops an explicit default port during serialization.
        let (host, explicit_port) = match authority.split_once(':') {
            Some((host, digits)) => {
                let port = digits.parse::<u16>().map_err(|_| invalid)?;
                if port == 0 || digits != port.to_string() {
                    return Err(invalid);
                }
                (host, Some(port))
            }
            None => (authority, None),
        };
        let url = Url::parse(input).map_err(|_| invalid)?;
        let canonical_host = url.domain().ok_or(invalid)?;
        if !canonical_host.eq_ignore_ascii_case(host)
            || !valid_dns_hostname(canonical_host)
            || url.port_or_known_default() != Some(explicit_port.unwrap_or(HTTPS_PORT))
            || url.path() != base_path
        {
            return Err(invalid);
        }

        Ok(Self {
            host: canonical_host.to_owned(),
            explicit_port,
            base_path: base_path.to_owned(),
        })
    }

    pub(crate) const fn scheme(&self) -> &'static str {
        SCHEME
    }

    pub(crate) fn host(&self) -> &str {
        &self.host
    }

    pub(crate) fn port(&self) -> u16 {
        self.explicit_port.unwrap_or(HTTPS_PORT)
    }

    pub(crate) fn authority(&self) -> String {
        match self.explicit_port {
            Some(port) => format!("{}:{port}", self.host()),
            None => self.host().to_owned(),
        }
    }

    pub(crate) fn origin(&self) -> String {
        format!("{}://{}", self.scheme(), self.authority())
    }

    pub(crate) fn base_path(&self) -> &str {
        &self.base_path
    }

    pub(crate) fn base_url(&self) -> String {
        format!("{}{}", self.origin(), self.base_path())
    }

    pub(crate) fn models_path(&self) -> String {
        format!("{}/models", self.base_path().trim_end_matches('/'))
    }

    pub(crate) fn chat_completions_path(&self) -> String {
        format!(
            "{}/chat/completions",
            self.base_path().trim_end_matches('/')
        )
    }
}

fn valid_dns_hostname(host: &str) -> bool {
    host.len() <= MAX_HOST_BYTES
        && host.contains('.')
        && !host.ends_with(".localhost")
        && !host.ends_with(".local")
        && host != "home.arpa"
        && !host.ends_with(".home.arpa")
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

fn valid_base_path(path: &str) -> bool {
    path.len() <= MAX_BASE_PATH_BYTES
        && !path.contains("//")
        && path.trim_matches('/').split('/').all(|segment| {
            !matches!(segment, "." | "..")
                && segment.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~')
                })
        })
}

#[cfg(test)]
#[path = "custom_provider_endpoint_tests.rs"]
mod tests;
