//! [INPUT]: Uses the custom provider endpoint parser and synthetic endpoint strings.
//! [OUTPUT]: Verifies destination validation, canonicalization and fixed route derivation.
//! [POS]: Exercises the endpoint value before broker and transport integration.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use super::{CustomProviderEndpoint, MAX_BASE_PATH_BYTES, MAX_HOST_BYTES};

#[test]
fn exposes_the_reviewed_destination_and_fixed_paths() {
    for (input, host, authority, port, base, models, chat) in [
        (
            "HTTPS://API.Example",
            "api.example",
            "api.example",
            443,
            "/",
            "/models",
            "/chat/completions",
        ),
        (
            "https://api.example:443/",
            "api.example",
            "api.example:443",
            443,
            "/",
            "/models",
            "/chat/completions",
        ),
        (
            "https://gateway.example:8443/Team_A.2/~tenant/v1",
            "gateway.example",
            "gateway.example:8443",
            8443,
            "/Team_A.2/~tenant/v1",
            "/Team_A.2/~tenant/v1/models",
            "/Team_A.2/~tenant/v1/chat/completions",
        ),
        (
            "https://xn--bcher-kva.example:65535/v1/",
            "xn--bcher-kva.example",
            "xn--bcher-kva.example:65535",
            65535,
            "/v1/",
            "/v1/models",
            "/v1/chat/completions",
        ),
    ] {
        let endpoint = CustomProviderEndpoint::parse(input).unwrap();
        assert_eq!(endpoint.scheme(), "https");
        assert_eq!(endpoint.host(), host);
        assert_eq!(endpoint.authority(), authority);
        assert_eq!(endpoint.port(), port);
        assert_eq!(endpoint.origin(), format!("https://{authority}"));
        assert_eq!(endpoint.base_path(), base);
        assert_eq!(endpoint.base_url(), format!("https://{authority}{base}"));
        assert_eq!(endpoint.models_path(), models);
        assert_eq!(endpoint.chat_completions_path(), chat);
        assert_eq!(
            CustomProviderEndpoint::parse(&endpoint.base_url()),
            Ok(endpoint)
        );
    }
}

#[test]
fn canonicalization_preserves_explicit_ports_and_path_spelling() {
    let endpoint = |input| CustomProviderEndpoint::parse(input).unwrap();
    assert_eq!(
        endpoint("HTTPS://API.EXAMPLE"),
        endpoint("https://api.example/")
    );
    assert_ne!(
        endpoint("https://api.example"),
        endpoint("https://api.example:443")
    );
    assert_ne!(
        endpoint("https://api.example/v1"),
        endpoint("https://api.example/v1/")
    );
    assert_ne!(
        endpoint("https://api.example/v1"),
        endpoint("https://api.example/V1")
    );
}

#[test]
fn rejects_noncanonical_destinations() {
    for input in [
        "",
        "/v1",
        "//api.example/v1",
        "http://api.example/v1",
        "https:api.example/v1",
        "https:/api.example/v1",
        "https:///api.example/v1",
        " https://api.example/v1",
        "https://api.example/v1 ",
        "https://api.exam\tple/v1",
        "https://api.example/v\n1",
        "https://api.example/\u{7f}",
        "https://user@api.example/v1",
        "https://user:secret@api.example/v1",
        "https://@api.example/v1",
        "https://api.example?",
        "https://api.example/v1?model=fixture",
        "https://api.example#",
        "https://api.example/v1#fixture",
        "https://api.example:",
        "https://api.example:0",
        "https://api.example:0443",
        "https://api.example:+443",
        "https://api.example:65536",
        "https://api.example:80:443",
        "https://127.0.0.1/v1",
        "https://192.0.2.4:8443/v1",
        "https://127.1/v1",
        "https://0177.0.0.1/v1",
        "https://0x7f.0.0.1/v1",
        "https://2130706433/v1",
        "https://[::1]/v1",
        "https://[::ffff:192.0.2.4]/v1",
        "https://localhost/v1",
        "https://api.localhost/v1",
        "https://api.local/v1",
        "https://api.home.arpa/v1",
        "https://api.example./v1",
        "https://api..example/v1",
        "https://-api.example/v1",
        "https://api-.example/v1",
        "https://api_name.example/v1",
        "https://bücher.example/v1",
        "https://api。example/v1",
        "https://api%2eexample/v1",
        "https://api.example\\v1",
        "https://api.example//v1",
        "https://api.example/a//v1",
        "https://api.example/a/./v1",
        "https://api.example/a/../v1",
        "https://api.example/a/..",
        "https://api.example/a/%2e/v1",
        "https://api.example/a/.%2E/v1",
        "https://api.example/a%2fb/v1",
        "https://api.example/a%5Cb/v1",
        "https://api.example/a%252fb/v1",
        "https://api.example/%76%31",
        "https://api.example/v1;fixture",
        "https://api.example/v1%00",
    ] {
        assert_eq!(
            CustomProviderEndpoint::parse(input).unwrap_err().code(),
            "custom_invalid_endpoint",
            "{input:?}",
        );
    }
}

#[test]
fn bounds_base_path_and_dns_names() {
    let path = format!("/{}", "a".repeat(MAX_BASE_PATH_BYTES - 1));
    let label = "a".repeat(63);
    let host = format!("{label}.{label}.{label}.{}", "b".repeat(61));
    assert_eq!(host.len(), MAX_HOST_BYTES);
    let input = format!("https://{host}:65535{path}");
    assert_eq!(
        CustomProviderEndpoint::parse(&input).unwrap().base_path(),
        path
    );

    for input in [
        format!("{input}/"),
        format!("https://{host}b/"),
        format!("https://{label}a.example/"),
    ] {
        assert!(CustomProviderEndpoint::parse(&input).is_err(), "{input}");
    }
}
