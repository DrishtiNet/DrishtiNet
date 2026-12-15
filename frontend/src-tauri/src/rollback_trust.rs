//! [INPUT]: Uses build-embedded V1 approval and trust bytes and the exact release ID requested by the native caller.
//! [OUTPUT]: Supplies exact release approvals, supported rollback format, L20 release roots, and L16 pack roots.
//! [POS]: Gates the native tray selection and supplies independent trust to installer verification and pack evidence collection.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::{collections::BTreeSet, fmt, marker::PhantomData, sync::OnceLock};

use serde::{
    de::{self, value::MapAccessDeserializer, MapAccess, Visitor},
    Deserialize, Deserializer,
};

use crate::rollback_installer::ReleaseApproval;

const MAX_POLICY_BYTES: usize = 64 * 1024;
const MAX_RELEASES: usize = 16;
const MAX_INTEL_ROOTS: usize = 16;
const MAX_IDENTIFIER_BYTES: usize = 128;
const MAX_BUNDLE_IDENTIFIER_BYTES: usize = 255;
const ED25519_ROOT_BYTES: usize = 32;

// Keep the embedded policy in a dedicated signed section.
#[used]
#[link_section = "__TEXT,__rollback_trust,regular,no_dead_strip"]
static EMBEDDED_POLICY: [u8; include_bytes!(concat!(env!("OUT_DIR"), "/rollback-trust.json")).len()] =
    *include_bytes!(concat!(env!("OUT_DIR"), "/rollback-trust.json"));

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum TrustError {
    InvalidPolicy,
    UnapprovedRelease,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    version: u8,
    releases: Vec<Object<ReleaseRecord>>,
}

pub(crate) struct ApprovedRelease<'a>(&'a ReleaseRecord);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReleaseRecord {
    release_id: String,
    #[serde(default)]
    supports_paired_manifest_v2: bool,
    version: String,
    workspace_schema: u32,
    bundle_identifier: String,
    team_id: String,
    #[serde(deserialize_with = "deserialize_root")]
    release_root: [u8; ED25519_ROOT_BYTES],
    intel_roots: Vec<Object<IntelRoot>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IntelRoot {
    key_id: String,
    #[serde(deserialize_with = "deserialize_root")]
    public_key: [u8; ED25519_ROOT_BYTES],
}

static POLICY: OnceLock<Result<Policy, TrustError>> = OnceLock::new();

fn embedded_policy() -> Result<&'static Policy, TrustError> {
    POLICY
        .get_or_init(|| Policy::parse(&EMBEDDED_POLICY))
        .as_ref()
        .map_err(|error| *error)
}

pub(crate) fn approved_release_ids() -> impl Iterator<Item = &'static str> {
    embedded_policy().into_iter().flat_map(Policy::release_ids)
}

pub(crate) fn approved_release(release_id: &str) -> Result<ApprovedRelease<'static>, TrustError> {
    embedded_policy()?.select(release_id)
}

impl<'a> ApprovedRelease<'a> {
    pub(crate) fn capture_protocol_version(&self) -> u8 {
        if self.0.supports_paired_manifest_v2 { 3 } else { 2 }
    }

    pub(crate) fn approval(&self) -> ReleaseApproval<'a> {
        ReleaseApproval {
            release_id: &self.0.release_id,
            version: &self.0.version,
            workspace_schema: self.0.workspace_schema,
            bundle_identifier: &self.0.bundle_identifier,
            team_id: &self.0.team_id,
        }
    }

    pub(crate) fn release_root(&self) -> &'a [u8; ED25519_ROOT_BYTES] {
        &self.0.release_root
    }

    pub(crate) fn intel_roots(
        &self,
    ) -> impl ExactSizeIterator<Item = (&str, &[u8; ED25519_ROOT_BYTES])> {
        self.0
            .intel_roots
            .iter()
            .map(|Object(root)| (root.key_id.as_str(), &root.public_key))
    }
}

impl ReleaseRecord {
    fn is_valid(&self) -> bool {
        if !valid_identifier(&self.release_id)
            || !valid_identifier(&self.version)
            || self.workspace_schema == 0
            || !valid_bundle_identifier(&self.bundle_identifier)
            || self.team_id.len() != 10
            || !self
                .team_id
                .bytes()
                .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit())
            || self.intel_roots.len() > MAX_INTEL_ROOTS
        {
            return false;
        }
        let mut key_ids = BTreeSet::new();
        self.intel_roots.iter().all(|Object(root)| {
            valid_identifier(&root.key_id) && key_ids.insert(root.key_id.as_str())
        })
    }
}

impl Policy {
    fn parse(bytes: &[u8]) -> Result<Self, TrustError> {
        if !(1..=MAX_POLICY_BYTES).contains(&bytes.len()) {
            return Err(TrustError::InvalidPolicy);
        }
        let Object(policy) =
            serde_json::from_slice::<Object<Self>>(bytes).map_err(|_| TrustError::InvalidPolicy)?;
        if policy.version != 1 || policy.releases.len() > MAX_RELEASES {
            return Err(TrustError::InvalidPolicy);
        }
        let mut release_ids = BTreeSet::new();
        for Object(release) in &policy.releases {
            if !release.is_valid() || !release_ids.insert(release.release_id.as_str()) {
                return Err(TrustError::InvalidPolicy);
            }
        }
        Ok(policy)
    }

    fn release_ids(&self) -> impl Iterator<Item = &str> {
        self.releases.iter().map(|Object(release)| release.release_id.as_str())
    }

    fn select(&self, release_id: &str) -> Result<ApprovedRelease<'_>, TrustError> {
        if !valid_identifier(release_id) {
            return Err(TrustError::UnapprovedRelease);
        }
        self.releases
            .iter()
            .map(|Object(release)| release)
            .find(|release| release.release_id == release_id)
            .map(ApprovedRelease)
            .ok_or(TrustError::UnapprovedRelease)
    }
}

fn valid_identifier(value: &str) -> bool {
    let mut bytes = value.bytes();
    value.len() <= MAX_IDENTIFIER_BYTES
        && bytes.next().is_some_and(|byte| byte.is_ascii_alphanumeric())
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || b"._+-".contains(&byte))
}

fn valid_bundle_identifier(value: &str) -> bool {
    value.len() <= MAX_BUNDLE_IDENTIFIER_BYTES
        && value.contains('.')
        && value.split('.').all(|part| {
            !part.is_empty()
                && part.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

fn deserialize_root<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<[u8; ED25519_ROOT_BYTES], D::Error> {
    let encoded = String::deserialize(deserializer)?;
    if encoded.len() != 2 * ED25519_ROOT_BYTES {
        return Err(de::Error::custom("invalid public root"));
    }
    let mut root = [0; ED25519_ROOT_BYTES];
    for (byte, pair) in root.iter_mut().zip(encoded.as_bytes().chunks_exact(2)) {
        let high = hex_digit(pair[0]).ok_or_else(|| {
            <D::Error as de::Error>::custom("invalid public root")
        })?;
        let low = hex_digit(pair[1]).ok_or_else(|| {
            <D::Error as de::Error>::custom("invalid public root")
        })?;
        *byte = high << 4 | low;
    }
    Ok(root)
}

fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

// Serde struct derives also accept positional arrays. V1 records require JSON objects.
struct Object<T>(T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Object<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ObjectVisitor<T>(PhantomData<T>);

        impl<'de, T: Deserialize<'de>> Visitor<'de> for ObjectVisitor<T> {
            type Value = Object<T>;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a rollback trust object")
            }

            fn visit_map<M: MapAccess<'de>>(self, map: M) -> Result<Self::Value, M::Error> {
                T::deserialize(MapAccessDeserializer::new(map)).map(Object)
            }
        }

        deserializer.deserialize_map(ObjectVisitor(PhantomData))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    fn release(release_id: &str) -> Value {
        json!({
            "release_id": release_id,
            "version": "1.2.3",
            "workspace_schema": 4,
            "bundle_identifier": "com.example.fixture",
            "team_id": "ABCDEFGHIJ",
            "release_root": "ab".repeat(32),
            "intel_roots": [{"key_id": "pack-fixture", "public_key": "cd".repeat(32)}],
        })
    }

    fn parse(releases: Vec<Value>) -> Result<Policy, TrustError> {
        Policy::parse(json!({"version": 1, "releases": releases}).to_string().as_bytes())
    }

    #[test]
    fn selects_one_approved_release_by_exact_id() {
        let mut other = release("other-release");
        other["version"] = json!("2.0.0");
        other["supports_paired_manifest_v2"] = json!(true);
        other["release_root"] = json!("ef".repeat(32));
        other["intel_roots"] = json!([]);
        let policy = parse(vec![release("fixture-release"), other]).ok().unwrap();
        assert!(policy.release_ids().eq(["fixture-release", "other-release"]));
        let selected = policy.select("fixture-release").ok().unwrap();
        let approval = selected.approval();
        assert_eq!(selected.capture_protocol_version(), 2);
        assert_eq!(approval.release_id, "fixture-release");
        assert_eq!(approval.version, "1.2.3");
        assert_eq!(approval.workspace_schema, 4);
        assert_eq!(approval.bundle_identifier, "com.example.fixture");
        assert_eq!(approval.team_id, "ABCDEFGHIJ");
        assert_eq!(selected.release_root(), &[0xab; 32]);
        assert!(selected.intel_roots().eq([("pack-fixture", &[0xcdu8; 32])]));
        let other = policy.select("other-release").ok().unwrap();
        assert_eq!(other.capture_protocol_version(), 3);
        assert_eq!(other.approval().version, "2.0.0");
        assert_eq!(other.release_root(), &[0xef; 32]);
        assert_eq!(other.intel_roots().len(), 0);
        for id in ["Fixture-release", "fixture", "fixture-release ", "missing"] {
            assert!(matches!(policy.select(id), Err(TrustError::UnapprovedRelease)));
        }
    }

    #[test]
    fn empty_policy_grants_no_approval() {
        let policy = Policy::parse(br#"{"version":1,"releases":[]}"#).ok().unwrap();
        assert_eq!(policy.release_ids().count(), 0);
        assert!(matches!(policy.select("fixture-release"), Err(TrustError::UnapprovedRelease)));
    }

    #[test]
    fn invalid_record_prevents_enumeration_of_other_releases() {
        let mut invalid = release("invalid-release");
        invalid["team_id"] = json!("invalid");
        let policy = parse(vec![release("fixture-release"), invalid]);
        assert!(matches!(policy.as_ref(), Err(TrustError::InvalidPolicy)));
        assert_eq!(policy.iter().flat_map(Policy::release_ids).count(), 0);
    }

    #[test]
    fn rejects_duplicate_records_and_json_fields() {
        assert!(matches!(
            parse(vec![release("fixture-release"), release("fixture-release")]),
            Err(TrustError::InvalidPolicy)
        ));
        let mut duplicate = release("fixture-release");
        let root = duplicate["intel_roots"][0].clone();
        duplicate["intel_roots"].as_array_mut().unwrap().push(root);
        assert!(matches!(parse(vec![duplicate]), Err(TrustError::InvalidPolicy)));
        let record = release("fixture-release").to_string();
        let duplicate_field = record.replace(r#""workspace_schema":4"#, r#""workspace_schema":4,"workspace_schema":4"#);
        let duplicate_key_id = record.replace(r#""key_id":"pack-fixture""#, r#""key_id":"pack-fixture","key_id":"pack-fixture""#);
        for record in [duplicate_field, duplicate_key_id] {
            let document = format!(r#"{{"version":1,"releases":[{record}]}}"#);
            assert!(matches!(Policy::parse(document.as_bytes()), Err(TrustError::InvalidPolicy)));
        }
    }

    #[test]
    fn rejects_malformed_documents_and_records() {
        for document in [
            r#"{"version":1,"version":1,"releases":[]}"#,
            r#"{"version":1,"releases":[],"unknown":false}"#,
            r#"{"version":2,"releases":[]}"#,
            r#"{"version":"1","releases":[]}"#,
            r#"{"version":1,"releases":{}}"#,
            r#"{"version":1,"releases":[]}true"#,
            r#"[1,[]]"#,
        ] {
            assert!(matches!(Policy::parse(document.as_bytes()), Err(TrustError::InvalidPolicy)));
        }
        let root_array = json!([["pack-fixture", "cd".repeat(32)]]);
        for (field, value) in [
            ("unknown", json!(1)),
            ("release_id", json!("../fixture")),
            ("version", json!("")),
            ("supports_paired_manifest_v2", json!("true")),
            ("workspace_schema", json!(0)),
            ("workspace_schema", json!(-1)),
            ("workspace_schema", json!(4.0)),
            ("workspace_schema", json!(true)),
            ("workspace_schema", json!(u64::from(u32::MAX) + 1)),
            ("bundle_identifier", json!("com..fixture")),
            ("team_id", json!("abcdef1234")),
            ("release_root", json!("AB".repeat(32))),
            ("release_root", json!("ab".repeat(31))),
            ("intel_roots", root_array),
            ("intel_roots", json!([{"key_id":"pack-fixture","public_key":"cd".repeat(32),"unknown":0}])),
        ] {
            let mut invalid = release("fixture-release");
            invalid[field] = value;
            assert!(matches!(parse(vec![invalid]), Err(TrustError::InvalidPolicy)), "{field}");
        }
        let mut missing = release("fixture-release");
        missing.as_object_mut().unwrap().remove("release_root");
        assert!(matches!(parse(vec![missing]), Err(TrustError::InvalidPolicy)));
        assert!(matches!(
            parse(vec![json!(["fixture-release", "1.2.3", 4, "com.example.fixture", "ABCDEFGHIJ", "ab".repeat(32), []])]),
            Err(TrustError::InvalidPolicy)
        ));
    }

    #[test]
    fn enforces_policy_size_and_record_bounds() {
        let mut padded = br#"{"version":1,"releases":[]}"#.to_vec();
        padded.resize(MAX_POLICY_BYTES, b' ');
        assert!(Policy::parse(&padded).is_ok());
        padded.push(b' ');
        assert!(matches!(Policy::parse(&padded), Err(TrustError::InvalidPolicy)));

        let mut releases: Vec<_> = (0..MAX_RELEASES)
            .map(|i| release(&format!("fixture-{i}")))
            .collect();
        assert!(parse(releases.clone()).is_ok());
        releases.push(release("fixture-overflow"));
        assert!(matches!(parse(releases), Err(TrustError::InvalidPolicy)));

        let mut record = release(&"a".repeat(MAX_IDENTIFIER_BYTES));
        let roots: Vec<_> = (0..MAX_INTEL_ROOTS)
            .map(|i| json!({"key_id":format!("pack-fixture-{i}"),"public_key":"cd".repeat(32)}))
            .collect();
        record["intel_roots"] = json!(roots);
        assert!(parse(vec![record.clone()]).is_ok());
        record["intel_roots"].as_array_mut().unwrap().push(
            json!({"key_id":"pack-fixture-overflow","public_key":"cd".repeat(32)}),
        );
        assert!(matches!(parse(vec![record]), Err(TrustError::InvalidPolicy)));
        assert!(matches!(
            parse(vec![release(&"a".repeat(MAX_IDENTIFIER_BYTES + 1))]),
            Err(TrustError::InvalidPolicy)
        ));
    }
}
