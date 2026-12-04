//! MCPL RFC-003 §3.1 canonical manifest digest:
//! RFC 8785 JSON Canonicalization Scheme (JCS) + FIPS 180-4 SHA-256 + RFC 4648 §5 base64url.
//!
//! Pure-Rust implementation with zero external cryptographic or base64 dependencies.

use serde_json::{Map, Value};
use std::collections::HashSet;

use crate::methods::ChangeDomain;

/// Failure codes a digest computation can raise (conformance/manifest-digest-vectors.json).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ManifestDigestError {
    #[error("identifier_charset: {path} = {value}")]
    IdentifierCharset { path: String, value: String },
    #[error("manifest_not_object: manifest must be a JSON object")]
    ManifestNotObject,
    #[error("non_finite_number: RFC 8785 has no representation for non-finite numbers")]
    NonFiniteNumber,
}

impl ManifestDigestError {
    /// Normative error code string from `conformance/manifest-digest-vectors.json`.
    pub fn code(&self) -> &'static str {
        match self {
            ManifestDigestError::IdentifierCharset { .. } => "identifier_charset",
            ManifestDigestError::ManifestNotObject => "manifest_not_object",
            ManifestDigestError::NonFiniteNumber => "non_finite_number",
        }
    }
}

/// Check whether `s` matches the RFC-003 §3.1 identifier charset `[A-Za-z0-9._:*-]+`.
pub fn is_manifest_identifier(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'*' | b'-')
        })
}

/// Check whether `value` matches `"sha256:" + 43 base64url chars` (MCPL App. B.3).
pub fn is_manifest_revision(value: &str) -> bool {
    let Some(rest) = value.strip_prefix("sha256:") else {
        return false;
    };
    rest.len() == 43
        && rest
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn require_identifier(value: &Value, path: &str) -> Result<(), ManifestDigestError> {
    match value.as_str() {
        Some(s) if is_manifest_identifier(s) => Ok(()),
        _ => Err(ManifestDigestError::IdentifierCharset {
            path: path.to_string(),
            value: value.to_string(),
        }),
    }
}

fn require_identifier_str(name: &str, path: &str) -> Result<(), ManifestDigestError> {
    if is_manifest_identifier(name) {
        Ok(())
    } else {
        Err(ManifestDigestError::IdentifierCharset {
            path: path.to_string(),
            value: serde_json::to_string(name).unwrap_or_else(|_| format!("\"{name}\"")),
        })
    }
}

fn validate_capability_members(node: &Value, prefix: &str) -> Result<(), ManifestDigestError> {
    let Some(obj) = node.as_object() else {
        return Ok(());
    };
    for (name, child) in obj {
        let path = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}.{name}")
        };
        require_identifier_str(name, &path)?;
        validate_capability_members(child, &path)?;
    }
    Ok(())
}

fn validate_identifier_array(
    value: Option<&Value>,
    path: &str,
    set_valued: bool,
) -> Result<(), ManifestDigestError> {
    let Some(Value::Array(items)) = value else {
        return Ok(());
    };
    // SPEC §17.2 totality, second corollary: a set-declared array containing ANY
    // non-string member is hashed verbatim — no sort, no dedupe, no identifier check.
    if set_valued && !items.iter().all(|v| v.is_string()) {
        return Ok(());
    }
    for item in items {
        if item.is_string() {
            require_identifier(item, &format!("{path}[]"))?;
        }
    }
    Ok(())
}

fn validate_tag_ontology(ontology: Option<&Value>, prefix: &str) -> Result<(), ManifestDigestError> {
    let Some(Value::Object(obj)) = ontology else {
        return Ok(());
    };

    validate_identifier_array(obj.get("coreTags"), &format!("{prefix}.coreTags"), true)?;

    if let Some(Value::Object(tags)) = obj.get("tags") {
        for (tag, descriptor) in tags {
            let tag_path = format!("{prefix}.tags.{tag}");
            require_identifier_str(tag, &tag_path)?;
            if let Value::Object(desc) = descriptor {
                validate_identifier_array(desc.get("implies"), &format!("{tag_path}.implies"), true)?;
                if let Some(facet) = desc.get("facet") {
                    require_identifier(facet, &format!("{tag_path}.facet"))?;
                }
            }
        }
    }

    if let Some(Value::Object(keyed)) = obj.get("keyed") {
        for (key, descriptor) in keyed {
            let key_path = format!("{prefix}.keyed.{key}");
            require_identifier_str(key, &key_path)?;
            if let Value::Object(desc) = descriptor {
                validate_identifier_array(desc.get("values"), &format!("{key_path}.values"), false)?;
            }
        }
    }

    for field in ["suggestedTreatment", "defaultTreatment"] {
        if let Some(Value::Array(rules)) = obj.get(field) {
            for (i, rule) in rules.iter().enumerate() {
                if let Value::Object(rule_obj) = rule {
                    for matcher in ["tagsAny", "tagsAll", "tagsNone"] {
                        validate_identifier_array(
                            rule_obj.get(matcher),
                            &format!("{prefix}.{field}[{i}].{matcher}"),
                            false,
                        )?;
                    }
                }
            }
        }
    }

    Ok(())
}

/// Enforce RFC-003 §3.1 / SPEC §17.2 identifier charset validation over all identifier positions.
pub fn validate_manifest_identifiers(manifest: &Value) -> Result<(), ManifestDigestError> {
    let Some(root) = manifest.as_object() else {
        return Err(ManifestDigestError::ManifestNotObject);
    };

    for (name, value) in root {
        if matches!(name.as_str(), "version" | "revision" | "featureSets") {
            continue;
        }
        require_identifier_str(name, name)?;
        validate_capability_members(value, name)?;
    }

    if let Some(Value::Object(feature_sets)) = root.get("featureSets") {
        for (name, decl) in feature_sets {
            let fs_path = format!("featureSets.{name}");
            require_identifier_str(name, &fs_path)?;
            if let Value::Object(decl_obj) = decl {
                validate_identifier_array(decl_obj.get("uses"), &format!("{fs_path}.uses"), true)?;
                validate_tag_ontology(
                    decl_obj.get("tagOntology"),
                    &format!("{fs_path}.tagOntology"),
                )?;
            }
        }
    }

    Ok(())
}

/// Apply set semantics to an array of strings: deduplicated, sorted by UTF-8 byte order ascending.
///
/// Rust's `str::cmp` compares UTF-8 bytes lexicographically, matching RFC-003 §3.1 exactly.
pub fn sort_set_strings<S: AsRef<str>>(values: &[S]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for v in values {
        let s = v.as_ref();
        if seen.insert(s.to_string()) {
            out.push(s.to_string());
        }
    }
    out.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    out
}

fn normalize_set_array(value: &mut Value) {
    let Value::Array(items) = value else {
        return;
    };
    if !items.iter().all(|v| v.is_string()) {
        // Totality: leave non-string set-declared arrays completely untouched.
        return;
    }
    let strings: Vec<&str> = items.iter().filter_map(|v| v.as_str()).collect();
    let sorted = sort_set_strings(&strings);
    *items = sorted.into_iter().map(Value::String).collect();
}

fn normalize_tag_ontology_in_place(ontology: &mut Value) {
    let Value::Object(obj) = ontology else {
        return;
    };
    if let Some(core_tags) = obj.get_mut("coreTags") {
        normalize_set_array(core_tags);
    }
    if let Some(Value::Object(tags)) = obj.get_mut("tags") {
        for descriptor in tags.values_mut() {
            if let Value::Object(desc) = descriptor {
                if let Some(implies) = desc.get_mut("implies") {
                    normalize_set_array(implies);
                }
            }
        }
    }
}

fn normalize_feature_sets_in_place(feature_sets: &mut Value) {
    let Value::Object(fs_map) = feature_sets else {
        return;
    };
    for decl in fs_map.values_mut() {
        if let Value::Object(decl_obj) = decl {
            if let Some(uses) = decl_obj.get_mut("uses") {
                normalize_set_array(uses);
            }
            if let Some(ontology) = decl_obj.get_mut("tagOntology") {
                normalize_tag_ontology_in_place(ontology);
            }
        }
    }
}

/// Normalize a manifest for RFC-003 §3.1 digesting:
/// validates identifier positions, removes root `revision` only, and normalizes set-valued arrays.
pub fn normalize_manifest_for_digest(manifest: &Value) -> Result<Value, ManifestDigestError> {
    validate_manifest_identifiers(manifest)?;
    let mut out = manifest.clone();
    if let Value::Object(ref mut root) = out {
        root.remove("revision");
        if let Some(feature_sets) = root.get_mut("featureSets") {
            normalize_feature_sets_in_place(feature_sets);
        }
    }
    Ok(out)
}

/// Serialize a JSON string per RFC 8785 §3.2.2.2 (ECMAScript JSON.stringify escaping).
fn write_jcs_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{0009}' => out.push_str("\\t"),
            '\u{000A}' => out.push_str("\\n"),
            '\u{000C}' => out.push_str("\\f"),
            '\u{000D}' => out.push_str("\\r"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Serialize an IEEE 754 `f64` per RFC 8785 §3.2.2.3 / ECMAScript `Number::toString`.
fn write_jcs_f64(value: f64, out: &mut String) -> Result<(), ManifestDigestError> {
    if !value.is_finite() {
        return Err(ManifestDigestError::NonFiniteNumber);
    }
    if value == 0.0 {
        out.push('0');
        return Ok(());
    }
    let abs = if value < 0.0 {
        out.push('-');
        -value
    } else {
        value
    };

    // Rust's `{:e}` formats finite f64 using the shortest round-tripping decimal representation.
    let exp_str = format!("{abs:e}");
    let (mantissa, exp_part) = exp_str
        .split_once('e')
        .expect("scientific notation always contains 'e'");
    let exp: i32 = exp_part.parse().expect("valid exponent");

    let mut digits = String::with_capacity(mantissa.len());
    for b in mantissa.bytes() {
        if b != b'.' {
            digits.push(b as char);
        }
    }
    // Strip any defensive trailing zeros (while preserving at least 1 digit)
    while digits.len() > 1 && digits.ends_with('0') {
        digits.pop();
    }

    let k = digits.len() as i32;
    let n = exp + 1;

    if k <= n && n <= 21 {
        out.push_str(&digits);
        for _ in 0..(n - k) {
            out.push('0');
        }
    } else if 0 < n && n <= 21 {
        let split = n as usize;
        out.push_str(&digits[..split]);
        out.push('.');
        out.push_str(&digits[split..]);
    } else if -6 < n && n <= 0 {
        out.push_str("0.");
        for _ in 0..(-n) {
            out.push('0');
        }
        out.push_str(&digits);
    } else {
        if k == 1 {
            out.push_str(&digits);
        } else {
            out.push_str(&digits[..1]);
            out.push('.');
            out.push_str(&digits[1..]);
        }
        out.push('e');
        let e = n - 1;
        if e >= 0 {
            out.push('+');
        }
        out.push_str(&e.to_string());
    }

    Ok(())
}

fn write_jcs_value(value: &Value, out: &mut String) -> Result<(), ManifestDigestError> {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(num) => {
            let f = num.as_f64().ok_or(ManifestDigestError::NonFiniteNumber)?;
            write_jcs_f64(f, out)?;
        }
        Value::String(s) => write_jcs_string(s, out),
        Value::Array(arr) => {
            out.push('[');
            for (i, item) in arr.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_jcs_value(item, out)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            // RFC 8785 §3.2.3: sort object keys by UTF-16 code units ascending.
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));

            out.push('{');
            for (i, (k, v)) in entries.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_jcs_string(k, out);
                out.push(':');
                write_jcs_value(v, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

/// Serialize a JSON value per RFC 8785 (JSON Canonicalization Scheme).
pub fn canonicalize_json(value: &Value) -> Result<String, ManifestDigestError> {
    let mut out = String::new();
    write_jcs_value(value, &mut out)?;
    Ok(out)
}

/// Produce the exact canonical JSON string hashed by [`manifest_digest`].
pub fn manifest_canonical_string(manifest: &Value) -> Result<String, ManifestDigestError> {
    let normalized = normalize_manifest_for_digest(manifest)?;
    canonicalize_json(&normalized)
}

/// Compute the canonical content digest (RFC-003 §3.1 / SPEC §17.2):
/// `"sha256:" + base64url_unpadded(SHA-256(JCS(manifest_without_revision)))`.
pub fn manifest_digest(manifest: &Value) -> Result<String, ManifestDigestError> {
    let canonical = manifest_canonical_string(manifest)?;
    let hash = sha256(canonical.as_bytes());
    Ok(format!("sha256:{}", base64url_encode_unpadded(&hash)))
}

/// Return a copy of `manifest` carrying its own canonical digest as `revision`.
pub fn with_revision(manifest: &Value) -> Result<Value, ManifestDigestError> {
    let revision = manifest_digest(manifest)?;
    let mut out = manifest.clone();
    if let Value::Object(ref mut map) = out {
        map.insert("revision".to_string(), Value::String(revision));
    }
    Ok(out)
}

/// Compute which of the three manifest domains (`capabilities`, `featureSets`, `tagOntology`)
/// differ between two manifests (SPEC §17.1 / §17.3).
pub fn changed_domains(
    previous: Option<&Value>,
    next: &Value,
) -> Result<Vec<ChangeDomain>, ManifestDigestError> {
    let Some(prev) = previous else {
        let _ = normalize_manifest_for_digest(next)?;
        return Ok(vec![
            ChangeDomain::Capabilities,
            ChangeDomain::FeatureSets,
            ChangeDomain::TagOntology,
        ]);
    };

    let a = normalize_manifest_for_digest(prev)?;
    let b = normalize_manifest_for_digest(next)?;

    let mut domains = Vec::new();
    if canonicalize_json(&capabilities_projection(&a))?
        != canonicalize_json(&capabilities_projection(&b))?
    {
        domains.push(ChangeDomain::Capabilities);
    }
    if canonicalize_json(&feature_sets_projection(&a))?
        != canonicalize_json(&feature_sets_projection(&b))?
    {
        domains.push(ChangeDomain::FeatureSets);
    }
    if canonicalize_json(&tag_ontology_projection(&a))?
        != canonicalize_json(&tag_ontology_projection(&b))?
    {
        domains.push(ChangeDomain::TagOntology);
    }
    Ok(domains)
}

fn capabilities_projection(manifest: &Value) -> Value {
    let mut out = Map::new();
    if let Some(obj) = manifest.as_object() {
        for (k, v) in obj {
            if matches!(k.as_str(), "version" | "revision" | "featureSets") {
                continue;
            }
            out.insert(k.clone(), v.clone());
        }
    }
    Value::Object(out)
}

fn feature_sets_projection(manifest: &Value) -> Value {
    let Some(obj) = manifest.as_object() else {
        return Value::Bool(false);
    };
    let Some(fs) = obj.get("featureSets") else {
        return serde_json::json!({ "present": false });
    };
    let value = match fs {
        Value::Object(fs_map) => {
            let mut out = Map::new();
            for (name, decl) in fs_map {
                if let Value::Object(decl_obj) = decl {
                    let mut copy = decl_obj.clone();
                    copy.remove("tagOntology");
                    out.insert(name.clone(), Value::Object(copy));
                } else {
                    out.insert(name.clone(), decl.clone());
                }
            }
            Value::Object(out)
        }
        other => other.clone(),
    };
    serde_json::json!({ "present": true, "value": value })
}

fn tag_ontology_projection(manifest: &Value) -> Value {
    let Some(obj) = manifest.as_object() else {
        return Value::Bool(false);
    };
    let Some(fs) = obj.get("featureSets") else {
        return serde_json::json!({ "present": false });
    };
    let value = match fs {
        Value::Object(fs_map) => {
            let mut out = Map::new();
            for (name, decl) in fs_map {
                if let Some(ontology) = decl.as_object().and_then(|d| d.get("tagOntology")) {
                    out.insert(name.clone(), ontology.clone());
                }
            }
            Value::Object(out)
        }
        _ => Value::Null,
    };
    serde_json::json!({ "present": true, "value": value })
}

// ── Pure-Rust FIPS 180-4 SHA-256 ──

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// Compute the FIPS 180-4 SHA-256 digest of `data`.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(((data.len() + 9 + 63) / 64) * 64);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for block in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Format a SHA-256 digest as lowercase hexadecimal.
pub fn sha256_hex(data: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = sha256(data);
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

// ── Pure-Rust RFC 4648 §5 base64url (unpadded) ──

const BASE64URL_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Encode bytes using RFC 4648 §5 base64url without `'='` padding.
pub fn base64url_encode_unpadded(bytes: &[u8]) -> String {
    let mut out = String::with_capacity((bytes.len() * 4 + 2) / 3);
    let mut chunks = bytes.chunks_exact(3);
    for chunk in &mut chunks {
        let n = ((chunk[0] as u32) << 16) | ((chunk[1] as u32) << 8) | (chunk[2] as u32);
        out.push(BASE64URL_ALPHABET[((n >> 18) & 0x3f) as usize] as char);
        out.push(BASE64URL_ALPHABET[((n >> 12) & 0x3f) as usize] as char);
        out.push(BASE64URL_ALPHABET[((n >> 6) & 0x3f) as usize] as char);
        out.push(BASE64URL_ALPHABET[(n & 0x3f) as usize] as char);
    }
    match chunks.remainder() {
        [b0] => {
            let n = (*b0 as u32) << 16;
            out.push(BASE64URL_ALPHABET[((n >> 18) & 0x3f) as usize] as char);
            out.push(BASE64URL_ALPHABET[((n >> 12) & 0x3f) as usize] as char);
        }
        [b0, b1] => {
            let n = ((*b0 as u32) << 16) | ((*b1 as u32) << 8);
            out.push(BASE64URL_ALPHABET[((n >> 18) & 0x3f) as usize] as char);
            out.push(BASE64URL_ALPHABET[((n >> 12) & 0x3f) as usize] as char);
            out.push(BASE64URL_ALPHABET[((n >> 6) & 0x3f) as usize] as char);
        }
        _ => {}
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn test_rfc003_conformance_vectors() {
        let vectors_json =
            include_str!("../tests/fixtures/manifest-digest-vectors.json");
        let doc: Value = serde_json::from_str(vectors_json).expect("valid conformance JSON");

        // 1. Test every manifest digest vector
        let vectors = doc["vectors"].as_array().expect("vectors array");
        assert!(!vectors.is_empty());

        let mut digests_by_name: HashMap<String, String> = HashMap::new();

        for vector in vectors {
            let name = vector["name"].as_str().unwrap();
            let input = &vector["input"];

            if let Some(expected_err) = vector.get("expectError").and_then(|v| v.as_str()) {
                let err = manifest_digest(input)
                    .expect_err(&format!("vector '{name}' should fail with {expected_err}"));
                assert_eq!(
                    err.code(),
                    expected_err,
                    "vector '{name}' error code mismatch: {err}"
                );
            } else {
                let expected_canonical = vector["canonicalJson"].as_str().unwrap();
                let expected_sha256 = vector["sha256Hex"].as_str().unwrap();
                let expected_digest = vector["digest"].as_str().unwrap();

                let canonical = manifest_canonical_string(input)
                    .unwrap_or_else(|e| panic!("vector '{name}' canonicalization failed: {e}"));
                assert_eq!(
                    canonical, expected_canonical,
                    "vector '{name}' canonical JSON mismatch"
                );

                let hex = sha256_hex(canonical.as_bytes());
                assert_eq!(hex, expected_sha256, "vector '{name}' SHA-256 hex mismatch");

                let digest = manifest_digest(input)
                    .unwrap_or_else(|e| panic!("vector '{name}' digest failed: {e}"));
                assert_eq!(digest, expected_digest, "vector '{name}' digest mismatch");
                assert!(
                    is_manifest_revision(&digest),
                    "vector '{name}' digest does not match revision shape: {digest}"
                );

                digests_by_name.insert(name.to_string(), digest);
            }
        }

        // Cross-vector sameDigestAs / differentDigestFrom assertions
        for vector in vectors {
            let name = vector["name"].as_str().unwrap();
            if let Some(other) = vector.get("sameDigestAs").and_then(|v| v.as_str()) {
                assert_eq!(
                    digests_by_name[name], digests_by_name[other],
                    "vector '{name}' must have same digest as '{other}'"
                );
            }
            if let Some(other) = vector.get("differentDigestFrom").and_then(|v| v.as_str()) {
                assert_ne!(
                    digests_by_name[name], digests_by_name[other],
                    "vector '{name}' must differ in digest from '{other}'"
                );
            }
        }

        // 2. Test every sort vector
        let sort_vectors = doc["sortVectors"].as_array().expect("sortVectors array");
        assert!(!sort_vectors.is_empty());
        for sv in sort_vectors {
            let name = sv["name"].as_str().unwrap();
            let input: Vec<String> = sv["input"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap().to_string())
                .collect();
            let expected: Vec<String> = sv["sorted"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap().to_string())
                .collect();
            assert_eq!(
                sort_set_strings(&input),
                expected,
                "sortVector '{name}' mismatch"
            );
        }
    }

    #[test]
    fn test_manifest_not_object_rejected() {
        for bad in [
            serde_json::json!(null),
            serde_json::json!(true),
            serde_json::json!(42),
            serde_json::json!("0.5"),
            serde_json::json!([]),
        ] {
            let err = manifest_digest(&bad).unwrap_err();
            assert_eq!(err.code(), "manifest_not_object");
        }
    }

    #[test]
    fn test_changed_domains_and_with_revision() {
        let m1 = serde_json::json!({
            "version": "0.5",
            "pushEvents": true,
            "featureSets": {
                "demo.chat": {
                    "description": "Chat",
                    "uses": ["pushEvents"]
                }
            }
        });
        let m1_rev = with_revision(&m1).unwrap();
        assert_eq!(
            m1_rev["revision"].as_str().unwrap(),
            manifest_digest(&m1).unwrap()
        );
        assert_eq!(manifest_digest(&m1_rev).unwrap(), manifest_digest(&m1).unwrap());

        let m2 = serde_json::json!({
            "version": "0.5",
            "pushEvents": false,
            "featureSets": {
                "demo.chat": {
                    "description": "Chat",
                    "uses": ["pushEvents"]
                }
            }
        });
        assert_eq!(
            changed_domains(Some(&m1), &m2).unwrap(),
            vec![ChangeDomain::Capabilities]
        );

        let m_minimal = serde_json::json!({ "version": "0.5" });
        let m_empty_fs = serde_json::json!({ "version": "0.5", "featureSets": {} });
        assert_eq!(
            changed_domains(Some(&m_minimal), &m_empty_fs).unwrap(),
            vec![ChangeDomain::FeatureSets, ChangeDomain::TagOntology]
        );
    }
}
