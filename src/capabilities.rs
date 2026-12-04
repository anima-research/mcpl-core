use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};

use crate::methods::FeatureSetDeclaration;

/// The complete, closed MCPL v0.5 capability-path vocabulary (SPEC §6.2).
pub const CAPABILITY_PATHS: &[&str] = &[
    "pushEvents",
    "tools",
    "modelInfo",
    "inferenceRequest",
    "inferenceRequest.streaming",
    "inferenceLifecycle",
    "contextHooks.beforeInference.observe",
    "contextHooks.beforeInference.inject.system",
    "contextHooks.beforeInference.inject.beforeUser",
    "contextHooks.beforeInference.inject.afterUser",
    "channels.register",
    "channels.lifecycle",
    "channels.publish",
    "channels.incoming",
    "channels.streaming",
    "channels.acknowledge",
    "channels.typing",
];

/// Returns true if `value` is a normative MCPL v0.5 capability path (SPEC §6.2).
pub fn is_capability_path(value: &str) -> bool {
    CAPABILITY_PATHS.contains(&value)
}

/// Match a capability path against a grant entry (SPEC §5.4).
/// `*` matches exactly one dot-separated segment, and segment counts MUST be equal.
pub fn capability_pattern_matches(pattern: &str, path: &str) -> bool {
    if pattern == path {
        return true;
    }
    let pat: Vec<&str> = pattern.split('.').collect();
    let seg: Vec<&str> = path.split('.').collect();
    if pat.len() != seg.len() {
        return false;
    }
    pat.iter()
        .zip(seg.iter())
        .all(|(p, s)| *p == "*" || p == s)
}

/// Returns true if `path` is granted by `effective_capabilities` (SPEC §5.4).
/// Absence is denial.
pub fn capability_granted(effective_capabilities: &[String], path: &str) -> bool {
    effective_capabilities
        .iter()
        .any(|entry| capability_pattern_matches(entry, path))
}

/// Returns entries present in both `effective_capabilities` and `denied_capabilities` (SPEC §5.4).
/// A non-empty result indicates a malformed policy statement that MUST fail closed.
pub fn conflicting_capability_entries(
    effective_capabilities: &[String],
    denied_capabilities: &[String],
) -> Vec<String> {
    let effective: HashSet<&str> = effective_capabilities.iter().map(|s| s.as_str()).collect();
    denied_capabilities
        .iter()
        .filter(|d| effective.contains(d.as_str()))
        .cloned()
        .collect()
}

/// MCPL capability declaration, nested under `experimental.mcpl` in MCP's
/// initialize request/response (supports both MCPL v0.4 and v0.5 wire forms).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct McplCapabilities {
    pub version: String,
    /// Canonical content digest (SPEC §17.2 / RFC-003 §3.1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<String>,
    #[serde(
        rename = "pushEvents",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub push_events: Option<bool>,
    /// Carried for shape-compatibility only (outer MCP `capabilities.tools` advertises tools).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tools: Option<bool>,
    #[serde(
        rename = "contextHooks",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub context_hooks: Option<ContextHooksCap>,
    #[serde(
        rename = "inferenceRequest",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub inference_request: Option<InferenceRequestCap>,
    #[serde(
        rename = "inferenceLifecycle",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub inference_lifecycle: Option<bool>,
    #[serde(
        rename = "streamObserver",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub stream_observer: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rollback: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channels: Option<ChannelsCap>,
    #[serde(rename = "modelInfo", default, skip_serializing_if = "Option::is_none")]
    pub model_info: Option<bool>,
    #[serde(
        rename = "featureSets",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub feature_sets: Option<FeatureSetsCap>,
    #[serde(
        rename = "scopedAccess",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub scoped_access: Option<bool>,
}

/// The `channels` capability can be a boolean shorthand (`true`/`false`)
/// or a granular v0.5 sub-capability object (SPEC §14.1).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum ChannelsCap {
    Bool(bool),
    Detailed(ChannelsDetail),
}

impl From<bool> for ChannelsCap {
    fn from(b: bool) -> Self {
        ChannelsCap::Bool(b)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct ChannelsDetail {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub register: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lifecycle: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publish: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incoming: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub streaming: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acknowledge: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub typing: Option<bool>,
}

impl ChannelsCap {
    pub fn is_enabled(&self) -> bool {
        match self {
            ChannelsCap::Bool(b) => *b,
            ChannelsCap::Detailed(d) => {
                d.register.unwrap_or(false)
                    || d.lifecycle.unwrap_or(false)
                    || d.publish.unwrap_or(false)
                    || d.incoming.unwrap_or(false)
                    || d.streaming.unwrap_or(false)
                    || d.acknowledge.unwrap_or(false)
                    || d.typing.unwrap_or(false)
            }
        }
    }

    pub fn supports_register(&self) -> bool {
        match self {
            ChannelsCap::Bool(b) => *b,
            ChannelsCap::Detailed(d) => d.register.unwrap_or(false),
        }
    }

    pub fn supports_lifecycle(&self) -> bool {
        match self {
            ChannelsCap::Bool(b) => *b,
            ChannelsCap::Detailed(d) => d.lifecycle.unwrap_or(false),
        }
    }

    pub fn supports_publish(&self) -> bool {
        match self {
            ChannelsCap::Bool(b) => *b,
            ChannelsCap::Detailed(d) => d.publish.unwrap_or(false),
        }
    }

    pub fn supports_incoming(&self) -> bool {
        match self {
            ChannelsCap::Bool(b) => *b,
            ChannelsCap::Detailed(d) => d.incoming.unwrap_or(false),
        }
    }

    pub fn supports_streaming(&self) -> bool {
        match self {
            ChannelsCap::Bool(b) => *b,
            ChannelsCap::Detailed(d) => d.streaming.unwrap_or(false),
        }
    }

    pub fn supports_acknowledge(&self) -> bool {
        match self {
            ChannelsCap::Bool(b) => *b,
            ChannelsCap::Detailed(d) => d.acknowledge.unwrap_or(false),
        }
    }

    pub fn supports_typing(&self) -> bool {
        match self {
            ChannelsCap::Bool(b) => *b,
            ChannelsCap::Detailed(d) => d.typing.unwrap_or(false),
        }
    }
}

/// `featureSets` supports v0.5 map keyed by name, v0.5 host boolean shorthand,
/// and v0.4 legacy array of declarations for backward compatibility.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum FeatureSetsCap {
    /// Host shorthand (`featureSets: true`).
    Bool(bool),
    /// MCPL v0.5 object keyed by feature set name (`SPEC §6.1`).
    Map(BTreeMap<String, FeatureSetDeclaration>),
    /// MCPL v0.4 legacy array form.
    List(Vec<FeatureSetDeclaration>),
}

impl FeatureSetsCap {
    pub fn len(&self) -> usize {
        match self {
            FeatureSetsCap::Bool(_) => 0,
            FeatureSetsCap::Map(m) => m.len(),
            FeatureSetsCap::List(v) => v.len(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn as_map(&self) -> Option<&BTreeMap<String, FeatureSetDeclaration>> {
        match self {
            FeatureSetsCap::Map(m) => Some(m),
            _ => None,
        }
    }

    pub fn as_list(&self) -> Option<&[FeatureSetDeclaration]> {
        match self {
            FeatureSetsCap::List(v) => Some(v),
            _ => None,
        }
    }

    /// Look up a feature set declaration by name in either v0.5 map or v0.4 list form.
    pub fn get(&self, name: &str) -> Option<&FeatureSetDeclaration> {
        match self {
            FeatureSetsCap::Bool(_) => None,
            FeatureSetsCap::Map(m) => m.get(name),
            FeatureSetsCap::List(v) => v.iter().find(|d| d.name == name),
        }
    }
}

/// The `inferenceRequest` capability can be a simple boolean `true` or
/// an object `{ streaming: bool }` for finer-grained control.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum InferenceRequestCap {
    Simple(bool),
    Detailed(InferenceRequestDetail),
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct InferenceRequestDetail {
    #[serde(default)]
    pub streaming: bool,
}

impl InferenceRequestCap {
    pub fn is_enabled(&self) -> bool {
        match self {
            InferenceRequestCap::Simple(b) => *b,
            InferenceRequestCap::Detailed(_) => true,
        }
    }

    pub fn supports_streaming(&self) -> bool {
        match self {
            InferenceRequestCap::Simple(b) => *b,
            InferenceRequestCap::Detailed(d) => d.streaming,
        }
    }
}

/// The `contextHooks` capability can be a boolean shorthand or a detailed object.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum ContextHooksCap {
    Bool(bool),
    Detailed(ContextHooksDetail),
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct ContextHooksDetail {
    #[serde(
        rename = "beforeInference",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub before_inference: Option<BeforeInferenceCap>,
    #[serde(
        rename = "afterInference",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub after_inference: Option<AfterInferenceCap>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum BeforeInferenceCap {
    Bool(bool),
    Detailed(BeforeInferenceDetail),
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct BeforeInferenceDetail {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observe: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inject: Option<ContextInjectCap>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum ContextInjectCap {
    Bool(bool),
    Detailed(ContextInjectDetail),
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct ContextInjectDetail {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system: Option<bool>,
    #[serde(
        rename = "beforeUser",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub before_user: Option<bool>,
    #[serde(
        rename = "afterUser",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub after_user: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AfterInferenceCap {
    #[serde(default)]
    pub blocking: bool,
}

/// Top-level experimental capabilities wrapper.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ExperimentalCapabilities {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcpl: Option<McplCapabilities>,
}

/// Initialize params for MCPL capability negotiation.
/// The MCPL extensions ride on MCP's `initialize` handshake.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McplInitializeParams {
    #[serde(rename = "protocolVersion")]
    pub protocol_version: String,
    pub capabilities: InitializeCapabilities,
    #[serde(rename = "clientInfo")]
    pub client_info: ImplementationInfo,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McplInitializeResult {
    #[serde(rename = "protocolVersion")]
    pub protocol_version: String,
    pub capabilities: InitializeCapabilities,
    #[serde(rename = "serverInfo")]
    pub server_info: ImplementationInfo,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct InitializeCapabilities {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub experimental: Option<ExperimentalCapabilities>,
    /// Pass-through for standard MCP capabilities.
    #[serde(flatten)]
    pub other: serde_json::Map<String, serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImplementationInfo {
    pub name: String,
    pub version: String,
}

impl McplCapabilities {
    pub fn new(version: impl Into<String>) -> Self {
        Self {
            version: version.into(),
            ..Default::default()
        }
    }

    pub fn has_push_events(&self) -> bool {
        self.push_events.unwrap_or(false)
    }

    pub fn has_channels(&self) -> bool {
        self.channels.as_ref().is_some_and(|c| c.is_enabled())
    }

    pub fn has_rollback(&self) -> bool {
        self.rollback.unwrap_or(false)
    }

    pub fn has_inference_request(&self) -> bool {
        self.inference_request
            .as_ref()
            .is_some_and(|c| c.is_enabled())
    }

    pub fn has_inference_streaming(&self) -> bool {
        self.inference_request
            .as_ref()
            .is_some_and(|c| c.supports_streaming())
    }

    pub fn has_inference_lifecycle(&self) -> bool {
        self.inference_lifecycle.unwrap_or(false)
    }

    pub fn has_model_info(&self) -> bool {
        self.model_info.unwrap_or(false)
    }

    pub fn has_stream_observer(&self) -> bool {
        self.stream_observer.unwrap_or(false)
    }

    pub fn has_scoped_access(&self) -> bool {
        self.scoped_access.unwrap_or(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_v05_and_v04_capabilities_deserialization() {
        // v0.5 manifest with object channels, nested contextHooks, and map featureSets
        let v05_json = serde_json::json!({
            "version": "0.5",
            "revision": "sha256:_YZTS0h1tqTAMZI6eElCszSQE2WNx3xhAhmgUvNI9H4",
            "pushEvents": true,
            "inferenceLifecycle": true,
            "contextHooks": {
                "beforeInference": {
                    "observe": true,
                    "inject": {
                        "system": false,
                        "beforeUser": true,
                        "afterUser": true
                    }
                }
            },
            "channels": {
                "register": true,
                "publish": true,
                "incoming": true,
                "streaming": false
            },
            "featureSets": {
                "demo.messaging": {
                    "description": "Demo",
                    "uses": ["channels.publish", "channels.incoming", "pushEvents"]
                }
            }
        });
        let caps: McplCapabilities = serde_json::from_value(v05_json).unwrap();
        assert_eq!(caps.version, "0.5");
        assert!(caps.has_push_events());
        assert!(caps.has_inference_lifecycle());
        assert!(caps.has_channels());
        let ch = caps.channels.as_ref().unwrap();
        assert!(ch.supports_register());
        assert!(ch.supports_publish());
        assert!(!ch.supports_streaming());
        let fs = caps.feature_sets.as_ref().unwrap();
        assert_eq!(fs.len(), 1);
        assert!(fs.as_map().is_some());
        assert_eq!(
            fs.get("demo.messaging").unwrap().description.as_deref(),
            Some("Demo")
        );

        // v0.4 legacy manifest with boolean channels and array featureSets
        let v04_json = serde_json::json!({
            "version": "0.4",
            "channels": true,
            "featureSets": [
                {
                    "name": "lobby",
                    "description": "Lobby",
                    "uses": ["connect"],
                    "rollback": false,
                    "hostState": false
                }
            ]
        });
        let v04: McplCapabilities = serde_json::from_value(v04_json).unwrap();
        assert!(v04.has_channels());
        assert!(v04.channels.as_ref().unwrap().supports_publish());
        let v04_fs = v04.feature_sets.as_ref().unwrap();
        assert!(v04_fs.as_list().is_some());
        assert_eq!(v04_fs.get("lobby").unwrap().name, "lobby");
    }

    #[test]
    fn test_capability_pattern_and_grant_matching() {
        assert!(is_capability_path("channels.publish"));
        assert!(!is_capability_path("channels.unknown"));

        assert!(capability_pattern_matches("channels.*", "channels.publish"));
        assert!(!capability_pattern_matches("channels.*", "channels.publish.extra"));
        assert!(!capability_pattern_matches(
            "contextHooks.*",
            "contextHooks.beforeInference.inject.system"
        ));

        let grants = vec!["channels.*".to_string(), "pushEvents".to_string()];
        assert!(capability_granted(&grants, "channels.incoming"));
        assert!(capability_granted(&grants, "pushEvents"));
        assert!(!capability_granted(&grants, "modelInfo"));

        let denied = vec!["pushEvents".to_string(), "modelInfo".to_string()];
        assert_eq!(
            conflicting_capability_entries(&grants, &denied),
            vec!["pushEvents".to_string()]
        );
    }
}
