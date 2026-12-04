use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};

/// Recommended portable wake-treatment vocabulary (MCPL RFC-001 §6).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(untagged)]
pub enum TagBehavior {
    /// `"immediate"` or `"mute"`.
    Simple(String),
    /// `{ "debounce": ms }`.
    Debounce { debounce: u64 },
    /// `{ "throttle": { "perMs": ms } }`.
    Throttle { throttle: ThrottleConfig },
    /// `{ "sample": { "every": n } }`.
    Sample { sample: SampleConfig },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ThrottleConfig {
    #[serde(rename = "perMs")]
    pub per_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SampleConfig {
    pub every: u64,
}

/// An ordered treatment rule (first-match-wins).
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct TreatmentRule {
    #[serde(rename = "tagsAny", default, skip_serializing_if = "Option::is_none")]
    pub tags_any: Option<Vec<String>>,
    #[serde(rename = "tagsAll", default, skip_serializing_if = "Option::is_none")]
    pub tags_all: Option<Vec<String>>,
    #[serde(rename = "tagsNone", default, skip_serializing_if = "Option::is_none")]
    pub tags_none: Option<Vec<String>>,
    pub behavior: Option<TagBehavior>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rationale: Option<String>,
}

/// Tag stability indicator (RFC-001 §5.1).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum TagStability {
    Stable,
    Experimental,
    Deprecated,
}

/// Descriptor for one producer-namespaced tag (RFC-001 §5.1).
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct TagDescriptor {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub desc: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub facet: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub implies: Option<Vec<String>>,
    #[serde(
        rename = "suggestedTreatment",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub suggested_treatment: Option<TagBehavior>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rationale: Option<String>,
    #[serde(
        rename = "defaultTreatment",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub default_treatment: Option<TagBehavior>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stability: Option<TagStability>,
}

/// A `key=value` tag family with a suggested value domain (RFC-001 §5.1).
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct KeyedTagDescriptor {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub desc: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub values: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ordered: Option<bool>,
}

/// A producer's lightweight, open-world tag ontology (RFC-001 §5).
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct TagOntology {
    #[serde(rename = "coreTags", default, skip_serializing_if = "Option::is_none")]
    pub core_tags: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tags: Option<BTreeMap<String, TagDescriptor>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keyed: Option<BTreeMap<String, KeyedTagDescriptor>>,
    #[serde(
        rename = "suggestedTreatment",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub suggested_treatment: Option<Vec<TreatmentRule>>,
    #[serde(
        rename = "defaultTreatment",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub default_treatment: Option<Vec<TreatmentRule>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub open: Option<bool>,
}

/// Reserved cross-platform messaging core vocabulary (RFC-001 §4).
pub mod chat_tags {
    pub const ADDRESSED: &str = "chat:addressed";
    pub const MENTION: &str = "chat:mention";
    pub const REPLY: &str = "chat:reply";
    pub const DM: &str = "chat:dm";
    pub const AMBIENT: &str = "chat:ambient";
    pub const BROADCAST: &str = "chat:broadcast";
    pub const TO_SELF: &str = "chat:to-self";
    pub const FROM_HUMAN: &str = "chat:from-human";
    pub const FROM_BOT: &str = "chat:from-bot";
    pub const FROM_SELF: &str = "chat:from-self";
    pub const FROM_AGENT: &str = "chat:from-agent";
    pub const EDITED: &str = "chat:edited";
    pub const DELETED: &str = "chat:deleted";
    pub const REACTION: &str = "chat:reaction";
    pub const REACTION_REMOVE: &str = "chat:reaction-remove";
    pub const SYSTEM: &str = "chat:system";
    pub const HAS_IMAGE: &str = "chat:has-image";
    pub const HAS_AUDIO: &str = "chat:has-audio";
    pub const HAS_FILE: &str = "chat:has-file";
    pub const HAS_LINK: &str = "chat:has-link";
    pub const COMMAND: &str = "chat:command";
    pub const PRIVATE: &str = "chat:private";
    pub const GROUP: &str = "chat:group";
    pub const THREAD: &str = "chat:thread";
}

/// Core subsumption map defined by RFC-001 §4 / §6.1.
pub fn chat_tag_implies() -> HashMap<String, Vec<String>> {
    let mut map = HashMap::new();
    map.insert(
        chat_tags::MENTION.to_string(),
        vec![chat_tags::ADDRESSED.to_string()],
    );
    map.insert(
        chat_tags::REPLY.to_string(),
        vec![chat_tags::ADDRESSED.to_string()],
    );
    map.insert(
        chat_tags::DM.to_string(),
        vec![chat_tags::ADDRESSED.to_string()],
    );
    map
}

/// Expand a tag set with its transitive `implies` closure (RFC-001 §6.1).
/// Additive (never removes tags); cycles are safe.
pub fn expand_tags(tags: &[String], implies: &HashMap<String, Vec<String>>) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut stack: Vec<String> = tags.iter().rev().cloned().collect();

    while let Some(tag) = stack.pop() {
        if !seen.insert(tag.clone()) {
            continue;
        }
        if let Some(parents) = implies.get(&tag) {
            for parent in parents.iter().rev() {
                if !seen.contains(parent) {
                    stack.push(parent.clone());
                }
            }
        }
        out.push(tag);
    }

    out
}
