use serde::{Deserialize, Serialize};
use std::collections::HashMap;

use crate::tags::TagOntology;
use crate::types::ContentBlock;

// ── Feature Sets (Section 6) ──

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct FeatureSetDeclaration {
    /// Feature set name. Required in MCPL v0.4 list form; omitted in v0.5 map form
    /// (where the map key carries the name).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default)]
    pub uses: Vec<String>,
    #[serde(default)]
    pub rollback: bool,
    #[serde(rename = "hostState", default)]
    pub host_state: bool,
    /// Optional open-world tag ontology (MCPL RFC-001 §5 / SPEC §16).
    #[serde(
        rename = "tagOntology",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub tag_ontology: Option<TagOntology>,
}

/// featureSets/update (Host → Server, Request or Notification — SPEC §6.7)
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct FeatureSetsUpdateParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disabled: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scopes: Option<HashMap<String, ScopeConfig>>,
    /// Sole normative allowlist of capability paths/patterns (SPEC §5.4).
    #[serde(
        rename = "effectiveCapabilities",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub effective_capabilities: Option<Vec<String>>,
    /// Diagnostic-only list of denied capability paths/patterns (SPEC §5.4).
    #[serde(
        rename = "deniedCapabilities",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub denied_capabilities: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScopeConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub whitelist: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blacklist: Option<Vec<String>>,
}

/// One degraded feature in a `featureSets/update` degradation receipt (SPEC §6.7).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnavailableFeature {
    #[serde(rename = "featureSet")]
    pub feature_set: String,
    #[serde(rename = "missingCapabilities")]
    pub missing_capabilities: Vec<String>,
    pub effect: String,
}

/// Degradation receipt returned for a `featureSets/update` Request (SPEC §6.7).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum FeatureSetsUpdateResult {
    Accepted(FeatureSetsUpdateAccepted),
    Refused(FeatureSetsUpdateRefused),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeatureSetsUpdateAccepted {
    pub accepted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    #[serde(
        rename = "unavailableFeatures",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub unavailable_features: Option<Vec<UnavailableFeature>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeatureSetsUpdateRefused {
    pub accepted: bool,
    pub fallback: String,
    #[serde(
        rename = "missingCapabilities",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub missing_capabilities: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// featureSets/changed (Server → Host, Notification — v0.4 compatibility)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeatureSetsChangedParams {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub added: Option<HashMap<String, FeatureSetDeclaration>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub removed: Option<Vec<String>>,
}

// ── Scoped Access (Section 7) ──

/// scope/elevate (Server → Host, Request)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScopeElevateParams {
    #[serde(rename = "featureSet")]
    pub feature_set: String,
    pub scope: ScopeElevateScope,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScopeElevateScope {
    pub label: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payload: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScopeElevateResult {
    pub approved: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payload: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

// ── State Management (Section 8) ──

/// state/rollback (Host → Server, Request)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StateRollbackParams {
    #[serde(rename = "featureSet")]
    pub feature_set: String,
    pub checkpoint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StateRollbackResult {
    pub checkpoint: String,
    pub success: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Full state at the rolled-back checkpoint (for host-managed state).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Value>,
}

/// state/update (Server → Host, Request)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StateUpdateParams {
    #[serde(rename = "featureSet")]
    pub feature_set: String,
    pub checkpoint: String,
    pub parent: Option<String>,
    /// Full state (mutually exclusive with patch). Both absent = opaque checkpoint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Value>,
    /// JSON Patch delta from parent (mutually exclusive with data).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub patch: Option<Vec<JsonPatchOperation>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StateUpdateResult {
    pub accepted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// state/get (Server → Host, Request)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StateGetParams {
    #[serde(rename = "featureSet")]
    pub feature_set: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StateGetResult {
    pub checkpoint: Option<String>,
    pub data: serde_json::Value,
}

/// State checkpoint metadata (Section 8.2).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StateCheckpoint {
    pub id: String,
    #[serde(rename = "featureSet")]
    pub feature_set: String,
    pub timestamp: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

/// JSON Patch operation (RFC 6902) for host-managed state (Section 8.3).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonPatchOperation {
    pub op: JsonPatchOp,
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum JsonPatchOp {
    Add,
    Remove,
    Replace,
    Move,
    Copy,
    Test,
}

/// State included in tool results when hostState is enabled.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostManagedState {
    pub checkpoint: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub patch: Option<Vec<JsonPatchOperation>>,
}

// ── Push Events (Section 9) ──

/// push/event (Server → Host, Request)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PushEventParams {
    #[serde(rename = "featureSet")]
    pub feature_set: String,
    #[serde(rename = "eventId")]
    pub event_id: String,
    pub timestamp: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<serde_json::Value>,
    /// Semantic classification tags (SPEC §16 / RFC-001).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tags: Option<Vec<String>>,
    pub payload: PushEventPayload,
}

/// Normative origin fields for channel-sourced push events (RFC-011 §3).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PushEventMessageOrigin {
    #[serde(rename = "mcplChannelId")]
    pub mcpl_channel_id: String,
    #[serde(rename = "threadId", default, skip_serializing_if = "Option::is_none")]
    pub thread_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PushEventPayload {
    pub content: Vec<ContentBlock>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PushEventResult {
    pub accepted: bool,
    #[serde(rename = "inferenceId", skip_serializing_if = "Option::is_none")]
    pub inference_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

// ── Context Hooks & Inference Lifecycle (Section 10) ──

/// Model info included in context hooks
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelInfo {
    pub id: String,
    pub vendor: String,
    #[serde(rename = "contextWindow")]
    pub context_window: u32,
    #[serde(default)]
    pub capabilities: Vec<String>,
}

/// Channel context optionally included on `context/beforeInference` (SPEC §14.4).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct BeforeInferenceChannelContext {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incoming: Option<serde_json::Value>,
    #[serde(
        rename = "defaultOutgoing",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub default_outgoing: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidates: Option<Vec<String>>,
}

/// context/beforeInference (Host → Server, Request)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContextBeforeInferenceParams {
    #[serde(rename = "inferenceId")]
    pub inference_id: String,
    #[serde(rename = "conversationId")]
    pub conversation_id: String,
    #[serde(rename = "turnIndex")]
    pub turn_index: u32,
    #[serde(rename = "userMessage", default)]
    pub user_message: Option<String>,
    pub model: ModelInfo,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channels: Option<BeforeInferenceChannelContext>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContextInjection {
    pub namespace: String,
    pub position: ContextInjectionPosition,
    pub content: ContextInjectionContent,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ContextInjectionPosition {
    System,
    BeforeUser,
    AfterUser,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ContextInjectionContent {
    Text(String),
    Blocks(Vec<ContentBlock>),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContextBeforeInferenceResult {
    #[serde(rename = "featureSet")]
    pub feature_set: String,
    #[serde(rename = "contextInjections")]
    pub context_injections: Vec<ContextInjection>,
}

/// context/afterInference (Host → Server, Request or Notification — v0.4 compatibility)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContextAfterInferenceParams {
    #[serde(rename = "inferenceId")]
    pub inference_id: String,
    #[serde(rename = "conversationId")]
    pub conversation_id: String,
    #[serde(rename = "turnIndex")]
    pub turn_index: u32,
    #[serde(rename = "userMessage")]
    pub user_message: String,
    #[serde(rename = "assistantMessage")]
    pub assistant_message: String,
    pub model: ModelInfo,
    pub usage: InferenceUsage,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub channels: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContextAfterInferenceResult {
    #[serde(rename = "featureSet")]
    pub feature_set: String,
    #[serde(rename = "modifiedResponse", skip_serializing_if = "Option::is_none")]
    pub modified_response: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<serde_json::Value>,
}

/// inference/lifecycle (Host → Server, Notification — SPEC §10.5).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InferenceLifecycleParams {
    #[serde(rename = "inferenceId")]
    pub inference_id: String,
    #[serde(rename = "conversationId")]
    pub conversation_id: String,
    #[serde(rename = "turnIndex")]
    pub turn_index: u32,
    pub phase: InferenceLifecyclePhase,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<ModelInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage: Option<InferenceUsage>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum InferenceLifecyclePhase {
    Started,
    Completed,
    Aborted,
    Failed,
}

impl InferenceLifecyclePhase {
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            InferenceLifecyclePhase::Completed
                | InferenceLifecyclePhase::Aborted
                | InferenceLifecyclePhase::Failed
        )
    }
}

// ── Server-Initiated Inference (Section 11) ──

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InferenceUsage {
    #[serde(rename = "inputTokens")]
    pub input_tokens: u32,
    #[serde(rename = "outputTokens")]
    pub output_tokens: u32,
}

/// inference/request (Server → Host, Request)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InferenceRequestParams {
    #[serde(rename = "featureSet")]
    pub feature_set: String,
    #[serde(rename = "conversationId", skip_serializing_if = "Option::is_none")]
    pub conversation_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stream: Option<bool>,
    pub messages: Vec<InferenceMessage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preferences: Option<InferencePreferences>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InferenceMessage {
    pub role: String,
    pub content: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InferencePreferences {
    #[serde(rename = "maxTokens", skip_serializing_if = "Option::is_none")]
    pub max_tokens: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub temperature: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InferenceRequestResult {
    pub content: String,
    pub model: String,
    #[serde(rename = "finishReason")]
    pub finish_reason: String,
    pub usage: InferenceUsage,
}

/// inference/chunk (Host → Server, Notification)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InferenceChunkParams {
    #[serde(rename = "requestId")]
    pub request_id: i64,
    pub index: u32,
    pub delta: String,
}

// ── Model Information (Section 12) ──

/// model/info result (same as ModelInfo)
pub type ModelInfoResult = ModelInfo;

// ── Channels (Section 14) ──

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelDescriptor {
    pub id: String,
    #[serde(rename = "type")]
    pub channel_type: String,
    pub label: String,
    pub direction: ChannelDirection,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<serde_json::Value>,
    #[serde(
        rename = "initiallyOpen",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub initially_open: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capabilities: Option<ChannelCapabilities>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ChannelDirection {
    Outbound,
    Inbound,
    Bidirectional,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ChannelCapabilities {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub history: Option<ChannelHistoryCapabilities>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acknowledgment: Option<ChannelAckCapabilities>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publish: Option<ChannelPublishCapabilities>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ChannelHistoryCapabilities {
    #[serde(rename = "maxMessages", default, skip_serializing_if = "Option::is_none")]
    pub max_messages: Option<u32>,
    #[serde(
        rename = "supportsBeforeMessage",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub supports_before_message: Option<bool>,
    #[serde(
        rename = "supportsSinceLastSeen",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub supports_since_last_seen: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ChannelAckCapabilities {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(
        rename = "supportsValue",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub supports_value: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelPublishCapabilities {
    pub target: ChannelPublishTarget,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ChannelPublishTarget {
    Exact,
    Root,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelHistoryRequest {
    pub limit: u32,
    #[serde(
        rename = "beforeMessageId",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub before_message_id: Option<String>,
    #[serde(
        rename = "sinceLastSeen",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub since_last_seen: Option<bool>,
}

/// channels/register (Server → Host, Request)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelsRegisterParams {
    pub channels: Vec<ChannelDescriptor>,
}

/// Itemized result for `channels/register` and Request-form `channels/changed` (SPEC §14.5).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelDescriptorResult {
    pub id: String,
    pub accepted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelsRegisterResult {
    pub results: Vec<ChannelDescriptorResult>,
}

/// channels/changed (Server → Host, Request or Notification)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelsChangedParams {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub added: Option<Vec<ChannelDescriptor>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub removed: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updated: Option<Vec<ChannelDescriptor>>,
}

pub type ChannelsChangedResult = ChannelsRegisterResult;

/// channels/list (Either direction, Request)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelsListResult {
    pub channels: Vec<ChannelDescriptor>,
}

/// channels/open (Host → Server, Request)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelsOpenParams {
    #[serde(rename = "channelId", default, skip_serializing_if = "Option::is_none")]
    pub channel_id: Option<String>,
    #[serde(rename = "type")]
    pub channel_type: String,
    pub address: serde_json::Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub history: Option<ChannelHistoryRequest>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelsOpenResult {
    pub channel: ChannelDescriptor,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub history: Option<Vec<IncomingChannelMessage>>,
    #[serde(
        rename = "historyTruncated",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub history_truncated: Option<bool>,
}

/// channels/close (Host → Server, Request)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelsCloseParams {
    #[serde(rename = "channelId")]
    pub channel_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelsCloseResult {
    pub closed: bool,
}

/// channels/acknowledge (Host → Server, Request — SPEC §14.1)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelsAcknowledgeParams {
    #[serde(rename = "channelId")]
    pub channel_id: String,
    #[serde(rename = "messageId")]
    pub message_id: String,
    pub intent: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelsAcknowledgeResult {
    pub acknowledged: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub representation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// channels/typing (Host → Server — SPEC §14.1)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelsTypingParams {
    #[serde(rename = "channelId")]
    pub channel_id: String,
}

/// channels/outgoing/chunk (Host → Server, Notification)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelsOutgoingChunkParams {
    #[serde(rename = "inferenceId")]
    pub inference_id: String,
    #[serde(rename = "conversationId")]
    pub conversation_id: String,
    #[serde(rename = "channelId")]
    pub channel_id: String,
    pub index: u32,
    pub delta: String,
    #[serde(rename = "threadId", default, skip_serializing_if = "Option::is_none")]
    pub thread_id: Option<Option<String>>,
}

/// channels/outgoing/complete (Host → Server, Notification)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelsOutgoingCompleteParams {
    #[serde(rename = "inferenceId")]
    pub inference_id: String,
    #[serde(rename = "conversationId")]
    pub conversation_id: String,
    #[serde(rename = "channelId")]
    pub channel_id: String,
    pub content: Vec<ContentBlock>,
    #[serde(rename = "threadId", default, skip_serializing_if = "Option::is_none")]
    pub thread_id: Option<Option<String>>,
}

/// channels/publish (Host → Server, Notification or Request)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelsPublishParams {
    #[serde(rename = "conversationId")]
    pub conversation_id: String,
    #[serde(rename = "channelId")]
    pub channel_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream: Option<bool>,
    pub content: Vec<ContentBlock>,
    #[serde(rename = "threadId", default, skip_serializing_if = "Option::is_none")]
    pub thread_id: Option<Option<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelsPublishResult {
    pub delivered: bool,
    #[serde(rename = "messageId", default, skip_serializing_if = "Option::is_none")]
    pub message_id: Option<String>,
    #[serde(rename = "threadId", default, skip_serializing_if = "Option::is_none")]
    pub thread_id: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// channels/incoming (Server → Host, Request)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelsIncomingParams {
    pub messages: Vec<IncomingChannelMessage>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IncomingChannelMessage {
    #[serde(rename = "channelId")]
    pub channel_id: String,
    #[serde(rename = "messageId")]
    pub message_id: String,
    #[serde(rename = "threadId", default, skip_serializing_if = "Option::is_none")]
    pub thread_id: Option<String>,
    pub author: MessageAuthor,
    pub timestamp: String,
    pub content: Vec<ContentBlock>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<serde_json::Value>,
    /// Semantic classification tags (SPEC §16 / RFC-001).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tags: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MessageAuthor {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelsIncomingResult {
    pub results: Vec<IncomingMessageResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IncomingMessageResult {
    #[serde(rename = "messageId")]
    pub message_id: String,
    pub accepted: bool,
    #[serde(rename = "conversationId", skip_serializing_if = "Option::is_none")]
    pub conversation_id: Option<String>,
}

// ── Manifest Lifecycle (Section 17 / RFC-003) ──

/// The three change domains that partition a manifest (SPEC §17.1).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub enum ChangeDomain {
    #[serde(rename = "capabilities")]
    Capabilities,
    #[serde(rename = "featureSets")]
    FeatureSets,
    #[serde(rename = "tagOntology")]
    TagOntology,
}

/// mcpl/manifestChanged (Server → Host, Notification — SPEC §17.3).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ManifestChangedParams {
    pub revision: String,
    pub domains: Vec<ChangeDomain>,
}

/// Impact vocabulary for host change receipts (SPEC §17.6, App. B.4).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum ChangeImpact {
    CapabilityRevoked,
    CapabilityExpansionPending,
    FeatureDegraded,
    FeatureRestored,
    OntologyAcceptanceInvalidated,
    OntologyReferenceUndeclared,
    SurfaceChanged,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum ChangeDisposition {
    Applied,
    DecisionNeeded,
    Informational,
}

// ── Branches (matching mcpl-core-ts) ──

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BranchInfo {
    pub name: String,
    pub head: u64,
    #[serde(rename = "isCurrent")]
    pub is_current: bool,
    pub parent: Option<String>,
    #[serde(rename = "branchPoint")]
    pub branch_point: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BranchesListParams {
    #[serde(rename = "featureSet")]
    pub feature_set: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BranchesListResult {
    pub branches: Vec<BranchInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BranchesCurrentParams {
    #[serde(rename = "featureSet")]
    pub feature_set: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BranchesCurrentResult {
    pub name: String,
    pub head: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BranchesCreateParams {
    #[serde(rename = "featureSet")]
    pub feature_set: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    #[serde(
        rename = "atCheckpoint",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub at_checkpoint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BranchesCreateResult {
    pub accepted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BranchesSwitchParams {
    #[serde(rename = "featureSet")]
    pub feature_set: String,
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BranchesSwitchResult {
    pub accepted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BranchesDeleteParams {
    #[serde(rename = "featureSet")]
    pub feature_set: String,
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BranchesDeleteResult {
    pub accepted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum BranchChangeEvent {
    Created,
    Switched,
    Deleted,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BranchesChangedParams {
    pub event: BranchChangeEvent,
    pub branch: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
}

// ── Method name constants ──

pub mod method {
    pub const INITIALIZE: &str = "initialize";
    pub const FEATURE_SETS_UPDATE: &str = "featureSets/update";
    pub const FEATURE_SETS_CHANGED: &str = "featureSets/changed";
    pub const SCOPE_ELEVATE: &str = "scope/elevate";
    pub const STATE_UPDATE: &str = "state/update";
    pub const STATE_GET: &str = "state/get";
    pub const STATE_ROLLBACK: &str = "state/rollback";
    pub const PUSH_EVENT: &str = "push/event";
    pub const CONTEXT_BEFORE_INFERENCE: &str = "context/beforeInference";
    pub const CONTEXT_AFTER_INFERENCE: &str = "context/afterInference";
    pub const INFERENCE_LIFECYCLE: &str = "inference/lifecycle";
    pub const INFERENCE_REQUEST: &str = "inference/request";
    pub const INFERENCE_CHUNK: &str = "inference/chunk";
    pub const MODEL_INFO: &str = "model/info";
    pub const CHANNELS_REGISTER: &str = "channels/register";
    pub const CHANNELS_CHANGED: &str = "channels/changed";
    pub const CHANNELS_LIST: &str = "channels/list";
    pub const CHANNELS_OPEN: &str = "channels/open";
    pub const CHANNELS_CLOSE: &str = "channels/close";
    pub const CHANNELS_ACKNOWLEDGE: &str = "channels/acknowledge";
    pub const CHANNELS_TYPING: &str = "channels/typing";
    pub const CHANNELS_OUTGOING_CHUNK: &str = "channels/outgoing/chunk";
    pub const CHANNELS_OUTGOING_COMPLETE: &str = "channels/outgoing/complete";
    pub const CHANNELS_PUBLISH: &str = "channels/publish";
    pub const CHANNELS_INCOMING: &str = "channels/incoming";
    pub const MCPL_MANIFEST_CHANGED: &str = "mcpl/manifestChanged";
    pub const MCPL_MANIFEST: &str = "mcpl/manifest";
    pub const BRANCHES_LIST: &str = "branches/list";
    pub const BRANCHES_CURRENT: &str = "branches/current";
    pub const BRANCHES_CREATE: &str = "branches/create";
    pub const BRANCHES_SWITCH: &str = "branches/switch";
    pub const BRANCHES_DELETE: &str = "branches/delete";
    pub const BRANCHES_CHANGED: &str = "branches/changed";
    pub const TOOLSETS_OPEN: &str = "toolsets/open";
    pub const TOOLSETS_CLOSE: &str = "toolsets/close";
    pub const TOOLSETS_LIST: &str = "toolsets/list";
    pub const TOOLS_HINTS: &str = "tools/hints";
}

/// Return the required MCPL v0.5 capability path for a channel method (SPEC §14.1).
pub fn channel_method_capability(method_name: &str) -> Option<&'static str> {
    match method_name {
        method::CHANNELS_REGISTER | method::CHANNELS_CHANGED | method::CHANNELS_LIST => {
            Some("channels.register")
        }
        method::CHANNELS_OPEN | method::CHANNELS_CLOSE => Some("channels.lifecycle"),
        method::CHANNELS_PUBLISH => Some("channels.publish"),
        method::CHANNELS_INCOMING => Some("channels.incoming"),
        method::CHANNELS_OUTGOING_CHUNK | method::CHANNELS_OUTGOING_COMPLETE => {
            Some("channels.streaming")
        }
        method::CHANNELS_ACKNOWLEDGE => Some("channels.acknowledge"),
        method::CHANNELS_TYPING => Some("channels.typing"),
        _ => None,
    }
}
