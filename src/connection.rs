use std::collections::{HashMap, VecDeque};
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

use crate::types::*;

#[derive(Debug, thiserror::Error)]
pub enum ConnectionError {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Connection closed")]
    Closed,
    #[error("Request timed out")]
    Timeout,
    #[error("RPC error {code}: {message}")]
    Rpc { code: i32, message: String },
    #[error("Unrecognized JSON-RPC message: {0}")]
    UnrecognizedMessage(String),
}

/// Incoming message from the remote side — either a request or notification.
#[derive(Debug)]
pub enum IncomingMessage {
    Request(JsonRpcRequest),
    Notification(JsonRpcNotification),
}

/// Escape `U+2028` and `U+2029` line separators in serialized JSON lines so peers
/// using JavaScript/Node `readline` never split a single JSON-RPC frame (matching mcpl-core-ts).
fn escape_line_separators(json: String) -> String {
    if !json.contains('\u{2028}') && !json.contains('\u{2029}') {
        return json;
    }
    json.replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029")
}

/// Bidirectional async JSON-RPC 2.0 connection.
///
/// Messages are framed as newline-delimited JSON (one JSON object per line).
/// Transport-agnostic: works over TCP, stdio, or any async reader/writer pair.
///
/// Incoming messages received while waiting for a response are buffered and
/// returned by subsequent [`next_message`] calls. Out-of-order responses for
/// other request IDs are buffered by [`JsonRpcId`] rather than discarded.
pub struct McplConnection {
    writer: Box<dyn AsyncWrite + Unpin + Send>,
    reader: BufReader<Box<dyn AsyncRead + Unpin + Send>>,
    next_id: i64,
    incoming_buffer: VecDeque<IncomingMessage>,
    response_buffer: HashMap<JsonRpcId, JsonRpcResponse>,
}

impl McplConnection {
    /// Create from a TCP stream.
    pub fn new(stream: TcpStream) -> Self {
        Self::from_tcp(stream)
    }

    /// Create from a TCP stream (explicit name).
    pub fn from_tcp(stream: TcpStream) -> Self {
        let (read_half, write_half) = stream.into_split();
        Self {
            writer: Box::new(write_half),
            reader: BufReader::new(Box::new(read_half) as Box<dyn AsyncRead + Unpin + Send>),
            next_id: 1,
            incoming_buffer: VecDeque::new(),
            response_buffer: HashMap::new(),
        }
    }

    /// Create from arbitrary async reader/writer (e.g., stdin/stdout).
    pub fn from_parts(
        reader: Box<dyn AsyncRead + Unpin + Send>,
        writer: Box<dyn AsyncWrite + Unpin + Send>,
    ) -> Self {
        Self {
            writer,
            reader: BufReader::new(reader),
            next_id: 1,
            incoming_buffer: VecDeque::new(),
            response_buffer: HashMap::new(),
        }
    }

    /// Write a JSON-RPC request to the wire without waiting for its response,
    /// returning the assigned [`JsonRpcId`].
    ///
    /// Use [`recv_response`] or [`recv_response_with_timeout`] to await the reply.
    /// This allows pipelining multiple requests and receiving responses out of order.
    pub async fn send_request_async(
        &mut self,
        method: &str,
        params: Option<serde_json::Value>,
    ) -> Result<JsonRpcId, ConnectionError> {
        let id = JsonRpcId::Number(self.next_id);
        self.next_id += 1;
        let request = JsonRpcRequest::new(id.clone(), method, params);
        self.write_message(&JsonRpcMessage::Request(request)).await?;
        Ok(id)
    }

    /// Wait for the response matching `id`.
    ///
    /// Checks any buffered out-of-order responses first; any other responses
    /// arriving before `id` are stored in the response buffer by ID, and any
    /// incoming requests or notifications are stored in the incoming buffer.
    pub async fn recv_response(
        &mut self,
        id: &JsonRpcId,
    ) -> Result<serde_json::Value, ConnectionError> {
        if let Some(resp) = self.response_buffer.remove(id) {
            return Self::unwrap_response(resp);
        }

        loop {
            match self.read_next_internal().await? {
                InternalMessage::Response(resp) => {
                    if &resp.id == id {
                        return Self::unwrap_response(resp);
                    }
                    // Buffer out-of-order response by ID instead of discarding it
                    tracing::debug!("Buffered out-of-order response for id {:?}", resp.id);
                    self.response_buffer.insert(resp.id.clone(), resp);
                }
                InternalMessage::Incoming(msg) => {
                    self.incoming_buffer.push_back(msg);
                }
            }
        }
    }

    /// Wait for the response matching `id`, returning [`ConnectionError::Timeout`]
    /// if no matching response arrives within `timeout`.
    pub async fn recv_response_with_timeout(
        &mut self,
        id: &JsonRpcId,
        timeout: Duration,
    ) -> Result<serde_json::Value, ConnectionError> {
        match tokio::time::timeout(timeout, self.recv_response(id)).await {
            Ok(result) => result,
            Err(_) => Err(ConnectionError::Timeout),
        }
    }

    /// Send a JSON-RPC request and wait for the response.
    ///
    /// Incoming requests and notifications that arrive while waiting are
    /// buffered and returned by subsequent [`next_message`] calls. Responses
    /// for other request IDs are buffered by ID rather than discarded.
    pub async fn send_request(
        &mut self,
        method: &str,
        params: Option<serde_json::Value>,
    ) -> Result<serde_json::Value, ConnectionError> {
        let id = self.send_request_async(method, params).await?;
        self.recv_response(&id).await
    }

    /// Send a JSON-RPC request and wait up to `timeout` for the response.
    ///
    /// Returns [`ConnectionError::Timeout`] if the deadline expires before a
    /// matching response arrives.
    pub async fn send_request_with_timeout(
        &mut self,
        method: &str,
        params: Option<serde_json::Value>,
        timeout: Duration,
    ) -> Result<serde_json::Value, ConnectionError> {
        let id = self.send_request_async(method, params).await?;
        self.recv_response_with_timeout(&id, timeout).await
    }

    fn unwrap_response(resp: JsonRpcResponse) -> Result<serde_json::Value, ConnectionError> {
        if let Some(error) = resp.error {
            return Err(ConnectionError::Rpc {
                code: error.code,
                message: error.message,
            });
        }
        Ok(resp.result.unwrap_or(serde_json::Value::Null))
    }

    /// Send a JSON-RPC notification (no response expected).
    pub async fn send_notification(
        &mut self,
        method: &str,
        params: Option<serde_json::Value>,
    ) -> Result<(), ConnectionError> {
        let notification = JsonRpcNotification::new(method, params);
        self.write_message(&JsonRpcMessage::Notification(notification))
            .await
    }

    /// Send a JSON-RPC response (answering an incoming request).
    pub async fn send_response(
        &mut self,
        id: JsonRpcId,
        result: serde_json::Value,
    ) -> Result<(), ConnectionError> {
        let response = JsonRpcResponse::success(id, result);
        self.write_message(&JsonRpcMessage::Response(response)).await
    }

    /// Send a JSON-RPC error response.
    pub async fn send_error(
        &mut self,
        id: JsonRpcId,
        code: i32,
        message: impl Into<String>,
    ) -> Result<(), ConnectionError> {
        self.send_error_with_data(id, code, message, None).await
    }

    /// Send a JSON-RPC error response with structured `data` (e.g. `ERR_CAPABILITY_DENIED`).
    pub async fn send_error_with_data(
        &mut self,
        id: JsonRpcId,
        code: i32,
        message: impl Into<String>,
        data: Option<serde_json::Value>,
    ) -> Result<(), ConnectionError> {
        let response = JsonRpcResponse::error(
            id,
            JsonRpcError {
                code,
                message: message.into(),
                data,
            },
        );
        self.write_message(&JsonRpcMessage::Response(response)).await
    }

    /// Read the next incoming request or notification.
    ///
    /// Drains any messages buffered during `send_request` before reading
    /// from the wire. Any responses arriving on the wire are buffered by ID
    /// so subsequent [`recv_response`] calls still receive them.
    pub async fn next_message(&mut self) -> Result<IncomingMessage, ConnectionError> {
        // Drain buffered messages first
        if let Some(buffered) = self.incoming_buffer.pop_front() {
            return Ok(buffered);
        }

        loop {
            match self.read_next_internal().await? {
                InternalMessage::Response(resp) => {
                    // Buffer response by ID so pipelined callers don't lose it
                    tracing::debug!("Buffered response for id {:?} during next_message", resp.id);
                    self.response_buffer.insert(resp.id.clone(), resp);
                }
                InternalMessage::Incoming(msg) => return Ok(msg),
            }
        }
    }

    async fn write_message(&mut self, msg: &JsonRpcMessage) -> Result<(), ConnectionError> {
        let mut line = escape_line_separators(serde_json::to_string(msg)?);
        line.push('\n');
        self.writer.write_all(line.as_bytes()).await?;
        self.writer.flush().await?;
        Ok(())
    }

    async fn read_next_internal(&mut self) -> Result<InternalMessage, ConnectionError> {
        loop {
            let mut line = String::new();
            let bytes_read = self.reader.read_line(&mut line).await?;
            if bytes_read == 0 {
                return Err(ConnectionError::Closed);
            }

            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }

            // JSON-RPC distinguishes by presence of `id` and `method`:
            //   Request:      has `id` + `method`
            //   Response:     has `id` + (`result` or `error`)
            //   Notification: has `method`, no `id`
            let value: serde_json::Value = serde_json::from_str(trimmed)?;

            let has_id = value.get("id").is_some();
            let has_method = value.get("method").is_some();
            let has_result = value.get("result").is_some();
            let has_error = value.get("error").is_some();

            if has_id && has_method {
                let request: JsonRpcRequest = serde_json::from_value(value)?;
                return Ok(InternalMessage::Incoming(IncomingMessage::Request(request)));
            } else if has_id && (has_result || has_error) {
                let response: JsonRpcResponse = serde_json::from_value(value)?;
                return Ok(InternalMessage::Response(response));
            } else if has_method && !has_id {
                let notification: JsonRpcNotification = serde_json::from_value(value)?;
                return Ok(InternalMessage::Incoming(IncomingMessage::Notification(
                    notification,
                )));
            } else {
                return Err(ConnectionError::UnrecognizedMessage(trimmed.to_string()));
            }
        }
    }
}

enum InternalMessage {
    Response(JsonRpcResponse),
    Incoming(IncomingMessage),
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, duplex};

    fn duplex_pair() -> (McplConnection, McplConnection) {
        let (c_read, s_write) = duplex(8192);
        let (s_read, c_write) = duplex(8192);
        (
            McplConnection::from_parts(Box::new(c_read), Box::new(c_write)),
            McplConnection::from_parts(Box::new(s_read), Box::new(s_write)),
        )
    }

    #[tokio::test]
    async fn test_send_request_with_timeout_expires() {
        let (mut client, _server) = duplex_pair();
        let err = client
            .send_request_with_timeout("slow/method", None, Duration::from_millis(25))
            .await
            .unwrap_err();
        assert!(matches!(err, ConnectionError::Timeout));
    }

    #[tokio::test]
    async fn test_out_of_order_responses_buffered_not_discarded() {
        let (mut client, mut server) = duplex_pair();

        // Pipeline two requests before awaiting either response
        let id1 = client
            .send_request_async("test/first", Some(serde_json::json!({"n": 1})))
            .await
            .unwrap();
        let id2 = client
            .send_request_async("test/second", Some(serde_json::json!({"n": 2})))
            .await
            .unwrap();

        let req1 = match server.next_message().await.unwrap() {
            IncomingMessage::Request(r) => r,
            _ => panic!("expected request 1"),
        };
        let req2 = match server.next_message().await.unwrap() {
            IncomingMessage::Request(r) => r,
            _ => panic!("expected request 2"),
        };

        // Server responds OUT OF ORDER (req2 first, then interleaved notification, then req1)
        server
            .send_response(req2.id, serde_json::json!({"reply": 2}))
            .await
            .unwrap();
        server
            .send_notification("test/ping", Some(serde_json::json!({"seq": 99})))
            .await
            .unwrap();
        server
            .send_response(req1.id, serde_json::json!({"reply": 1}))
            .await
            .unwrap();

        // Client awaits id1 first — id2's response must be buffered, NOT dropped!
        let res1 = client.recv_response(&id1).await.unwrap();
        assert_eq!(res1["reply"], 1);

        // Now awaiting id2 retrieves the buffered out-of-order response immediately
        let res2 = client.recv_response(&id2).await.unwrap();
        assert_eq!(res2["reply"], 2);

        // And the interleaved notification is still available in incoming_buffer
        match client.next_message().await.unwrap() {
            IncomingMessage::Notification(n) => {
                assert_eq!(n.method, "test/ping");
                assert_eq!(n.params.unwrap()["seq"], 99);
            }
            _ => panic!("expected buffered notification"),
        }
    }

    #[tokio::test]
    async fn test_line_separators_escaped_on_wire_write() {
        let (_c_read, mut s_read) = duplex(4096);
        let (mut raw_read, c_write) = duplex(4096);
        let mut client = McplConnection::from_parts(Box::new(_c_read), Box::new(c_write));

        client
            .send_notification(
                "test/sep",
                Some(serde_json::json!({"text": "a\u{2028}b\u{2029}c"})),
            )
            .await
            .unwrap();
        drop(client);

        let mut wire = String::new();
        raw_read.read_to_string(&mut wire).await.unwrap();
        assert!(!wire.contains('\u{2028}'), "raw U+2028 leaked to wire: {wire}");
        assert!(!wire.contains('\u{2029}'), "raw U+2029 leaked to wire: {wire}");
        assert!(wire.contains("\\u2028"), "expected escaped \\u2028: {wire}");
        assert!(wire.contains("\\u2029"), "expected escaped \\u2029: {wire}");

        // Parsing the wire JSON recovers the exact original string
        let parsed: serde_json::Value = serde_json::from_str(wire.trim()).unwrap();
        assert_eq!(parsed["params"]["text"], "a\u{2028}b\u{2029}c");
        drop(s_read.read_u8());
    }
}
