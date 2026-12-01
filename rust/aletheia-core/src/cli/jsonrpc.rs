//! Bounded, newline-delimited JSON-RPC request and response I/O.

use serde::Serialize;
use serde_json::{Map, Value, json};
use std::io::{self, BufRead, Write};

const MAX_REQUEST: usize = 1024 * 1024;
const MAX_RESPONSE: usize = 256 * 1024;

#[derive(Debug, Serialize)]
pub(super) struct Error {
    pub(super) code: i32,
    message: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) data: Option<Value>,
}

impl Error {
    pub(super) fn new(code: i32, message: &'static str) -> Self {
        Self {
            code,
            message,
            data: None,
        }
    }

    pub(super) fn invalid_params(message: &'static str) -> Self {
        Self::new(-32602, message)
    }

    pub(super) fn response_limit() -> Self {
        let mut error = Self::new(
            -32603,
            "Response exceeds 256 KiB. Request fewer rows or instructions.",
        );
        error.data = Some(json!({"code": "response_limit"}));
        error
    }
}

pub(super) struct Request<'a> {
    pub(super) id: Option<&'a Value>,
    pub(super) method: &'a str,
    pub(super) params: Option<&'a Map<String, Value>>,
}

impl<'a> Request<'a> {
    fn parse(message: &'a Value) -> Result<Self, Error> {
        let invalid = || Error::new(-32600, "Invalid JSON-RPC request.");
        let object = message.as_object().ok_or_else(invalid)?;
        let method = object
            .get("method")
            .and_then(Value::as_str)
            .ok_or_else(invalid)?;
        if object.get("jsonrpc").and_then(Value::as_str) != Some("2.0")
            || object.get("id").is_some_and(|id| !valid_id(id))
        {
            return Err(invalid());
        }
        let params = object
            .get("params")
            .map(|value| {
                value
                    .as_object()
                    .ok_or_else(|| Error::invalid_params("Expected parameters as a JSON object."))
            })
            .transpose()?;
        Ok(Self {
            id: object.get("id"),
            method,
            params,
        })
    }

    pub(super) fn param(&self, key: &str) -> Option<&Value> {
        self.params.and_then(|params| params.get(key))
    }
}

fn valid_id(value: &Value) -> bool {
    value.is_string() || value.is_i64() || value.is_u64()
}

pub(super) struct Server<R, W> {
    input: R,
    output: W,
}

impl<R: BufRead, W: Write> Server<R, W> {
    pub(super) fn new(input: R, output: W) -> Self {
        Self { input, output }
    }

    pub(super) fn serve(
        &mut self,
        mut dispatch: impl FnMut(Request<'_>) -> Result<Value, Error>,
    ) -> io::Result<()> {
        let mut line = Vec::new();
        while let Some(frame) = read_frame(&mut self.input, &mut line)? {
            if matches!(frame, Frame::TooLarge) {
                self.respond(
                    &Value::Null,
                    Err(Error::new(-32600, "Request exceeds the 1 MiB frame limit.")),
                )?;
                continue;
            }
            let message = match serde_json::from_slice::<Value>(&line) {
                Ok(message) => message,
                Err(_) => {
                    self.respond(&Value::Null, Err(Error::new(-32700, "Invalid JSON.")))?;
                    continue;
                }
            };
            match Request::parse(&message) {
                Ok(request) => {
                    let id = request.id;
                    let response = dispatch(request);
                    if let Some(id) = id {
                        self.respond(id, response)?;
                    }
                }
                Err(error) => {
                    let id = message.get("id").filter(|id| valid_id(id));
                    // An otherwise valid notification with invalid parameters
                    // still has no reply.
                    if error.code != -32602 || id.is_some() {
                        self.respond(id.unwrap_or(&Value::Null), Err(error))?;
                    }
                }
            }
        }
        Ok(())
    }

    fn respond(&mut self, id: &Value, data: Result<Value, Error>) -> io::Result<()> {
        let response = match data {
            Ok(result) => json!({"jsonrpc": "2.0", "id": id, "result": result}),
            Err(error) => error_response(id, &error),
        };
        let mut buffer = ResponseBuffer::default();
        if serde_json::to_writer(&mut buffer, &response).is_err() {
            buffer.0.clear();
            let error = Error::response_limit();
            if serde_json::to_writer(&mut buffer, &error_response(id, &error)).is_err() {
                buffer.0.clear();
                serde_json::to_writer(&mut buffer, &error_response(&Value::Null, &error))?;
            }
        }
        buffer.0.push(b'\n');
        self.output.write_all(&buffer.0)?;
        self.output.flush()
    }
}

pub(super) fn bounded_json_text(data: &Value) -> Result<String, Error> {
    let mut buffer = ResponseBuffer::default();
    serde_json::to_writer(&mut buffer, data).map_err(|_| Error::response_limit())?;
    Ok(String::from_utf8(buffer.0).expect("JSON serialization is UTF-8"))
}

fn error_response(id: &Value, error: &Error) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": error})
}

#[derive(Default)]
struct ResponseBuffer(Vec<u8>);

impl Write for ResponseBuffer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() >= MAX_RESPONSE - self.0.len() {
            return Err(io::Error::other("response exceeds the frame budget"));
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

enum Frame {
    Complete,
    TooLarge,
}

fn read_frame(input: &mut impl BufRead, line: &mut Vec<u8>) -> io::Result<Option<Frame>> {
    line.clear();
    let mut oversized = false;
    loop {
        let available = input.fill_buf()?;
        if available.is_empty() {
            return Ok(if oversized {
                Some(Frame::TooLarge)
            } else if line.is_empty() {
                None
            } else {
                Some(Frame::Complete)
            });
        }
        let newline = available.iter().position(|&byte| byte == b'\n');
        let end = newline.unwrap_or(available.len());
        oversized |= end > MAX_REQUEST - line.len();
        if !oversized {
            line.extend_from_slice(&available[..end]);
        }
        input.consume(end + usize::from(newline.is_some()));
        if newline.is_some() {
            return Ok(Some(if oversized {
                Frame::TooLarge
            } else {
                Frame::Complete
            }));
        }
    }
}
