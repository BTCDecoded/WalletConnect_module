//! JSON-RPC 2.0 framing for the Electrum protocol: parsing request lines, building answers.

use serde_json::{Value, json};

/// A JSON-RPC error as the Electrum protocol sends it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpcError {
    pub code: i64,
    pub message: String,
}

impl RpcError {
    pub fn new(code: i64, message: impl Into<String>) -> Self {
        Self { code, message: message.into() }
    }
    /// ElectrumX `BAD_REQUEST`.
    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::new(1, message)
    }
    /// ElectrumX `DAEMON_ERROR`: the node or the index could not answer.
    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(2, message)
    }
    pub fn invalid_params(message: impl Into<String>) -> Self {
        Self::new(-32602, message)
    }
    pub fn method_not_found(method: &str) -> Self {
        Self::new(-32601, format!("unknown method \"{}\"", clip(method)))
    }
}

fn clip(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).take(64).collect()
}

/// One call: `id` is `None` for a notification (no answer is sent).
#[derive(Debug, Clone, PartialEq)]
pub struct Request {
    pub id: Option<Value>,
    pub method: String,
    pub params: Value,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Item {
    Call(Request),
    /// Not a valid request object; carries the id when there was one.
    Bad(Value),
}

#[derive(Debug, Clone, PartialEq)]
pub enum Incoming {
    Single(Item),
    Batch(Vec<Item>),
    /// Nothing to run; send this answer as it is.
    Reject(Value),
}

pub fn ok_response(id: &Value, result: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "result": result})
}

pub fn error_response(id: &Value, error: &RpcError) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": error.code, "message": error.message}})
}

pub fn notification(method: &str, params: Value) -> Value {
    json!({"jsonrpc": "2.0", "method": method, "params": params})
}

fn item(value: Value) -> Item {
    let Value::Object(mut map) = value else {
        return Item::Bad(Value::Null);
    };
    let id = map.remove("id");
    let id_ok = matches!(&id, None | Some(Value::Null | Value::Number(_) | Value::String(_)));
    let method = match map.remove("method") {
        Some(Value::String(m)) if id_ok => m,
        _ => return Item::Bad(id.unwrap_or(Value::Null)),
    };
    // A JSON null id is a request with that id, as ElectrumX treats it.
    Item::Call(Request {
        id,
        method,
        params: map.remove("params").unwrap_or(Value::Null),
    })
}

/// Parse one line (without its newline).
pub fn parse_line(line: &[u8]) -> Incoming {
    let value: Value = match serde_json::from_slice(line) {
        Ok(v) => v,
        Err(_) => {
            return Incoming::Reject(error_response(&Value::Null, &RpcError::new(-32700, "parse error")));
        }
    };
    match value {
        Value::Array(items) if items.is_empty() => Incoming::Reject(error_response(
            &Value::Null,
            &RpcError::new(-32600, "invalid request: empty batch"),
        )),
        Value::Array(items) => Incoming::Batch(items.into_iter().map(item).collect()),
        other => Incoming::Single(item(other)),
    }
}

pub fn invalid_request() -> RpcError {
    RpcError::new(-32600, "invalid request")
}

/// Positional parameters of a call.
pub struct Params(Vec<Value>);

impl Params {
    pub fn from_value(value: Value) -> Result<Params, RpcError> {
        match value {
            Value::Null => Ok(Params(Vec::new())),
            Value::Array(items) => Ok(Params(items)),
            _ => Err(RpcError::invalid_params("params must be an array")),
        }
    }

    pub fn get(&self, index: usize) -> Option<&Value> {
        self.0.get(index).filter(|v| !v.is_null())
    }

    pub fn string(&self, index: usize, name: &str) -> Result<&str, RpcError> {
        self.get(index)
            .and_then(Value::as_str)
            .ok_or_else(|| RpcError::invalid_params(format!("{name} must be a string")))
    }

    pub fn uint(&self, index: usize, name: &str) -> Result<u64, RpcError> {
        self.get(index)
            .and_then(Value::as_u64)
            .ok_or_else(|| RpcError::invalid_params(format!("{name} must be a non-negative integer")))
    }

    pub fn opt_uint(&self, index: usize, name: &str, default: u64) -> Result<u64, RpcError> {
        match self.get(index) {
            None => Ok(default),
            Some(_) => self.uint(index, name),
        }
    }

    pub fn opt_bool(&self, index: usize, name: &str) -> Result<bool, RpcError> {
        match self.get(index) {
            None => Ok(false),
            Some(Value::Bool(b)) => Ok(*b),
            Some(_) => Err(RpcError::invalid_params(format!("{name} must be a boolean"))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_single_batch_and_malformed() {
        let Incoming::Single(Item::Call(r)) =
            parse_line(br#"{"jsonrpc":"2.0","id":1,"method":"server.ping","params":[]}"#)
        else {
            panic!("single");
        };
        assert_eq!((r.id, r.method.as_str()), (Some(json!(1)), "server.ping"));

        let Incoming::Batch(items) = parse_line(
            br#"[{"id":"a","method":"x","params":[1]},{"method":"note"},{"id":2},5]"#,
        ) else {
            panic!("batch");
        };
        assert_eq!(items.len(), 4);
        assert!(matches!(&items[0], Item::Call(r) if r.id == Some(json!("a"))));
        assert!(matches!(&items[1], Item::Call(r) if r.id.is_none()), "notification");
        assert_eq!(items[2], Item::Bad(json!(2)), "no method");
        assert_eq!(items[3], Item::Bad(Value::Null), "not an object");

        let Incoming::Reject(v) = parse_line(b"{nope") else { panic!("reject") };
        assert_eq!(v["error"]["code"], -32700);
        assert_eq!(v["id"], Value::Null);
        assert!(matches!(parse_line(b"[]"), Incoming::Reject(v) if v["error"]["code"] == -32600));
        assert!(matches!(parse_line(br#"{"id":{"a":1},"method":"m"}"#), Incoming::Single(Item::Bad(_))));
    }

    #[test]
    fn params_accessors() {
        let p = Params::from_value(json!(["abc", 5, true, null])).unwrap();
        assert_eq!(p.string(0, "s").unwrap(), "abc");
        assert_eq!(p.uint(1, "n").unwrap(), 5);
        assert!(p.uint(0, "n").is_err());
        assert!(p.opt_bool(2, "b").unwrap());
        assert_eq!(p.opt_uint(3, "x", 9).unwrap(), 9);
        assert_eq!(p.opt_uint(7, "x", 4).unwrap(), 4);
        assert!(Params::from_value(json!({"a": 1})).is_err());
        assert!(Params::from_value(Value::Null).unwrap().get(0).is_none());
    }
}
