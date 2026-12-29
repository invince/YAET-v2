use std::fmt;

use serde_json::Value;

#[derive(Debug, Clone, PartialEq)]
pub struct ExecutionError {
    pub message: String,
    pub code: Option<String>,
    pub exit_code: Option<Value>,
}

impl ExecutionError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            code: None,
            exit_code: None,
        }
    }

    pub fn with_code(mut self, code: impl Into<String>) -> Self {
        self.code = Some(code.into());
        self
    }

    pub fn with_exit_code(mut self, exit_code: impl Into<Value>) -> Self {
        self.exit_code = Some(exit_code.into());
        self
    }

    pub fn error_code(&self) -> String {
        self.code.clone().unwrap_or_else(|| "ERROR".into())
    }
}

impl fmt::Display for ExecutionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for ExecutionError {}
