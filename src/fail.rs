//! The one failure type. Every failure names a code, a message and a remediation.

use std::fmt;

#[derive(Debug, Clone)]
pub struct Fail {
    pub code: &'static str,
    pub message: String,
    pub remediation: String,
}

pub type Res<T> = Result<T, Fail>;

impl Fail {
    pub fn new(code: &'static str, message: impl Into<String>, remediation: impl Into<String>) -> Fail {
        Fail { code, message: message.into(), remediation: remediation.into() }
    }

    /// The packet form: a status line and two detail lines.
    pub fn packet(&self) -> String {
        let status = if self.code == "busy" { "busy" } else { "error" };
        format!(
            "status {status} · 0 items · code {}\nmessage  {}\nfix  {}\n",
            self.code, self.message, self.remediation
        )
    }

    pub fn json(&self) -> serde_json::Value {
        serde_json::json!({"code": self.code, "message": self.message, "remediation": self.remediation})
    }
}

impl fmt::Display for Fail {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {} (fix: {})", self.code, self.message, self.remediation)
    }
}

pub fn io(code: &'static str, what: &str, e: std::io::Error, fix: &str) -> Fail {
    Fail::new(code, format!("{what}: {e}"), fix)
}

pub fn sql(what: &str, e: rusqlite::Error) -> Fail {
    Fail::new("base_read_failed", format!("{what}: {e}"), "re-index the project with `astrolabe index <path>`")
}
