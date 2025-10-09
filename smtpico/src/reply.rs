use crate::parser::ParseError;

pub const GOODBYE: Reply = Reply::fixed(221, "Goodbye");
pub const AUTH_SUCCESS: Reply = Reply::fixed(235, "2.7.0 Authentication successful");
pub const OK: Reply = Reply::fixed(250, "OK");
pub const START_TLS: Reply = Reply::fixed(220, "Ready to start TLS");
pub const START_DATA: Reply = Reply::fixed(354, "Start mail input; end with <CRLF>.<CRLF>");
pub const SYNTAX_ERROR: Reply = Reply::fixed(500, "Syntax error");
pub const MISSING_PARAMETER: Reply = Reply::fixed(501, "Syntax: command parameter missing");
pub const BAD_SEQUENCE: Reply = Reply::fixed(503, "Bad sequence of commands");
pub const AUTH_REQUIRED: Reply = Reply::fixed(530, "5.7.0 Authentication required");
pub const AUTH_INVALID: Reply = Reply::fixed(535, "5.7.8 Authentication credentials invalid");

#[derive(Debug, Clone)]
pub enum ReplyContent {
    Fixed(&'static str),
    Single(String),
    Multi(Vec<String>),
}

/// SMTP reply primitives
#[derive(Debug, Clone)]
pub struct Reply {
    code: u16,             // e.g. 220, 250, 354...
    content: ReplyContent, // multi-line support; last line uses "<code> <text>"
}

impl Reply {
    pub const fn fixed(code: u16, text: &'static str) -> Self {
        Self {
            code,
            content: ReplyContent::Fixed(text),
        }
    }

    pub fn single(code: u16, text: String) -> Self {
        Self {
            code,
            content: ReplyContent::Single(text),
        }
    }

    pub fn multi(code: u16, lines: Vec<String>) -> Self {
        assert!(
            !lines.is_empty(),
            "Multi-line reply must have at least one line"
        );
        Self {
            code,
            content: ReplyContent::Multi(lines),
        }
    }

    pub fn greeting(domain: &str) -> Self {
        Self::single(
            220,
            format!("{} Simple Mail Transfer Service Ready", domain),
        )
    }

    pub fn write_to<W: std::io::Write>(&self, buf: &mut W) -> std::io::Result<()> {
        match &self.content {
            ReplyContent::Fixed(text) => {
                write!(buf, "{} {}\r\n", self.code, text)?;
            }
            ReplyContent::Single(text) => {
                write!(buf, "{} {}\r\n", self.code, text)?;
            }
            ReplyContent::Multi(lines) => {
                let last_index = lines.len() - 1;
                for (i, line) in lines.iter().enumerate() {
                    if i == last_index {
                        write!(buf, "{} {}\r\n", self.code, line)?;
                    } else {
                        write!(buf, "{}-{}\r\n", self.code, line)?;
                    }
                }
            }
        }
        Ok(())
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v = Vec::new();
        self.write_to(&mut v).unwrap();
        v
    }
}

impl From<ParseError> for Reply {
    fn from(error: ParseError) -> Self {
        match error {
            ParseError::MissingParameter => MISSING_PARAMETER,
            ParseError::SyntaxError => SYNTAX_ERROR,
        }
    }
}
