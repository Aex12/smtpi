use crate::parser::{
    ParseError, auth, data, ehlo, helo, mail, noop, quit, rcpt, rset, starttls, vrfy,
};
use crate::{Cmd, Reply};

#[derive(Debug, Clone)]
pub struct SmtpConfig {
    starttls: bool,
    auth_plain: bool,
    size: Option<usize>,
    domain: &'static str,
}

impl SmtpConfig {
    pub const fn new() -> Self {
        Self {
            starttls: false,
            auth_plain: false,
            size: None,
            domain: "localhost",
        }
    }
    pub const fn with_domain(mut self, domain: &'static str) -> Self {
        self.domain = domain;
        self
    }
    pub const fn with_starttls(mut self, enabled: bool) -> Self {
        self.starttls = enabled;
        self
    }
    pub const fn with_auth_plain(mut self, enabled: bool) -> Self {
        self.auth_plain = enabled;
        self
    }
    pub const fn with_size(mut self, size: usize) -> Self {
        self.size = Some(size);
        self
    }
}

pub enum Action<'a> {
    UpgradeTls,
    ValidateHelo(&'a str),
    ValidateReversePath(&'a str),
    ValidateRecipient(&'a str),
    Authenticate {
        username: &'a str,
        password: &'a str,
    },
    Close,
}

#[derive(Debug, Clone)]
pub enum State {
    NotGreeted,
    Greeted,
    Helo,
    Ehlo,
    Heloed,
    Ehloed,
    AuthRequested,
    StartTls,
    UpgradeTls,
    Mail,
    Rcpt,
    Data,
    ReceivingData,
    DataReceived,
    Quit,
    Close,
    RejectedHelo,
    RejectedAuth,
    RejectedMail,
    RejectedRcpt,
    BadSequence,
    SyntaxError,
}

impl State {
    #[inline]
    pub fn needs_read(&self) -> bool {
        match self {
            State::Greeted
            | State::Heloed
            | State::Ehloed
            | State::Mail
            | State::Rcpt
            | State::Data
            | State::ReceivingData => true,
            _ => false,
        }
    }

    fn parse_command(&self, buf: &[u8]) -> Option<Result<Cmd, ParseError>> {
        Some(match self {
            State::ReceivingData => {
                if buf == b".\r\n" {
                    Ok(Cmd::EndOfData)
                } else {
                    return None;
                }
            }
            State::Greeted => Cmd::parse_choice((ehlo, helo, quit), buf),
            State::Ehloed => Cmd::parse_choice((starttls, auth, mail, quit), buf),
            State::Heloed => Cmd::parse_choice((mail, quit), buf),
            State::Mail => Cmd::parse_choice((rcpt, quit), buf),
            State::Rcpt => Cmd::parse_choice((rcpt, data, quit), buf),
            _ => return None,
        })
    }
}

#[derive(Debug)]
pub struct SmtpSession {
    config: SmtpConfig,
    state: State,
    tls_active: bool,
    authenticated: bool,
    helo_domain: Option<String>,
    reverse_path: Option<String>,
    recipients: Vec<String>,
    last_command: Option<Cmd>,
    last_state: Option<State>,
}

impl SmtpSession {
    pub fn new(config: SmtpConfig) -> Self {
        Self {
            config,
            state: State::NotGreeted,
            tls_active: false,
            authenticated: false,
            helo_domain: None,
            reverse_path: None,
            recipients: Vec::new(),
            last_command: None,
            last_state: None,
        }
    }

    pub fn get_state(&self) -> &State {
        &self.state
    }

    pub fn is_tls_active(&self) -> bool {
        self.tls_active
    }

    pub fn is_authenticated(&self) -> bool {
        self.authenticated
    }

    pub fn get_helo_domain(&self) -> Option<&str> {
        self.helo_domain.as_deref()
    }

    pub fn poll_action<'a>(&'a mut self) -> Option<Action<'a>> {
        Some(match &self.state {
            State::Helo | State::Ehlo => {
                if let Some(domain) = &self.helo_domain {
                    Action::ValidateHelo(domain)
                } else {
                    panic!("No domain set in HELO state");
                }
            }
            State::AuthRequested => {
                if let Some(Cmd::AuthPlain {
                    authentication_id,
                    password,
                    ..
                }) = &self.last_command
                {
                    Action::Authenticate {
                        username: authentication_id,
                        password: password,
                    }
                } else {
                    panic!("No AUTH PLAIN command in AuthRequested state");
                }
            }
            State::UpgradeTls => {
                self.state = State::Greeted;
                self.tls_active = true;
                Action::UpgradeTls
            }
            State::Mail => {
                let Some(Cmd::Mail { reverse_path, .. }) = &self.last_command else {
                    panic!("No MAIL command in Mail state");
                };
                Action::ValidateReversePath(reverse_path)
            }
            State::Rcpt => {
                let Some(Cmd::Rcpt { forward_path }) = &self.last_command else {
                    panic!("No RCPT command in Rcpt state");
                };
                Action::ValidateRecipient(forward_path)
            }
            State::Close => Action::Close,
            _ => return None,
        })
    }

    pub fn reject(&mut self) -> () {
        match &self.state {
            State::Helo | State::Ehlo => {
                self.state = State::RejectedHelo;
            }
            State::Mail => {
                self.reverse_path = None;
                self.state = State::RejectedMail;
            }
            State::AuthRequested => {
                self.state = State::RejectedAuth;
            }
            State::Rcpt => {
                self.last_command = None;
                self.state = State::RejectedRcpt; // stay in Rcpt state to allow more RCPT commands
            }
            _ => (),
        }
    }

    pub fn poll_reply(&mut self) -> Option<Reply> {
        match &self.state {
            State::NotGreeted => {
                self.state = State::Greeted;
                Some(Reply::single(220, format!("{} ESMTP", self.config.domain)))
            }
            State::RejectedHelo => {
                self.state = State::Close;
                Some(Reply::fixed(550, "Rejected domain"))
            }
            State::RejectedMail => {
                self.state = State::Heloed;
                Some(Reply::fixed(550, "Rejected mail from"))
            }
            State::RejectedAuth => {
                self.state = State::Heloed;
                Some(Reply::fixed(535, "Authentication failed"))
            }
            State::Helo => {
                self.state = State::Heloed;
                Some(Reply::fixed(250, "Hello"))
            }
            State::Ehlo => {
                self.state = State::Ehloed;
                let mut lines = vec![format!(
                    "{} Hello {}",
                    self.config.domain,
                    self.helo_domain.as_ref().unwrap()
                )];
                lines.push("8BITMIME".to_string());
                if self.config.starttls && !self.tls_active {
                    lines.push("STARTTLS".to_string());
                }
                if self.config.auth_plain && self.tls_active {
                    lines.push("AUTH PLAIN".to_string());
                }
                if let Some(size) = self.config.size {
                    lines.push(format!("SIZE {}", size));
                }
                Some(Reply::multi(250, lines))
            }
            State::AuthRequested => {
                self.state = State::Ehloed;
                self.authenticated = true;
                Some(Reply::fixed(235, "Authentication successful"))
            }
            State::StartTls => {
                self.state = State::UpgradeTls;
                Some(Reply::fixed(220, "Ready to start TLS"))
            }
            State::Mail => {
                let Some(Cmd::Mail { reverse_path, .. }) = self.last_command.take() else {
                    panic!("No MAIL command in Mail state");
                };
                self.reverse_path = Some(reverse_path);
                self.state = State::Rcpt;
                Some(Reply::fixed(250, "OK"))
            }
            State::Rcpt => {
                let Some(Cmd::Rcpt { forward_path }) = self.last_command.take() else {
                    panic!("No RCPT command in Rcpt state");
                };
                self.recipients.push(forward_path);
                Some(Reply::fixed(250, "OK"))
            }
            State::RejectedRcpt => {
                self.state = State::Rcpt; // stay in Rcpt state to allow more RCPT commands
                Some(Reply::fixed(550, "5.1.1: Rejected recipient"))
            }
            State::Data => {
                self.state = State::ReceivingData;
                Some(Reply::fixed(
                    354,
                    "Start mail input; end with <CRLF>.<CRLF>",
                ))
            }
            State::DataReceived => {
                self.state = if self.tls_active || self.authenticated {
                    State::Ehloed
                } else {
                    State::Heloed
                };
                Some(Reply::fixed(250, "OK: Message accepted for delivery"))
            }
            State::Quit => {
                self.state = State::Close;
                Some(Reply::fixed(221, "Bye"))
            }
            State::BadSequence => {
                self.state = self.last_state.take().unwrap_or(State::Greeted);
                Some(Reply::fixed(503, "Bad sequence of commands"))
            }
            State::SyntaxError => {
                self.state = self.last_state.take().unwrap_or(State::Greeted);
                Some(Reply::fixed(500, "Syntax error, command unrecognized"))
            }
            _ => None,
        }
    }

    pub fn needs_read(&self) -> bool {
        self.state.needs_read()
    }

    pub fn handle_input(&mut self, packet: &[u8]) -> () {
        let cmd = match self.state.parse_command(packet) {
            Some(Ok(cmd)) => cmd,
            Some(Err(_)) => {
                self.last_state = Some(self.state.clone());
                self.state = State::SyntaxError;
                return;
            }
            None => return,
        };

        match (&self.state, cmd) {
            (State::Greeted, Cmd::Helo { domain }) => {
                self.state = State::Helo;
                self.helo_domain = Some(domain);
            }
            (State::Greeted, Cmd::Ehlo { domain }) => {
                self.state = State::Ehlo;
                self.helo_domain = Some(domain);
            }
            (State::Ehloed, Cmd::StartTls) if self.config.starttls && !self.tls_active => {
                self.state = State::StartTls;
            }
            (State::Ehloed, cmd @ Cmd::AuthPlain { .. })
                if self.config.starttls && self.tls_active =>
            {
                self.state = State::AuthRequested;
                self.last_command = Some(cmd);
            }
            (State::Heloed | State::Ehloed, cmd @ Cmd::Mail { .. })
                if self.config.auth_plain && self.authenticated =>
            {
                self.state = State::Mail;
                self.last_command = Some(cmd);
            }
            (State::Mail, cmd @ Cmd::Rcpt { .. }) => {
                self.state = State::Rcpt;
                self.last_command = Some(cmd);
            }
            (State::Rcpt, cmd @ Cmd::Rcpt { .. }) => {
                self.last_command = Some(cmd);
            }
            (State::Rcpt, Cmd::Data) => {
                self.last_command = None;
                self.state = State::Data;
            }
            (State::ReceivingData, Cmd::EndOfData) => {
                self.state = State::DataReceived;
                self.reverse_path = None;
                self.recipients.clear();
            }
            (_, Cmd::Quit) => {
                self.state = State::Quit;
            }
            (state, cmd) => {
                log::debug!("Bad sequence: session={:?}, cmd={:?}", &self, &cmd);
                self.last_state = Some(state.clone());
                self.state = State::BadSequence
            }
        }
    }
}
