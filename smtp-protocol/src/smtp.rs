use crate::reply;
use crate::{Reply, parser::ClientCmd};

#[derive(Debug, Clone, Copy)]
pub struct SmtpConfig {
    starttls: bool,
    auth_plain: bool,
    size: Option<usize>,
    domain: &'static str,
}

impl SmtpConfig {
    pub fn new() -> Self {
        Self {
            starttls: false,
            auth_plain: false,
            size: None,
            domain: "localhost",
        }
    }
    pub fn with_domain(mut self, domain: &'static str) -> Self {
        self.domain = domain;
        self
    }
    pub fn with_starttls(mut self, enabled: bool) -> Self {
        self.starttls = enabled;
        self
    }
    pub fn with_auth_plain(mut self, enabled: bool) -> Self {
        self.auth_plain = enabled;
        self
    }
    pub fn with_size(mut self, size: usize) -> Self {
        self.size = Some(size);
        self
    }
}

#[derive(Debug, Clone, Copy)]
struct Session {
    tls_active: bool,
    authenticated: bool,
}

impl Session {
    pub fn new() -> Self {
        Self {
            tls_active: false,
            authenticated: false,
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum State {
    NotGreeted,
    Greeted,
    Helo,
    TlsInProgress,
    Mail,
    Rcpt,
    Data,
    // AuthPlain,
    // Quit,
    Close,
}

#[derive(Debug)]
pub enum Effect {
    Reply(Reply),
    Validate(ClientCmd),
    Read,
    ReadData(&'static str),
    UpgradeToTls,
    CloseConnection,
}

#[derive(Debug)]
pub enum Cmd {
    Client(ClientCmd),
    Validated(ClientCmd),
    Next,
    DataEnd,
}

impl Cmd {
    pub fn parse_client_line(line: &[u8]) -> Result<Self, crate::parser::ParseError> {
        let cmd = crate::parser::parse(line)?;
        Ok(Cmd::Client(cmd))
    }
}

pub struct SmtpSession {
    config: SmtpConfig,
    state: State,
    session: Session,
}

impl SmtpSession {
    pub fn new(config: SmtpConfig) -> Self {
        Self {
            config,
            state: State::NotGreeted,
            session: Session::new(),
        }
    }

    pub fn execute(&mut self, command: Cmd) -> Effect {
        log::trace!(
            "Executing command: {:?} in state: {:?}",
            command,
            self.state
        );
        if let Cmd::Validated(ClientCmd::AuthPlain { .. }) = command {
            self.session.authenticated = true;
        }
        let (effect, next_state) = self.state.execute(command, &self.config, &self.session);
        log::trace!("Effect: {:?}, Next State: {:?}", effect, next_state);
        if let Effect::UpgradeToTls = effect {
            self.session.tls_active = true;
        }
        self.state = next_state;
        effect
    }

    pub fn next(&mut self) -> Effect {
        self.execute(Cmd::Next)
    }
}

impl State {
    pub fn execute(self, command: Cmd, config: &SmtpConfig, session: &Session) -> (Effect, State) {
        match command {
            Cmd::Client(ClientCmd::Quit) => return (Effect::Reply(reply::GOODBYE), State::Close),
            _ => (),
        }
        match self {
            State::NotGreeted => self.not_greeted(command, config, session),
            State::Greeted => self.greeted(command, config, session),
            State::Helo => self.helo(command, config, session),
            State::TlsInProgress => self.tls_in_progress(command, config, session),
            State::Close => self.close(command, config, session),
            State::Mail => self.mail(command, config, session),
            State::Rcpt => self.rcpt(command, config, session),
            Self::Data => self.data(command, config, session),
            //_ => (Effect::Reply(reply::BAD_SEQUENCE), self),
        }
    }

    fn not_greeted(self, command: Cmd, config: &SmtpConfig, _: &Session) -> (Effect, State) {
        match command {
            Cmd::Next => (
                Effect::Reply(Reply::single(220, format!("{} ESMTP", config.domain))),
                State::Greeted,
            ),
            _ => (Effect::Reply(reply::BAD_SEQUENCE), self),
        }
    }

    fn greeted(self, command: Cmd, config: &SmtpConfig, session: &Session) -> (Effect, State) {
        match command {
            Cmd::Next => (Effect::Read, self),
            Cmd::Client(cmd @ ClientCmd::Ehlo { .. }) => (Effect::Validate(cmd), self),
            Cmd::Client(cmd @ ClientCmd::Helo { .. }) => (Effect::Validate(cmd), self),
            Cmd::Validated(ClientCmd::Ehlo { domain }) => {
                let mut lines = vec![format!("Hello {}", domain)];
                lines.push("8BITMIME".to_string());
                if config.starttls && !session.tls_active {
                    lines.push("STARTTLS".to_string());
                }
                if config.auth_plain && session.tls_active && !session.authenticated {
                    lines.push("AUTH PLAIN".to_string());
                }
                if let Some(size) = config.size {
                    lines.push(format!("SIZE {}", size));
                }
                (Effect::Reply(Reply::multi(250, lines)), State::Helo)
            }
            Cmd::Validated(ClientCmd::Helo { domain }) => {
                let reply = Reply::single(250, format!("Hello {}", domain));
                (Effect::Reply(reply), State::Helo)
            }
            _ => (Effect::Reply(reply::BAD_SEQUENCE), self),
        }
    }

    fn helo(self, command: Cmd, config: &SmtpConfig, session: &Session) -> (Effect, State) {
        match command {
            Cmd::Next => (Effect::Read, self),
            Cmd::Client(ClientCmd::StartTls) => {
                if config.starttls && !session.tls_active {
                    (Effect::Reply(reply::START_TLS), State::TlsInProgress)
                } else {
                    (Effect::Reply(reply::BAD_SEQUENCE), self)
                }
            }
            Cmd::Client(cmd @ ClientCmd::AuthPlain { .. }) => {
                if config.auth_plain && session.tls_active {
                    (Effect::Validate(cmd), self)
                } else {
                    (Effect::Reply(reply::BAD_SEQUENCE), self)
                }
            }
            Cmd::Client(cmd @ ClientCmd::Mail { .. }) => {
                if session.authenticated {
                    (Effect::Validate(cmd), self)
                } else {
                    (Effect::Reply(reply::AUTH_REQUIRED), self)
                }
            }
            Cmd::Validated(ClientCmd::AuthPlain { .. }) => {
                (Effect::Reply(reply::AUTH_SUCCESS), self)
            }
            Cmd::Validated(ClientCmd::Mail { .. }) => (Effect::Reply(reply::OK), State::Mail),
            _ => (Effect::Reply(reply::BAD_SEQUENCE), self),
        }
    }

    fn tls_in_progress(self, command: Cmd, _: &SmtpConfig, _: &Session) -> (Effect, State) {
        match command {
            Cmd::Next => (Effect::UpgradeToTls, State::Greeted),
            _ => (Effect::Reply(reply::BAD_SEQUENCE), State::Helo),
        }
    }

    fn mail(self, command: Cmd, _: &SmtpConfig, _: &Session) -> (Effect, State) {
        match command {
            Cmd::Next => (Effect::Read, State::Rcpt),
            _ => (Effect::Reply(reply::BAD_SEQUENCE), self),
        }
    }

    fn rcpt(self, command: Cmd, _: &SmtpConfig, _: &Session) -> (Effect, State) {
        match command {
            Cmd::Next => (Effect::Read, self),
            Cmd::Client(cmd @ ClientCmd::Rcpt { .. }) => (Effect::Validate(cmd), self),
            Cmd::Validated(ClientCmd::Rcpt { .. }) => (Effect::Reply(reply::OK), self),
            Cmd::Client(ClientCmd::Data) => (Effect::Validate(ClientCmd::Data), self),
            Cmd::Validated(ClientCmd::Data) => (Effect::Reply(reply::START_DATA), State::Data),
            _ => (Effect::Reply(reply::BAD_SEQUENCE), self),
        }
    }

    fn data(self, command: Cmd, _: &SmtpConfig, _: &Session) -> (Effect, State) {
        match command {
            Cmd::Next => (Effect::ReadData("\r\n.\r\n"), self),
            Cmd::DataEnd => (Effect::Reply(reply::OK), State::Helo),
            _ => (Effect::Reply(reply::BAD_SEQUENCE), self),
        }
    }

    fn close(self, command: Cmd, _: &SmtpConfig, _: &Session) -> (Effect, State) {
        match command {
            Cmd::Next => (Effect::CloseConnection, self),
            _ => (Effect::Reply(reply::BAD_SEQUENCE), self),
        }
    }
}
