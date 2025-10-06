use std::net::{IpAddr, SocketAddr};

use smtp_protocol::{Cmd, Effect, SmtpConfig, SmtpSession};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufStream},
    net::{TcpListener, TcpStream, ToSocketAddrs},
};
use tokio_rustls::{TlsAcceptor, server::TlsStream};

mod tls;

pub use tls::*;

#[derive(Clone)]
pub struct ServerConfig {
    smtp_config: SmtpConfig,
    tls_acceptor: Option<TlsAcceptor>,
}

impl ServerConfig {
    pub fn new() -> Self {
        Self {
            smtp_config: SmtpConfig::new(),
            tls_acceptor: None,
        }
    }

    pub fn with_domain(mut self, domain: &'static str) -> Self {
        self.smtp_config = self.smtp_config.with_domain(domain);
        self
    }

    pub fn with_tls(mut self, tls_acceptor: TlsAcceptor) -> Self {
        self.tls_acceptor = Some(tls_acceptor);
        self.smtp_config = self.smtp_config.with_starttls(true);
        self
    }

    pub fn with_auth_plain(mut self, enabled: bool) -> Self {
        self.smtp_config = self.smtp_config.with_auth_plain(enabled);
        self
    }

    pub async fn bind<A: ToSocketAddrs>(self, addr: A) -> tokio::io::Result<SmtpServer> {
        let listener = TcpListener::bind(addr).await?;
        Ok(SmtpServer::new(listener, self))
    }
}

pub struct SmtpServer {
    listener: TcpListener,
    config: ServerConfig,
}

impl SmtpServer {
    pub(crate) fn new(listener: TcpListener, config: ServerConfig) -> Self {
        Self { listener, config }
    }
    pub fn local_addr(&self) -> tokio::io::Result<SocketAddr> {
        self.listener.local_addr()
    }
    pub async fn accept(&self) -> tokio::io::Result<(SmtpConnection, SocketAddr)> {
        let (stream, addr) = self.listener.accept().await?;
        let config = self.config.clone();
        let connection = SmtpConnection::new(stream, config);
        Ok((connection, addr))
    }
}

pub struct SmtpConnection {
    stream: TcpStream,
    config: ServerConfig,
}

impl SmtpConnection {
    pub fn new(stream: TcpStream, config: ServerConfig) -> Self {
        Self { stream, config }
    }

    pub async fn handle(self) -> Result<usize, Box<dyn std::error::Error>> {
        let session = SmtpSession::new(self.config.smtp_config);
        let mut stream = BufStream::new(self.stream);
        let result = handle_connection(&self.config, &mut stream, session).await?;

        match result {
            ConnectionRes::TlsUpgrade(session) => {
                let tls_acceptor = self.config.tls_acceptor.as_ref().unwrap();
                let tls_stream = tls_acceptor.accept(stream.into_inner()).await?;
                let mut stream = BufStream::new(tls_stream);
                let result = handle_connection(&self.config, &mut stream, session).await?;
                match result {
                    ConnectionRes::Closed(bytes) => Ok(bytes),
                    ConnectionRes::TlsUpgrade(_) => unreachable!(),
                }
            }
            ConnectionRes::Closed(bytes) => Ok(bytes),
        }
    }
}

enum ConnectionRes {
    Closed(usize),
    TlsUpgrade(SmtpSession),
}

async fn handle_connection<S: AsyncWrite + AsyncRead + Unpin>(
    config: &ServerConfig,
    stream: &mut BufStream<S>,
    mut session: SmtpSession,
) -> Result<ConnectionRes, Box<dyn std::error::Error>> {
    let mut line = Vec::with_capacity(80);
    let mut next: Option<Effect> = None;
    loop {
        let effect: Effect = next.take().unwrap_or_else(|| session.next());

        match effect {
            Effect::Read => {
                let bytes_read = stream.read_until(b'\n', &mut line).await?;
                if bytes_read == 0 {
                    break;
                }
                log::debug!("C: {:?}", String::from_utf8_lossy(&line));
                let command = Cmd::parse_client_line(&line)?;
                next = Some(session.execute(command));
                line.clear();
            }
            Effect::ReadData(terminator) => {
                let mut data = Vec::new();
                loop {
                    let bytes_read = stream.read_until(b'\n', &mut line).await?;
                    if bytes_read == 0 {
                        break;
                    }
                    log::debug!("C: {:?}", String::from_utf8_lossy(&line));
                    data.extend_from_slice(&line);
                    if data.ends_with(terminator.as_bytes()) {
                        break;
                    }
                    line.clear();
                }
                let data_str = String::from_utf8_lossy(&data);
                next = Some(session.execute(Cmd::DataEnd));
                line.clear();
            }
            Effect::Reply(ref reply) => {
                let bytes = reply.to_bytes();
                log::debug!("S: {:?}", String::from_utf8_lossy(&bytes));
                stream.write_all(&bytes).await?;
                stream.flush().await?;
            }
            Effect::Validate(cmd) => {
                next = Some(session.execute(Cmd::Validated(cmd)));
            }
            Effect::UpgradeToTls => {
                if config.tls_acceptor.is_none() {
                    break;
                };
                stream.flush().await?;
                return Ok(ConnectionRes::TlsUpgrade(session));
            }
            Effect::CloseConnection => break,
        }
    }
    Ok(ConnectionRes::Closed(0))
}
