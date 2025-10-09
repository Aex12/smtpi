use std::{net::SocketAddr, sync::Arc};

use rustls::{
    ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufStream},
    net::{TcpListener, TcpStream},
};
use tokio_rustls::TlsAcceptor;

use smtpico::{Action, SmtpConfig, SmtpSession};

/// Create a TlsAcceptor from the given certificate and private key files
pub fn get_tls_acceptor(
    cert_path: &str,
    key_path: &str,
) -> Result<TlsAcceptor, Box<dyn std::error::Error>> {
    let certs = CertificateDer::pem_file_iter(cert_path)?.collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_file(key_path)?;
    let config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    let acceptor = TlsAcceptor::from(Arc::new(config));
    Ok(acceptor)
}

enum HandleConnectionResult {
    TlsUpgrade { session: SmtpSession },
    Close,
}

async fn handle_connection_stream<S: AsyncWrite + AsyncRead + Unpin>(
    stream: &mut BufStream<S>,
    mut session: SmtpSession,
) -> HandleConnectionResult {
    let mut line: Vec<u8> = Vec::with_capacity(40);
    loop {
        if let Some(action) = session.poll_action() {
            match action {
                Action::UpgradeTls => {
                    return HandleConnectionResult::TlsUpgrade { session };
                }
                Action::Close => {
                    return HandleConnectionResult::Close;
                }
                _ => {}
            }
        }

        if let Some(reply) = session.poll_reply() {
            let reply = reply.to_bytes();
            log::debug!("S: {}", String::from_utf8_lossy(&reply));
            if let Err(e) = stream.write_all(&reply).await {
                log::error!("Write error: {e:?}");
                return HandleConnectionResult::Close;
            }
            if let Err(e) = stream.flush().await {
                log::error!("Flush error: {e:?}");
                return HandleConnectionResult::Close;
            }
        }

        if session.needs_read() {
            let bytes_read = match stream.read_until(b'\n', &mut line).await {
                Ok(0) => {
                    log::error!("Connection closed by peer state={:?}", session.get_state());
                    return HandleConnectionResult::Close;
                }
                Ok(n) => n,
                Err(e) => {
                    log::error!("Read error: {e:?}");
                    return HandleConnectionResult::Close;
                }
            };

            log::debug!("C: {:?}", String::from_utf8_lossy(&line[..bytes_read]));
            session.handle_input(&line[..bytes_read]);
            line.clear();
        }
    }
}

async fn handle_connection(
    (connection, _addr): (TcpStream, SocketAddr),
    config: SmtpConfig,
    tls_acceptor: TlsAcceptor,
) -> () {
    let session = SmtpSession::new(config);
    let mut stream = BufStream::new(connection);
    let result = handle_connection_stream(&mut stream, session).await;

    match result {
        HandleConnectionResult::TlsUpgrade { session } => {
            let tls_stream = tls_acceptor.accept(stream.into_inner()).await.unwrap();
            let mut stream = BufStream::new(tls_stream);
            let _ = handle_connection_stream(&mut stream, session).await;
        }
        _ => (),
    }
}

const SMTP_CONFIG: SmtpConfig = SmtpConfig::new()
    .with_domain("127.0.0.1")
    .with_starttls(true)
    .with_auth_plain(true);

#[tokio::main]
async fn main() -> () {
    env_logger::init();

    rustls::crypto::CryptoProvider::install_default(rustls::crypto::aws_lc_rs::default_provider())
        .expect("install crypto provider");

    let tls_acceptor = get_tls_acceptor("smtp.crt", "smtp.key").unwrap();

    let listener = TcpListener::bind("127.0.0.1:587").await.unwrap();
    log::info!(
        "SMTP server listening on {}",
        listener.local_addr().unwrap()
    );

    loop {
        let (connection, addr) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                log::error!("Accept error: {e:?}");
                continue;
            }
        };
        let tls_acceptor = tls_acceptor.clone();
        tokio::spawn(async move {
            let _ = handle_connection((connection, addr), SMTP_CONFIG, tls_acceptor).await;
        });
    }
}
