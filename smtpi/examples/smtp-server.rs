use smtpi::{ServerConfig, get_tls_acceptor};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    env_logger::init();

    rustls::crypto::CryptoProvider::install_default(rustls::crypto::aws_lc_rs::default_provider())
        .expect("install crypto provider");

    let tls_acceptor = get_tls_acceptor("smtp.crt", "smtp.key")?;

    let server_config = ServerConfig::new()
        .with_domain("127.0.0.1")
        .with_tls(tls_acceptor)
        .with_auth_plain(true);

    let server = server_config.bind("127.0.0.1:587").await?;
    log::info!("SMTP server listening on {}", server.local_addr()?);

    loop {
        let (connection, addr) = match server.accept().await {
            Ok(v) => v,
            Err(e) => {
                log::error!("Accept error: {e:?}");
                continue;
            }
        };
        tokio::spawn(async move {
            log::debug!("Accepted connection from {addr}");
            match connection.handle().await {
                Ok(_) => log::debug!("Connection from {addr} closed"),
                Err(e) => log::error!("Connection from {addr} error: {e:?}"),
            }
        });
    }
}
