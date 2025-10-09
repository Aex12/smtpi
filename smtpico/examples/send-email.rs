use std::sync::Arc;

use lettre::message::Mailbox;
use lettre::message::header::ContentType;
use lettre::transport::smtp::authentication::Credentials;
use lettre::transport::smtp::client::{Tls, TlsParameters};
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use tokio::sync::Semaphore;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    env_logger::init();

    let email = Message::builder()
        .from(Mailbox::new(
            Some("NoBody".to_owned()),
            "nobody@domain.tld".parse().unwrap(),
        ))
        .reply_to(Mailbox::new(
            Some("Yuin".to_owned()),
            "yuin@domain.tld".parse().unwrap(),
        ))
        .to(Mailbox::new(
            Some("Hei".to_owned()),
            "hei@domain.tld".parse().unwrap(),
        ))
        .to(Mailbox::new(
            Some("Hei22".to_owned()),
            "hei22@domain.tld".parse().unwrap(),
        ))
        .subject("Happy new year")
        .header(ContentType::TEXT_PLAIN)
        .body(String::from("Be happy!"))
        .unwrap();

    let tls_params = TlsParameters::builder("127.0.0.1".into())
        .dangerous_accept_invalid_hostnames(true)
        .dangerous_accept_invalid_certs(true)
        .build()?;

    let credentials = Credentials::new("username".into(), "password".into());

    // Open a remote connection to gmail
    let mailer: AsyncSmtpTransport<Tokio1Executor> =
        AsyncSmtpTransport::<Tokio1Executor>::starttls_relay("127.0.0.1")?
            .tls(Tls::Required(tls_params))
            .credentials(credentials)
            .build();

    let mut handles = vec![];

    let start = std::time::Instant::now();

    let emails_to_send = 50000;
    let concurrency_limit = 100;

    let semaphore = Arc::new(Semaphore::new(concurrency_limit));
    println!("Sending {emails_to_send} emails with {concurrency_limit} concurrency limit...");

    for _ in 0..emails_to_send {
        let email = email.clone();
        let mailer = mailer.clone();
        let semaphore = semaphore.clone();
        let handle = tokio::spawn(async move {
            let _permit = semaphore.acquire().await;
            match mailer.send(email).await {
                Ok(_) => (),
                Err(e) => panic!("Could not send email: {e:?}"),
            }
        });
        handles.push(handle);
    }

    for handle in handles {
        let _ = handle.await;
    }

    let duration = start.elapsed();
    println!("Sent {} emails in: {:?}", emails_to_send, duration);
    println!(
        "Avg: {:.2} emails/sec",
        emails_to_send as f64 / duration.as_secs_f64()
    );

    mailer.shutdown().await;

    Ok(())
}
