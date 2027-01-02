//! Serves the time it measures with the built-in public servers, without touching the
//! system clock.
//!
//! ```sh
//! cargo run --release --features server --example server -- 127.0.0.1:1123
//! # With NTS, the certificate chain and its key being PEM files:
//! cargo run --release --features server --example server -- \
//!     127.0.0.1:1123 127.0.0.1:4460 fullchain.pem privkey.pem
//! ```

use std::error::Error;
use std::net::SocketAddr;
use std::time::Duration;

use ntp_rs::{Client, Config, KeServer, Reference, Sources, SourcesConfig, TimeServer, servers};

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if !matches!(args.len(), 0 | 1 | 4) {
        return Err("usage: server [NTP_ADDR [KE_ADDR CHAIN_PEM KEY_PEM]]".into());
    }
    let listen: SocketAddr = args.first().map_or("127.0.0.1:1123", |arg| arg).parse()?;
    let socket = tokio::net::UdpSocket::bind(listen).await?;
    let addr = socket.local_addr()?;
    println!("Serving NTP on {addr}");
    let server = TimeServer::new(Reference::unsynchronized());

    let key_exchange = async {
        if let [_, ke_listen, chain, key] = args.as_slice() {
            let ke = KeServer::new(&server, &std::fs::read(chain)?, &std::fs::read(key)?)?;
            let ke = ke.ntp_port(addr.port().try_into()?);
            ke.listen(ke_listen.parse()?).await?;
        }
        Ok::<_, Box<dyn Error>>(())
    };
    let ntp = async {
        server.clone().serve(socket).await;
        Ok(())
    };
    tokio::try_join!(key_exchange, ntp, follow(server.clone()))?;
    Ok(())
}

/// Keeps the reference of `server` up to date.
async fn follow(server: TimeServer) -> Result<(), Box<dyn Error>> {
    let client = Client::new(Config::default());
    let mut sources = Sources::new(client, servers::nts(), SourcesConfig::default());
    loop {
        // If a measurement fails, the server goes on with the last one.
        match sources.measure().await {
            Ok(time) => {
                println!("Offset {} ± {:?}", time.offset, time.root_distance);
                server.set_reference(Reference::measured(&time));
            }
            Err(err) => eprintln!("Measurement failed: {err}"),
        }
        tokio::time::sleep(Duration::from_secs(64)).await;
    }
}
