//! Measures the time with the built-in public servers, then queries each one.
//!
//! Run with: `cargo run --example measure`

use ntp_rs::{Client, Config, servers};

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let client = Client::new(Config::default());
    match client.measure_well_known().await {
        Ok(time) => {
            println!(
                "Offset {} (± {:?}, jitter {:?}), {} servers agree",
                time.offset,
                time.root_distance,
                time.jitter,
                time.sources.len()
            );
            for source in &time.sources {
                println!(
                    "  {:<32} offset {} delay {:?} stratum {}",
                    source.server, source.offset, source.delay, source.stratum
                );
            }
        }
        Err(err) => eprintln!("Measurement failed: {err}"),
    }
    for server in servers::nts().iter().chain(&servers::ntp()) {
        match client.query(server).await {
            Ok(sample) => println!("{server}: {} delay {:?}", sample.offset, sample.delay),
            Err(err) => println!("{server}: {err}"),
        }
    }
}
