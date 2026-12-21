use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tracing::{debug, trace};

use crate::crypto::random_range_u64;

/// Handles unauthenticated, replayed, or malformed TCP connections.
/// If `fallback_addr` is configured, replays the verbatim buffered bytes to the
/// decoy server and splices both directions transparently.
/// Otherwise (or if decoy is unreachable), drains a bounded random number of
/// bytes and holds the socket briefly before closing to frustrate active probes.
pub async fn handle_probe_fallback(
    mut client: TcpStream,
    buffered: Vec<u8>,
    fallback_addr: Option<String>,
    sem: Arc<Semaphore>,
) {
    let Ok(_permit) = sem.try_acquire_owned() else {
        debug!("probe fallback semaphore saturated; dropping connection");
        return;
    };

    if let Some(addr) = fallback_addr {
        match tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(&addr)).await {
            Ok(Ok(mut decoy)) => {
                let _ = decoy.set_nodelay(true);
                if !buffered.is_empty() && decoy.write_all(&buffered).await.is_err() {
                    return;
                }
                let _ = tokio::time::timeout(
                    Duration::from_secs(60),
                    tokio::io::copy_bidirectional(&mut client, &mut decoy),
                )
                .await;
                return;
            }
            Ok(Err(e)) => trace!("decoy connect to {addr} failed: {e}"),
            Err(_) => trace!("decoy connect to {addr} timed out"),
        }
    }

    silent_drain_tarpit(&mut client).await;
}

async fn silent_drain_tarpit(client: &mut TcpStream) {
    let drain_budget = random_range_u64(1024, 16384).unwrap_or(4096) as usize;
    let hold_ms = random_range_u64(2000, 10000).unwrap_or(4000);
    let mut drained = 0usize;
    let mut buf = [0u8; 1024];

    let _ = tokio::time::timeout(Duration::from_millis(hold_ms), async {
        while drained < drain_budget {
            match client.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => drained += n,
            }
        }
        let sleep_rem = random_range_u64(500, 2500).unwrap_or(1000);
        tokio::time::sleep(Duration::from_millis(sleep_rem)).await;
    })
    .await;
}
