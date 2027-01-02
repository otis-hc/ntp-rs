//! A cap on the connections per client, so that one cannot hold every slot.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Arc, Mutex, PoisonError};

/// Connections at once from an IPv4 address or an IPv6 /48, the most one site usually gets.
const MAX_PER_CLIENT: usize = 16;

/// The number of connections open from each client; clients with none are not listed.
#[derive(Debug, Default)]
pub(super) struct Clients(Mutex<HashMap<IpAddr, usize>>);

/// A connection that counts until dropped.
pub(super) struct Admission {
    clients: Arc<Clients>,
    client: IpAddr,
}

impl Clients {
    /// Counts a connection from `addr`, unless its client has too many.
    pub(super) fn admit(self: &Arc<Self>, addr: IpAddr) -> Option<Admission> {
        let client = client(addr);
        let mut open = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let count = open.entry(client).or_default();
        if *count >= MAX_PER_CLIENT {
            return None;
        }
        *count = count.saturating_add(1);
        drop(open);
        Some(Admission {
            clients: Arc::clone(self),
            client,
        })
    }
}

impl Drop for Admission {
    fn drop(&mut self) {
        let mut open = self
            .clients
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = open.get_mut(&self.client) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                open.remove(&self.client);
            }
        }
    }
}

fn client(addr: IpAddr) -> IpAddr {
    match addr.to_canonical() {
        IpAddr::V6(v6) => Ipv6Addr::from_bits(v6.to_bits() & (u128::MAX << 80)).into(),
        v4 @ IpAddr::V4(_) => v4,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::sync::Arc;

    use super::{Clients, MAX_PER_CLIENT};

    #[test]
    fn caps_each_client_alone() {
        let clients = Arc::new(Clients::default());
        let site = rand::random::<u128>() & (u128::MAX << 80) | 1 << 125;
        let in_site = || IpAddr::from(Ipv6Addr::from_bits(site | (rand::random::<u128>() >> 48)));
        let mut admitted: Vec<_> = (0..MAX_PER_CLIENT)
            .map(|_| clients.admit(in_site()).unwrap())
            .collect();
        assert!(clients.admit(in_site()).is_none(), "{site:x}");

        let v4 = Ipv4Addr::from(rand::random::<[u8; 4]>());
        let other = clients.admit(v4.into()).unwrap();
        let mapped = clients.admit(v4.to_ipv6_mapped().into()).unwrap();
        assert_eq!(clients.0.lock().unwrap().len(), 2);

        admitted.pop();
        admitted.push(clients.admit(in_site()).unwrap());
        drop((admitted, other, mapped));
        assert!(clients.0.lock().unwrap().is_empty());
    }
}
