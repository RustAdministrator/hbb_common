//! Bytes a connection has sent and received, for traffic statistics.
//!
//! The counts are taken where the bytes leave and enter the socket, so they include what the
//! connection adds to the payload (framing, encryption, the transport's own headers where they
//! are known). Each counter is cumulative for one connection: a caller that wants a rate or a
//! running total subtracts its previous reading.

use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};

/// Bytes of one connection since it started.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TrafficTotals {
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    /// Packets, where the transport counts them (QUIC: UDP datagrams).
    pub tx_packets: Option<u64>,
    pub rx_packets: Option<u64>,
}

impl TrafficTotals {
    /// What was added since `previous`, a reading of the same connection. A counter that went
    /// down belongs to a new connection: its whole value is new.
    pub fn since(&self, previous: &TrafficTotals) -> TrafficTotals {
        fn delta(now: u64, before: u64) -> u64 {
            if now >= before {
                now - before
            } else {
                now
            }
        }
        fn delta_packets(now: Option<u64>, before: Option<u64>) -> Option<u64> {
            now.map(|now| delta(now, before.unwrap_or(0)))
        }
        TrafficTotals {
            tx_bytes: delta(self.tx_bytes, previous.tx_bytes),
            rx_bytes: delta(self.rx_bytes, previous.rx_bytes),
            tx_packets: delta_packets(self.tx_packets, previous.tx_packets),
            rx_packets: delta_packets(self.rx_packets, previous.rx_packets),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.tx_bytes == 0 && self.rx_bytes == 0
    }
}

#[derive(Debug, Default)]
struct Counters {
    tx: AtomicU64,
    rx: AtomicU64,
}

/// Shared byte counters of one connection. Clones count into the same totals, so the halves
/// of a split stream keep one count.
#[derive(Clone, Debug, Default)]
pub struct TrafficCounters(Arc<Counters>);

impl TrafficCounters {
    #[inline]
    pub fn add_tx(&self, bytes: usize) {
        self.0.tx.fetch_add(bytes as u64, Ordering::Relaxed);
    }

    #[inline]
    pub fn add_rx(&self, bytes: usize) {
        self.0.rx.fetch_add(bytes as u64, Ordering::Relaxed);
    }

    pub fn totals(&self) -> TrafficTotals {
        TrafficTotals {
            tx_bytes: self.0.tx.load(Ordering::Relaxed),
            rx_bytes: self.0.rx.load(Ordering::Relaxed),
            tx_packets: None,
            rx_packets: None,
        }
    }
}

/// The IP and UDP headers of one datagram, which a UDP socket does not report: IPv4 20 + UDP 8,
/// IPv6 40 + UDP 8. Options and tunnels are not known here.
pub const fn ip_udp_header_bytes(ipv6: bool) -> u64 {
    if ipv6 {
        48
    } else {
        28
    }
}

/// The header of a WebSocket frame that carries `payload` bytes, without the 4-byte mask a
/// client adds.
pub const fn websocket_frame_header_bytes(payload: usize) -> usize {
    if payload < 126 {
        2
    } else if payload <= u16::MAX as usize {
        4
    } else {
        10
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clones_count_into_one_total() {
        let counters = TrafficCounters::default();
        let reader = counters.clone();
        counters.add_tx(100);
        reader.add_rx(40);
        reader.add_rx(2);
        assert_eq!(
            counters.totals(),
            TrafficTotals {
                tx_bytes: 100,
                rx_bytes: 42,
                tx_packets: None,
                rx_packets: None,
            }
        );
    }

    #[test]
    fn the_difference_of_two_readings() {
        let before = TrafficTotals {
            tx_bytes: 1_000,
            rx_bytes: 5_000,
            tx_packets: Some(10),
            rx_packets: Some(40),
        };
        let now = TrafficTotals {
            tx_bytes: 1_500,
            rx_bytes: 9_000,
            tx_packets: Some(14),
            rx_packets: Some(70),
        };
        assert_eq!(
            now.since(&before),
            TrafficTotals {
                tx_bytes: 500,
                rx_bytes: 4_000,
                tx_packets: Some(4),
                rx_packets: Some(30),
            }
        );
        // A new connection starts again from zero: everything it has is new.
        let restarted = TrafficTotals {
            tx_bytes: 300,
            rx_bytes: 700,
            tx_packets: Some(2),
            rx_packets: Some(5),
        };
        assert_eq!(restarted.since(&now), restarted);
        assert!(TrafficTotals::default().is_empty());
    }

    #[test]
    fn header_sizes() {
        assert_eq!(ip_udp_header_bytes(false), 28);
        assert_eq!(ip_udp_header_bytes(true), 48);
        assert_eq!(websocket_frame_header_bytes(0), 2);
        assert_eq!(websocket_frame_header_bytes(125), 2);
        assert_eq!(websocket_frame_header_bytes(126), 4);
        assert_eq!(websocket_frame_header_bytes(65_535), 4);
        assert_eq!(websocket_frame_header_bytes(65_536), 10);
    }
}
