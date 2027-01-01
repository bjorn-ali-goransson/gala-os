//! Which card an IPv4 packet leaves by, and the metrics that decide it
//! (ARCHITECTURE "The stack", "Routes"). Pure: the stack hands in what
//! each card is now (`Candidate`) and gets back the one to send on.
//!
//! The rule is Windows' as Microsoft documents it: every route is a
//! destination prefix on an interface; the route whose prefix matches
//! the destination longest wins (a card's own subnet, /N, over a default
//! route, /0); among equally long matches, the lowest metric, which is
//! the interface's metric plus the route's (MIB_IPFORWARD_ROW2's Metric:
//! "the actual route metric used to compute the route preference is the
//! summation of interface metric ... and the route metric offset"). The
//! interface metric is automatic, from the link speed (KB 299540, "The
//! Automatic Metric feature for IPv4 routes", Windows 10's table for
//! interfaces that are not wireless: `interface_metric`); a DHCP or
//! static default gateway's own metric is 0 (automatic), so a default
//! route's metric is its interface's. Equal metrics: the lower interface
//! index (gala's choice; Microsoft documents none). Only a card with its
//! link up and an address has routes: Windows removes a disconnected
//! interface's.

/// A card's link speed in bits per second as gala reports it (MIB_IF_ROW2
/// TransmitLinkSpeed, IP_ADAPTER_ADDRESSES' link speeds) and computes its
/// metric from: nominal, not read from the device yet (virtio-net's
/// VIRTIO_NET_F_SPEED_DUPLEX, a CDC adapter's ConnectionSpeedChange).
pub const VIRTIO_SPEED: u64 = 1_000_000_000;
/// A USB Ethernet adapter's: a USB 2.0 Fast Ethernet adapter's 100 Mb/s.
pub const USB_SPEED: u64 = 100_000_000;
/// A TUN interface's: the 10 Mbit/s Linux reports for one.
pub const TUN_SPEED: u64 = 10_000_000;
/// The loopback interface's (what Windows reports for it).
pub const LOOPBACK_SPEED: u64 = 1_073_741_824;
/// The loopback interface's metric (Windows': 75).
pub const LOOPBACK_METRIC: u32 = 75;

/// The automatic metric of a gateway (a default route's own metric,
/// added to its interface's).
pub const GATEWAY_METRIC: u32 = 0;

/// Windows 10's automatic interface metric for a link of `speed` bits
/// per second on an interface that is not wireless (KB 299540).
pub fn interface_metric(speed: u64) -> u32 {
    const K: u64 = 1_000;
    const M: u64 = 1_000_000;
    const G: u64 = 1_000_000_000;
    match speed {
        s if s >= 100 * G => 5,
        s if s >= 40 * G => 10,
        s if s >= 10 * G => 15,
        s if s >= 2 * G => 20,
        s if s >= 200 * M => 25,
        s if s >= 80 * M => 35,
        s if s >= 20 * M => 45,
        s if s >= 4 * M => 55,
        s if s >= 500 * K => 65,
        _ => 75,
    }
}

/// A card as the route choice sees it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Candidate {
    /// Its interface index (the tie-break).
    pub index: u32,
    /// Its link is up.
    pub up: bool,
    /// Its IPv4 address and prefix length (None: none yet).
    pub address: Option<[u8; 4]>,
    pub prefix: u8,
    /// Its default gateway (None: none).
    pub gateway: Option<[u8; 4]>,
    /// Its interface metric.
    pub metric: u32,
}

/// Whether `a` and `b` are in the same /`prefix`.
fn same_net(a: [u8; 4], b: [u8; 4], prefix: u8) -> bool {
    let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - u32::from(prefix.min(32))) };
    u32::from_be_bytes(a) & mask == u32::from_be_bytes(b) & mask
}

/// The route to `dest` among `cards`: the position of the card to send
/// on and whether it goes through the card's gateway (false: on its
/// link), or None (no route: unreachable).
pub fn choose(cards: &[Candidate], dest: [u8; 4]) -> Option<(usize, bool)> {
    // (prefix length, metric, index) of the best so far: longer wins,
    // then lower metric, then lower index.
    let mut best: Option<(usize, bool, u8, u32, u32)> = None;
    let mut offer = |at: usize, via: bool, prefix: u8, metric: u32, index: u32| {
        let better = match best {
            None => true,
            Some((_, _, p, m, i)) => prefix > p || (prefix == p && (metric, index) < (m, i)),
        };
        if better {
            best = Some((at, via, prefix, metric, index));
        }
    };
    for (at, c) in cards.iter().enumerate() {
        let Some(address) = c.address.filter(|_| c.up) else { continue };
        if address == dest {
            // Its own address: the host route.
            offer(at, false, 32, c.metric, c.index);
        } else if same_net(address, dest, c.prefix) {
            offer(at, false, c.prefix, c.metric, c.index);
        }
        if c.gateway.is_some_and(|g| g != [0; 4]) {
            offer(at, true, 0, c.metric + GATEWAY_METRIC, c.index);
        }
    }
    best.map(|(at, via, ..)| (at, via))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn card(index: u32, address: [u8; 4], gateway: Option<[u8; 4]>, speed: u64) -> Candidate {
        Candidate {
            index,
            up: true,
            address: Some(address),
            prefix: 24,
            gateway,
            metric: interface_metric(speed),
        }
    }

    #[test]
    fn metrics_follow_windows_10s_table() {
        assert_eq!(interface_metric(VIRTIO_SPEED), 25);
        assert_eq!(interface_metric(USB_SPEED), 35);
        assert_eq!(interface_metric(100_000_000_000), 5);
        assert_eq!(interface_metric(40_000_000_000), 10);
        assert_eq!(interface_metric(10_000_000_000), 15);
        assert_eq!(interface_metric(2_000_000_000), 20);
        assert_eq!(interface_metric(1_999_999_999), 25);
        assert_eq!(interface_metric(200_000_000), 25);
        assert_eq!(interface_metric(199_999_999), 35);
        assert_eq!(interface_metric(80_000_000), 35);
        assert_eq!(interface_metric(20_000_000), 45);
        assert_eq!(interface_metric(4_000_000), 55);
        assert_eq!(interface_metric(500_000), 65);
        assert_eq!(interface_metric(499_999), 75);
        assert_eq!(interface_metric(0), 75);
    }

    /// A destination on a card's link goes out of that card, whatever the
    /// metrics; anything else out of the default route with the lowest
    /// metric.
    #[test]
    fn the_longest_prefix_then_the_lowest_metric() {
        let virtio = card(2, [10, 0, 3, 15], Some([10, 0, 3, 2]), VIRTIO_SPEED);
        let usb = card(3, [10, 0, 4, 15], Some([10, 0, 4, 2]), USB_SPEED);
        let cards = [virtio, usb];
        assert_eq!(choose(&cards, [10, 0, 4, 100]), Some((1, false)));
        assert_eq!(choose(&cards, [10, 0, 3, 100]), Some((0, false)));
        // Off both links: the faster card's default route (25 < 35).
        assert_eq!(choose(&cards, [8, 8, 8, 8]), Some((0, true)));
        // In the other order too.
        assert_eq!(choose(&[usb, virtio], [8, 8, 8, 8]), Some((1, true)));
        // Its own address: that card.
        assert_eq!(choose(&cards, [10, 0, 4, 15]), Some((1, false)));
    }

    #[test]
    fn equal_metrics_take_the_lower_index() {
        let a = card(4, [10, 0, 5, 15], Some([10, 0, 5, 2]), USB_SPEED);
        let b = card(3, [10, 0, 4, 15], Some([10, 0, 4, 2]), USB_SPEED);
        assert_eq!(choose(&[a, b], [1, 1, 1, 1]), Some((1, true)));
        assert_eq!(choose(&[b, a], [1, 1, 1, 1]), Some((0, true)));
    }

    /// A card whose link is down, or that has no address yet, has no
    /// routes; one without a gateway reaches only its link.
    #[test]
    fn a_card_down_or_without_an_address_routes_nothing() {
        let mut virtio = card(2, [10, 0, 3, 15], Some([10, 0, 3, 2]), VIRTIO_SPEED);
        let usb = card(3, [10, 0, 4, 15], Some([10, 0, 4, 2]), USB_SPEED);
        virtio.up = false;
        assert_eq!(choose(&[virtio, usb], [8, 8, 8, 8]), Some((1, true)));
        assert_eq!(choose(&[virtio, usb], [10, 0, 3, 100]), Some((1, true)));
        let none = Candidate { address: None, ..usb };
        assert_eq!(choose(&[virtio, none], [8, 8, 8, 8]), None);
        let linked = Candidate { gateway: None, ..usb };
        assert_eq!(choose(&[linked], [10, 0, 4, 9]), Some((0, false)));
        assert_eq!(choose(&[linked], [8, 8, 8, 8]), None);
        assert_eq!(choose(&[], [8, 8, 8, 8]), None);
    }
}
