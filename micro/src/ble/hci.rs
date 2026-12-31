/// Whole HCI packets to and from the controller, each with its type first
/// (H4: 1 command, 2 ACL data, 4 event). Neither call waits.
pub trait Hci {
    /// False: no room now, try again later; nothing was sent.
    fn send(&mut self, packet: &[u8]) -> bool;
    /// The next packet's length, or None. One longer than `buf` is dropped and counted.
    fn receive(&mut self, buf: &mut [u8]) -> Option<usize>;
}
