//! AllowedIPs radix trie, ported from
//! `third_party/amneziawg-go/device/allowedips.go`.
//!
//! Two independent tries (IPv4 and IPv6) map prefixes to peer values. Lookups
//! return the most-specific (longest-prefix) match. The peer value is generic
//! so this module is decoupled from the eventual `Peer` type.
//!
//! The Go implementation stores raw pointers and performs `unsafe.Pointer`
//! arithmetic while removing nodes. This port uses a safe arena instead:
//! nodes live in a `Vec<Option<Node<T>>>` addressed by index, with explicit
//! parent/child indices and a free list, reproducing the observable
//! path-compression behaviour of the Go `remove`.

use std::collections::HashMap;
use std::hash::Hash;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// An IP prefix: an address plus a CIDR length.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum IpPrefix {
    /// IPv4 address and prefix length (`0..=32`).
    V4(Ipv4Addr, u8),
    /// IPv6 address and prefix length (`0..=128`).
    V6(Ipv6Addr, u8),
}

impl IpPrefix {
    /// Builds a prefix from a std address and CIDR length.
    pub fn from_addr(addr: IpAddr, cidr: u8) -> Self {
        match addr {
            IpAddr::V4(a) => IpPrefix::V4(a, cidr),
            IpAddr::V6(a) => IpPrefix::V6(a, cidr),
        }
    }

    /// The prefix address.
    pub fn addr(&self) -> IpAddr {
        match *self {
            IpPrefix::V4(a, _) => IpAddr::V4(a),
            IpPrefix::V6(a, _) => IpAddr::V6(a),
        }
    }

    /// The prefix length in bits.
    pub fn cidr(&self) -> u8 {
        match *self {
            IpPrefix::V4(_, c) | IpPrefix::V6(_, c) => c,
        }
    }
}

impl From<(Ipv4Addr, u8)> for IpPrefix {
    fn from((addr, cidr): (Ipv4Addr, u8)) -> Self {
        IpPrefix::V4(addr, cidr)
    }
}

impl From<(Ipv6Addr, u8)> for IpPrefix {
    fn from((addr, cidr): (Ipv6Addr, u8)) -> Self {
        IpPrefix::V6(addr, cidr)
    }
}

impl From<(IpAddr, u8)> for IpPrefix {
    fn from((addr, cidr): (IpAddr, u8)) -> Self {
        IpPrefix::from_addr(addr, cidr)
    }
}

#[derive(Clone, Copy)]
enum Root {
    V4,
    V6,
}

/// Where a node hangs off its parent: either the trie root slot or a
/// numbered child slot of another node.
#[derive(Clone, Copy)]
enum Parent {
    Root,
    Node(usize, u8),
}

/// One radix-trie node. `bits` is right-padded with zeroes and always stores
/// the masked prefix; `bits_len` is 4 for IPv4 and 16 for IPv6.
#[derive(Clone)]
struct Node<T> {
    peer: Option<T>,
    child: [Option<usize>; 2],
    parent: Parent,
    cidr: u8,
    bits: [u8; 16],
    bits_len: u8,
    bit_at_byte: u8,
    bit_at_shift: u8,
}

impl<T> Node<T> {
    fn new(peer: Option<T>, parent: Parent, ip: &[u8], cidr: u8) -> Self {
        debug_assert!(usize::from(cidr) <= ip.len() * 8);
        let mut bits = [0u8; 16];
        bits[..ip.len()].copy_from_slice(ip);
        let mut node = Node {
            peer,
            child: [None, None],
            parent,
            cidr,
            bits,
            bits_len: ip.len() as u8,
            bit_at_byte: cidr / 8,
            bit_at_shift: 7 - (cidr % 8),
        };
        node.mask_self();
        node
    }

    /// Clears every bit at or after `cidr` (`(*trieEntry).maskSelf`).
    fn mask_self(&mut self) {
        let len = self.bits_len as usize;
        for (i, byte) in self.bits[..len].iter_mut().enumerate() {
            let bit_start = i * 8;
            let mask = if bit_start >= self.cidr as usize {
                0
            } else if bit_start + 8 <= self.cidr as usize {
                0xff
            } else {
                let rem = self.cidr as usize - bit_start;
                0xffu8 << (8 - rem)
            };
            *byte &= mask;
        }
    }
}

/// Returns the bit of `ip` addressed by `(bit_at_byte, bit_at_shift)`.
///
/// The Go version indexes the address slice directly; the bounds check here
/// only matters for the degenerate case where a full-length prefix is placed
/// under a shorter one that shares every one of its bits.
fn choose_bit(bit_at_byte: u8, bit_at_shift: u8, ip: &[u8]) -> u8 {
    if (bit_at_byte as usize) < ip.len() {
        (ip[bit_at_byte as usize] >> bit_at_shift) & 1
    } else {
        0
    }
}

fn prefix_parts(prefix: IpPrefix) -> (bool, [u8; 16], usize, u8) {
    match prefix {
        IpPrefix::V4(addr, cidr) => {
            let mut buf = [0u8; 16];
            buf[..4].copy_from_slice(&addr.octets());
            (false, buf, 4, cidr)
        }
        IpPrefix::V6(addr, cidr) => (true, addr.octets(), 16, cidr),
    }
}

fn prefix_from_bits(bits: &[u8], cidr: u8) -> IpPrefix {
    if bits.len() == 4 {
        IpPrefix::V4(Ipv4Addr::new(bits[0], bits[1], bits[2], bits[3]), cidr)
    } else {
        let mut buf = [0u8; 16];
        buf.copy_from_slice(bits);
        IpPrefix::V6(Ipv6Addr::from(buf), cidr)
    }
}

/// A set of IP prefixes associated with peers (`AllowedIPs`).
///
/// Peer ownership is tracked out-of-band in `peers` rather than by the node
/// itself, so `remove_by_peer` and `entries_for_peer` are proportional to the
/// peer's prefix count instead of the whole trie.
#[derive(Clone)]
pub struct AllowedIPs<T> {
    nodes: Vec<Option<Node<T>>>,
    free: Vec<usize>,
    ipv4: Option<usize>,
    ipv6: Option<usize>,
    peers: HashMap<T, Vec<usize>>,
    /// Bumped by every mutation that changes the contents, so a snapshot built
    /// from an older value is known to be stale without comparing the data.
    generation: u64,
}

impl<T: Clone + Eq + Hash> AllowedIPs<T> {
    /// Creates an empty table.
    pub fn new() -> Self {
        Self {
            nodes: Vec::new(),
            free: Vec::new(),
            ipv4: None,
            ipv6: None,
            peers: HashMap::new(),
            generation: 0,
        }
    }

    /// See the `generation` field.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Inserts `prefix` for `peer`, replacing any peer previously associated
    /// with the exact same prefix. Out-of-range prefix lengths (`> 32` for
    /// IPv4, `> 128` for IPv6) are ignored defensively.
    pub fn insert(&mut self, prefix: IpPrefix, peer: T) {
        let (is_v6, ip, len, cidr) = prefix_parts(prefix);
        if usize::from(cidr) > len * 8 {
            return;
        }
        let root = if is_v6 { Root::V6 } else { Root::V4 };
        self.insert_in(root, &ip[..len], cidr, peer);
        self.generation = self.generation.wrapping_add(1);
    }

    /// Returns the peer owning the most-specific prefix containing `ip`.
    pub fn lookup(&self, ip: IpAddr) -> Option<&T> {
        let (is_v6, buf, len) = match ip {
            IpAddr::V4(addr) => {
                let mut buf = [0u8; 16];
                buf[..4].copy_from_slice(&addr.octets());
                (false, buf, 4)
            }
            IpAddr::V6(addr) => (true, addr.octets(), 16),
        };
        let root = if is_v6 { Root::V6 } else { Root::V4 };
        self.lookup_in(self.root(root), &buf[..len])
    }

    /// Removes `prefix` only if it exists and is currently owned by `peer`.
    /// Out-of-range prefix lengths (`> 32` for IPv4, `> 128` for IPv6) are
    /// ignored defensively.
    pub fn remove(&mut self, prefix: IpPrefix, peer: &T) {
        let (is_v6, ip, len, cidr) = prefix_parts(prefix);
        if usize::from(cidr) > len * 8 {
            return;
        }
        let root = if is_v6 { Root::V6 } else { Root::V4 };
        let (node, exact) = self.node_placement(self.root(root), &ip[..len], cidr);
        if !exact {
            return;
        }
        let idx = match node {
            Some(idx) => idx,
            None => return,
        };
        let owned = self.nodes[idx]
            .as_ref()
            .unwrap()
            .peer
            .as_ref()
            .is_some_and(|stored| stored == peer);
        if owned {
            self.remove_node(root, idx);
            self.generation = self.generation.wrapping_add(1);
        }
    }

    /// Removes every prefix owned by `peer`.
    pub fn remove_by_peer(&mut self, peer: &T) {
        let list = match self.peer_node_list(peer) {
            Some(list) => list.to_vec(),
            None => return,
        };
        if !list.is_empty() {
            self.generation = self.generation.wrapping_add(1);
        }
        for idx in list {
            let is_v6 = match self.nodes.get(idx).and_then(Option::as_ref) {
                Some(node) => node.bits_len == 16,
                None => continue,
            };
            let root = if is_v6 { Root::V6 } else { Root::V4 };
            self.remove_node(root, idx);
        }
    }

    /// Visits every prefix owned by `peer` in insertion order. Stops early
    /// when `cb` returns `false`.
    pub fn entries_for_peer(&self, peer: &T, mut cb: impl FnMut(IpPrefix) -> bool) {
        let list = match self.peer_node_list(peer) {
            Some(list) => list.to_vec(),
            None => return,
        };
        for idx in list {
            if let Some(node) = self.nodes.get(idx).and_then(Option::as_ref) {
                let prefix = prefix_from_bits(&node.bits[..node.bits_len as usize], node.cidr);
                if !cb(prefix) {
                    return;
                }
            }
        }
    }

    /// Whether the table contains no prefixes at all.
    pub fn is_empty(&self) -> bool {
        self.ipv4.is_none() && self.ipv6.is_none()
    }

    fn root(&self, root: Root) -> Option<usize> {
        match root {
            Root::V4 => self.ipv4,
            Root::V6 => self.ipv6,
        }
    }

    fn set_root(&mut self, root: Root, node: Option<usize>) {
        match root {
            Root::V4 => self.ipv4 = node,
            Root::V6 => self.ipv6 = node,
        }
    }

    fn alloc(&mut self, node: Node<T>) -> usize {
        if let Some(idx) = self.free.pop() {
            debug_assert!(self.nodes[idx].is_none());
            self.nodes[idx] = Some(node);
            idx
        } else {
            self.nodes.push(Some(node));
            self.nodes.len() - 1
        }
    }

    fn free_node(&mut self, idx: usize) {
        if self.nodes[idx].take().is_some() {
            self.free.push(idx);
        }
    }

    fn peer_list_add(&mut self, peer: T, idx: usize) {
        self.peers.entry(peer).or_default().push(idx);
    }

    fn peer_list_remove(&mut self, peer: &T, idx: usize) {
        if let Some(nodes) = self.peers.get_mut(peer) {
            nodes.retain(|&node| node != idx);
            if nodes.is_empty() {
                self.peers.remove(peer);
            }
        }
    }

    fn peer_node_list(&self, peer: &T) -> Option<&[usize]> {
        self.peers.get(peer).map(Vec::as_slice)
    }

    /// Walks down from `node` while prefixes remain compatible with `ip`,
    /// returning the last matching node and whether it is an exact match
    /// (`(*trieEntry).nodePlacement`).
    fn node_placement(
        &self,
        mut node: Option<usize>,
        ip: &[u8],
        cidr: u8,
    ) -> (Option<usize>, bool) {
        let mut parent = None;
        while let Some(idx) = node {
            let current = self.nodes[idx].as_ref().unwrap();
            if current.cidr <= cidr
                && common_bits(&current.bits[..current.bits_len as usize], ip) >= current.cidr
            {
                parent = Some(idx);
                if current.cidr == cidr {
                    return (Some(idx), true);
                }
                let bit = choose_bit(current.bit_at_byte, current.bit_at_shift, ip);
                node = current.child[bit as usize];
            } else {
                break;
            }
        }
        (parent, false)
    }

    /// Walks the trie keeping the last seen peer (`(*trieEntry).lookup`).
    fn lookup_in(&self, root: Option<usize>, ip: &[u8]) -> Option<&T> {
        let mut found = None;
        let size = ip.len() as u8;
        let mut node = root;
        while let Some(idx) = node {
            let current = self.nodes[idx].as_ref().unwrap();
            if common_bits(&current.bits[..current.bits_len as usize], ip) < current.cidr {
                break;
            }
            if current.peer.is_some() {
                found = current.peer.as_ref();
            }
            if current.bit_at_byte == size {
                break;
            }
            let bit = choose_bit(current.bit_at_byte, current.bit_at_shift, ip);
            node = current.child[bit as usize];
        }
        found
    }

    /// Port of `(*trieEntry).insert`, using indices instead of a doubly
    /// indirected parent pointer.
    fn insert_in(&mut self, root: Root, ip: &[u8], cidr_in: u8, peer: T) {
        let root_idx = self.root(root);
        if root_idx.is_none() {
            let node = Node::new(Some(peer.clone()), Parent::Root, ip, cidr_in);
            let idx = self.alloc(node);
            self.peer_list_add(peer, idx);
            self.set_root(root, Some(idx));
            return;
        }

        let (node_opt, exact) = self.node_placement(root_idx, ip, cidr_in);
        if exact {
            let idx = node_opt.unwrap();
            let old_peer = self.nodes[idx].as_ref().unwrap().peer.clone();
            if let Some(old_peer) = old_peer {
                self.peer_list_remove(&old_peer, idx);
            }
            self.nodes[idx].as_mut().unwrap().peer = Some(peer.clone());
            self.peer_list_add(peer, idx);
            return;
        }

        let new_idx = self.alloc(Node::new(Some(peer.clone()), Parent::Root, ip, cidr_in));
        self.peer_list_add(peer, new_idx);

        // If a compatible child already exists, the new node joins above it;
        // otherwise it simply becomes the missing child of `node`.
        let down_idx = match node_opt {
            Some(parent_idx) => {
                let bit = {
                    let parent = self.nodes[parent_idx].as_ref().unwrap();
                    choose_bit(parent.bit_at_byte, parent.bit_at_shift, ip)
                };
                match self.nodes[parent_idx].as_ref().unwrap().child[bit as usize] {
                    None => {
                        self.nodes[new_idx].as_mut().unwrap().parent =
                            Parent::Node(parent_idx, bit);
                        self.nodes[parent_idx].as_mut().unwrap().child[bit as usize] =
                            Some(new_idx);
                        return;
                    }
                    Some(down) => down,
                }
            }
            None => root_idx.unwrap(),
        };

        let (down_bits, down_len) = {
            let down = self.nodes[down_idx].as_ref().unwrap();
            (down.bits, down.bits_len as usize)
        };
        let common = common_bits(&down_bits[..down_len], ip);
        let cidr = if common < cidr_in { common } else { cidr_in };

        let (new_cidr, new_bit_at_byte, new_bit_at_shift, new_bits, new_len) = {
            let new_node = self.nodes[new_idx].as_ref().unwrap();
            (
                new_node.cidr,
                new_node.bit_at_byte,
                new_node.bit_at_shift,
                new_node.bits,
                new_node.bits_len as usize,
            )
        };

        if new_cidr == cidr {
            let bit = choose_bit(new_bit_at_byte, new_bit_at_shift, &down_bits[..down_len]);
            self.nodes[down_idx].as_mut().unwrap().parent = Parent::Node(new_idx, bit);
            self.nodes[new_idx].as_mut().unwrap().child[bit as usize] = Some(down_idx);
            if let Some(parent_idx) = node_opt {
                let parent_bit = {
                    let parent = self.nodes[parent_idx].as_ref().unwrap();
                    choose_bit(
                        parent.bit_at_byte,
                        parent.bit_at_shift,
                        &new_bits[..new_len],
                    )
                };
                self.nodes[new_idx].as_mut().unwrap().parent = Parent::Node(parent_idx, parent_bit);
                self.nodes[parent_idx].as_mut().unwrap().child[parent_bit as usize] = Some(new_idx);
            } else {
                self.nodes[new_idx].as_mut().unwrap().parent = Parent::Root;
                self.set_root(root, Some(new_idx));
            }
            return;
        }

        // `down` and the new node diverge below the new node's prefix: hang
        // both off a fresh peer-less intermediate node.
        let intermediate = Node::new(None, Parent::Root, &new_bits[..new_len], cidr);
        let (inter_byte, inter_shift) = (intermediate.bit_at_byte, intermediate.bit_at_shift);
        let inter_idx = self.alloc(intermediate);

        let bit = choose_bit(inter_byte, inter_shift, &down_bits[..down_len]);
        self.nodes[down_idx].as_mut().unwrap().parent = Parent::Node(inter_idx, bit);
        self.nodes[inter_idx].as_mut().unwrap().child[bit as usize] = Some(down_idx);

        let bit = choose_bit(inter_byte, inter_shift, &new_bits[..new_len]);
        self.nodes[new_idx].as_mut().unwrap().parent = Parent::Node(inter_idx, bit);
        self.nodes[inter_idx].as_mut().unwrap().child[bit as usize] = Some(new_idx);

        if let Some(parent_idx) = node_opt {
            let parent_bit = {
                let parent = self.nodes[parent_idx].as_ref().unwrap();
                choose_bit(
                    parent.bit_at_byte,
                    parent.bit_at_shift,
                    &new_bits[..new_len],
                )
            };
            self.nodes[inter_idx].as_mut().unwrap().parent = Parent::Node(parent_idx, parent_bit);
            self.nodes[parent_idx].as_mut().unwrap().child[parent_bit as usize] = Some(inter_idx);
        } else {
            self.nodes[inter_idx].as_mut().unwrap().parent = Parent::Root;
            self.set_root(root, Some(inter_idx));
        }
    }

    /// Port of `(*trieEntry).remove`, including the second splice of a
    /// peer-less parent with a single child.
    fn remove_node(&mut self, root: Root, idx: usize) {
        if let Some(peer) = self.nodes[idx].as_ref().unwrap().peer.clone() {
            self.peer_list_remove(&peer, idx);
        }

        let node = self.nodes[idx].as_mut().unwrap();
        node.peer = None;
        let child0 = node.child[0];
        let child1 = node.child[1];
        if child0.is_some() && child1.is_some() {
            return;
        }
        let bit: u8 = if child0.is_none() { 1 } else { 0 };
        let child = if bit == 0 { child0 } else { child1 };
        let parent = node.parent;

        if let Some(child_idx) = child {
            self.nodes[child_idx].as_mut().unwrap().parent = parent;
        }
        match parent {
            Parent::Root => self.set_root(root, child),
            Parent::Node(parent_idx, parent_bit) => {
                self.nodes[parent_idx].as_mut().unwrap().child[parent_bit as usize] = child;
            }
        }

        if child.is_some() || matches!(parent, Parent::Root) {
            self.free_node(idx);
            return;
        }

        // The removed node had no children and a non-root parent; collapse a
        // peer-less parent into its surviving child.
        let (parent_idx, parent_bit) = match parent {
            Parent::Node(parent_idx, parent_bit) => (parent_idx, parent_bit),
            Parent::Root => unreachable!(),
        };
        if self.nodes[parent_idx].as_ref().unwrap().peer.is_some() {
            self.free_node(idx);
            return;
        }
        let sibling = self.nodes[parent_idx].as_ref().unwrap().child[(parent_bit ^ 1) as usize];
        let grandparent = self.nodes[parent_idx].as_ref().unwrap().parent;
        if let Some(sibling_idx) = sibling {
            self.nodes[sibling_idx].as_mut().unwrap().parent = grandparent;
        }
        match grandparent {
            Parent::Root => self.set_root(root, sibling),
            Parent::Node(grand_idx, grand_bit) => {
                self.nodes[grand_idx].as_mut().unwrap().child[grand_bit as usize] = sibling;
            }
        }
        self.free_node(idx);
        self.free_node(parent_idx);
    }
}

impl<T: Clone + Eq + Hash> Default for AllowedIPs<T> {
    fn default() -> Self {
        Self::new()
    }
}

/// Number of leading bits shared by `a` and `b`.
///
/// `a` and `b` must both be 4 bytes (IPv4) or both 16 bytes (IPv6), matching
/// the Go `commonBits`.
pub fn common_bits(a: &[u8], b: &[u8]) -> u8 {
    assert_eq!(a.len(), b.len(), "common_bits needs equal-length inputs");
    match a.len() {
        4 => {
            let x = u32::from_be_bytes([a[0], a[1], a[2], a[3]])
                ^ u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
            x.leading_zeros() as u8
        }
        16 => {
            let hi = u64::from_be_bytes(a[0..8].try_into().unwrap())
                ^ u64::from_be_bytes(b[0..8].try_into().unwrap());
            if hi != 0 {
                hi.leading_zeros() as u8
            } else {
                let lo = u64::from_be_bytes(a[8..16].try_into().unwrap())
                    ^ u64::from_be_bytes(b[8..16].try_into().unwrap());
                64 + lo.leading_zeros() as u8
            }
        }
        other => panic!("Wrong size bit string: {other}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4(a: u8, b: u8, c: u8, d: u8, cidr: u8) -> IpPrefix {
        IpPrefix::V4(Ipv4Addr::new(a, b, c, d), cidr)
    }

    fn expand(word: u32) -> [u8; 4] {
        word.to_be_bytes()
    }

    fn v6(a: u32, b: u32, c: u32, d: u32, cidr: u8) -> IpPrefix {
        let mut bytes = [0u8; 16];
        bytes[0..4].copy_from_slice(&expand(a));
        bytes[4..8].copy_from_slice(&expand(b));
        bytes[8..12].copy_from_slice(&expand(c));
        bytes[12..16].copy_from_slice(&expand(d));
        IpPrefix::V6(Ipv6Addr::from(bytes), cidr)
    }

    fn lookup4(table: &AllowedIPs<u32>, a: u8, b: u8, c: u8, d: u8) -> Option<u32> {
        table.lookup(IpAddr::V4(Ipv4Addr::new(a, b, c, d))).copied()
    }

    fn lookup6(table: &AllowedIPs<u32>, a: u32, b: u32, c: u32, d: u32) -> Option<u32> {
        let mut bytes = [0u8; 16];
        bytes[0..4].copy_from_slice(&expand(a));
        bytes[4..8].copy_from_slice(&expand(b));
        bytes[8..12].copy_from_slice(&expand(c));
        bytes[12..16].copy_from_slice(&expand(d));
        table.lookup(IpAddr::V6(Ipv6Addr::from(bytes))).copied()
    }

    #[test]
    fn common_bits_matches_go() {
        let cases: &[(&[u8], &[u8], u8)] = &[
            (&[1, 4, 53, 128], &[0, 0, 0, 0], 7),
            (&[0, 4, 53, 128], &[0, 0, 0, 0], 13),
            (&[0, 4, 53, 253], &[0, 4, 53, 252], 31),
            (&[192, 168, 1, 1], &[192, 169, 1, 1], 15),
            (&[65, 168, 1, 1], &[192, 169, 1, 1], 0),
        ];
        for (s1, s2, expected) in cases {
            assert_eq!(common_bits(s1, s2), *expected, "for {s1:?} vs {s2:?}");
        }

        let v6_hi: &[u8] = &[0x26, 0x07, 0x53, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(common_bits(v6_hi, &[0u8; 16]), 2);
        let v6_mid: &[u8] = &[0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(common_bits(v6_mid, &[0u8; 16]), 63);
        let v6_lo: &[u8] = &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        assert_eq!(common_bits(v6_lo, &[0u8; 16]), 127);
    }

    #[test]
    fn trie_ipv4_matches_go() {
        const A: u32 = 1;
        const B: u32 = 2;
        const C: u32 = 3;
        const D: u32 = 4;
        const E: u32 = 5;
        const G: u32 = 6;
        const H: u32 = 7;

        let mut t: AllowedIPs<u32> = AllowedIPs::new();

        t.insert(v4(192, 168, 4, 0, 24), A);
        t.insert(v4(192, 168, 4, 4, 32), B);
        t.insert(v4(192, 168, 0, 0, 16), C);
        t.insert(v4(192, 95, 5, 64, 27), D);
        t.insert(v4(192, 95, 5, 65, 27), C);
        t.insert(v4(0, 0, 0, 0, 0), E);
        t.insert(v4(64, 15, 112, 0, 20), G);
        t.insert(v4(64, 15, 123, 211, 25), H);
        t.insert(v4(10, 0, 0, 0, 25), A);
        t.insert(v4(10, 0, 0, 128, 25), B);
        t.insert(v4(10, 1, 0, 0, 30), A);
        t.insert(v4(10, 1, 0, 4, 30), B);
        t.insert(v4(10, 1, 0, 8, 29), C);
        t.insert(v4(10, 1, 0, 16, 29), D);

        assert_eq!(lookup4(&t, 192, 168, 4, 20), Some(A));
        assert_eq!(lookup4(&t, 192, 168, 4, 0), Some(A));
        assert_eq!(lookup4(&t, 192, 168, 4, 4), Some(B));
        assert_eq!(lookup4(&t, 192, 168, 200, 182), Some(C));
        assert_eq!(lookup4(&t, 192, 95, 5, 68), Some(C));
        assert_eq!(lookup4(&t, 192, 95, 5, 96), Some(E));
        assert_eq!(lookup4(&t, 64, 15, 116, 26), Some(G));
        assert_eq!(lookup4(&t, 64, 15, 127, 3), Some(G));

        t.insert(v4(1, 0, 0, 0, 32), A);
        t.insert(v4(64, 0, 0, 0, 32), A);
        t.insert(v4(128, 0, 0, 0, 32), A);
        t.insert(v4(192, 0, 0, 0, 32), A);
        t.insert(v4(255, 0, 0, 0, 32), A);

        assert_eq!(lookup4(&t, 1, 0, 0, 0), Some(A));
        assert_eq!(lookup4(&t, 64, 0, 0, 0), Some(A));
        assert_eq!(lookup4(&t, 128, 0, 0, 0), Some(A));
        assert_eq!(lookup4(&t, 192, 0, 0, 0), Some(A));
        assert_eq!(lookup4(&t, 255, 0, 0, 0), Some(A));

        t.remove_by_peer(&A);

        assert_ne!(lookup4(&t, 1, 0, 0, 0), Some(A));
        assert_ne!(lookup4(&t, 64, 0, 0, 0), Some(A));
        assert_ne!(lookup4(&t, 128, 0, 0, 0), Some(A));
        assert_ne!(lookup4(&t, 192, 0, 0, 0), Some(A));
        assert_ne!(lookup4(&t, 255, 0, 0, 0), Some(A));

        t.remove_by_peer(&A);
        t.remove_by_peer(&B);
        t.remove_by_peer(&C);
        t.remove_by_peer(&D);
        t.remove_by_peer(&E);
        t.remove_by_peer(&G);
        t.remove_by_peer(&H);
        assert!(t.is_empty(), "removing all peers should empty the trie");

        t.insert(v4(192, 168, 0, 0, 16), A);
        t.insert(v4(192, 168, 0, 0, 24), A);
        t.remove_by_peer(&A);
        assert_ne!(lookup4(&t, 192, 168, 0, 1), Some(A));

        t.insert(v4(1, 0, 0, 0, 32), A);
        t.insert(v4(192, 0, 0, 0, 24), A);
        assert_eq!(lookup4(&t, 1, 0, 0, 0), Some(A));
        assert_eq!(lookup4(&t, 192, 0, 0, 1), Some(A));

        t.remove(v4(192, 0, 0, 0, 32), &A);
        assert_eq!(lookup4(&t, 192, 0, 0, 1), Some(A));

        t.remove(v4(192, 0, 0, 0, 24), &0);
        assert_eq!(lookup4(&t, 192, 0, 0, 1), Some(A));

        t.remove(v4(192, 0, 0, 0, 24), &B);
        assert_eq!(lookup4(&t, 192, 0, 0, 1), Some(A));

        t.remove(v4(192, 0, 0, 0, 24), &A);
        assert_ne!(lookup4(&t, 192, 0, 0, 1), Some(A));

        t.remove(v4(1, 0, 0, 0, 32), &A);
        assert_ne!(lookup4(&t, 1, 0, 0, 0), Some(A));
    }

    #[test]
    fn trie_ipv6_matches_go() {
        const A: u32 = 1;
        const B: u32 = 2;
        const C: u32 = 3;
        const D: u32 = 4;
        const E: u32 = 5;
        const F: u32 = 6;
        const G: u32 = 7;
        const H: u32 = 8;

        let mut t: AllowedIPs<u32> = AllowedIPs::new();

        t.insert(v6(0x26075300, 0x60006b00, 0, 0xc05f0543, 128), D);
        t.insert(v6(0x26075300, 0x60006b00, 0, 0, 64), C);
        t.insert(v6(0, 0, 0, 0, 0), E);
        t.insert(v6(0, 0, 0, 0, 0), F);
        t.insert(v6(0x24046800, 0, 0, 0, 32), G);
        t.insert(v6(0x24046800, 0x40040800, 0xdeadbeef, 0xdeadbeef, 64), H);
        t.insert(v6(0x24046800, 0x40040800, 0xdeadbeef, 0xdeadbeef, 128), A);
        t.insert(v6(0x24446800, 0x40e40800, 0xdeaebeef, 0xdefbeef, 128), C);
        t.insert(v6(0x24446800, 0xf0e40800, 0xeeaebeef, 0, 98), B);

        assert_eq!(lookup6(&t, 0x26075300, 0x60006b00, 0, 0xc05f0543), Some(D));
        assert_eq!(lookup6(&t, 0x26075300, 0x60006b00, 0, 0xc02e01ee), Some(C));
        assert_eq!(lookup6(&t, 0x26075300, 0x60006b01, 0, 0), Some(F));
        assert_eq!(lookup6(&t, 0x24046800, 0x40040806, 0, 0x1006), Some(G));
        assert_eq!(lookup6(&t, 0x24046800, 0x40040806, 0x1234, 0x5678), Some(G));
        assert_eq!(lookup6(&t, 0x240467ff, 0x40040806, 0x1234, 0x5678), Some(F));
        assert_eq!(lookup6(&t, 0x24046801, 0x40040806, 0x1234, 0x5678), Some(F));
        assert_eq!(lookup6(&t, 0x24046800, 0x40040800, 0x1234, 0x5678), Some(H));
        assert_eq!(lookup6(&t, 0x24046800, 0x40040800, 0, 0), Some(H));
        assert_eq!(
            lookup6(&t, 0x24046800, 0x40040800, 0x10101010, 0x10101010),
            Some(H)
        );
        assert_eq!(
            lookup6(&t, 0x24046800, 0x40040800, 0xdeadbeef, 0xdeadbeef),
            Some(A)
        );

        t.insert(v6(0x24446801, 0x40e40800, 0xdeaebeef, 0xdefbeef, 128), A);
        t.insert(v6(0x24446800, 0xf0e40800, 0xeeaebeef, 0, 98), A);
        assert_eq!(
            lookup6(&t, 0x24446801, 0x40e40800, 0xdeaebeef, 0xdefbeef),
            Some(A)
        );
        assert_eq!(
            lookup6(&t, 0x24446800, 0xf0e40800, 0xeeaebeef, 0x10101010),
            Some(A)
        );

        t.remove(v6(0x24446801, 0x40e40800, 0xdeaebeef, 0xdefbeef, 96), &A);
        assert_eq!(
            lookup6(&t, 0x24446801, 0x40e40800, 0xdeaebeef, 0xdefbeef),
            Some(A)
        );

        t.remove(v6(0x24446801, 0x40e40800, 0xdeaebeef, 0xdefbeef, 128), &0);
        assert_eq!(
            lookup6(&t, 0x24446801, 0x40e40800, 0xdeaebeef, 0xdefbeef),
            Some(A)
        );

        t.remove(v6(0x24446801, 0x40e40800, 0xdeaebeef, 0xdefbeef, 128), &B);
        assert_eq!(
            lookup6(&t, 0x24446801, 0x40e40800, 0xdeaebeef, 0xdefbeef),
            Some(A)
        );

        t.remove(v6(0x24446801, 0x40e40800, 0xdeaebeef, 0xdefbeef, 128), &A);
        assert_ne!(
            lookup6(&t, 0x24446801, 0x40e40800, 0xdeaebeef, 0xdefbeef),
            Some(A)
        );

        t.remove(v6(0x24446800, 0xf0e40800, 0xeeaebeef, 0, 98), &B);
        assert_eq!(
            lookup6(&t, 0x24446800, 0xf0e40800, 0xeeaebeef, 0x10101010),
            Some(A)
        );

        t.remove(v6(0x24446800, 0xf0e40800, 0xeeaebeef, 0, 98), &A);
        assert_ne!(
            lookup6(&t, 0x24446800, 0xf0e40800, 0xeeaebeef, 0x10101010),
            Some(A)
        );
    }

    #[test]
    fn edge_default_routes_and_host_prefixes() {
        let mut t: AllowedIPs<u32> = AllowedIPs::new();
        t.insert(IpPrefix::V4(Ipv4Addr::UNSPECIFIED, 0), 1);
        t.insert(IpPrefix::V6(Ipv6Addr::UNSPECIFIED, 0), 2);

        assert_eq!(lookup4(&t, 8, 8, 8, 8), Some(1));
        assert_eq!(lookup6(&t, 0x2001, 0x4860, 0x4860, 0), Some(2));

        t.insert(v4(8, 8, 8, 8, 32), 3);
        t.insert(v6(0x2001, 0x4860, 0x4860, 0x8888, 128), 4);

        assert_eq!(lookup4(&t, 8, 8, 8, 8), Some(3));
        assert_eq!(lookup4(&t, 8, 8, 8, 9), Some(1));
        assert_eq!(lookup6(&t, 0x2001, 0x4860, 0x4860, 0x8888), Some(4));
        assert_eq!(lookup6(&t, 0x2001, 0x4860, 0x4860, 0x9999), Some(2));
    }

    #[test]
    fn inserting_same_prefix_replaces_peer() {
        let mut t: AllowedIPs<u32> = AllowedIPs::new();
        t.insert(v4(10, 0, 0, 0, 8), 1);
        assert_eq!(lookup4(&t, 10, 1, 2, 3), Some(1));
        t.insert(v4(10, 0, 0, 0, 8), 2);
        assert_eq!(lookup4(&t, 10, 1, 2, 3), Some(2));
    }

    #[test]
    fn lookup_between_prefixes_is_most_specific() {
        let mut t: AllowedIPs<u32> = AllowedIPs::new();
        t.insert(v4(10, 0, 0, 0, 8), 1);
        t.insert(v4(10, 1, 0, 0, 16), 2);
        t.insert(v4(10, 1, 2, 0, 24), 3);
        assert_eq!(lookup4(&t, 10, 1, 2, 3), Some(3));
        assert_eq!(lookup4(&t, 10, 1, 3, 0), Some(2));
        assert_eq!(lookup4(&t, 10, 2, 0, 0), Some(1));
        assert_eq!(lookup4(&t, 11, 0, 0, 0), None);
    }

    #[test]
    fn remove_missing_prefix_or_peer_is_noop() {
        let mut t: AllowedIPs<u32> = AllowedIPs::new();
        t.insert(v4(10, 0, 0, 0, 8), 1);

        t.remove(v4(10, 0, 0, 0, 16), &1);
        t.remove(v4(11, 0, 0, 0, 8), &1);
        t.remove(v4(10, 0, 0, 0, 8), &2);
        t.remove_by_peer(&2);
        assert_eq!(lookup4(&t, 10, 1, 2, 3), Some(1));

        t.remove(v4(10, 0, 0, 0, 8), &1);
        assert_eq!(lookup4(&t, 10, 1, 2, 3), None);
        assert!(t.is_empty());
    }

    #[test]
    fn entries_for_peer_visits_owned_prefixes() {
        let mut t: AllowedIPs<u32> = AllowedIPs::new();
        t.insert(v4(10, 0, 0, 0, 8), 1);
        t.insert(v6(0x2001, 0xdb8, 0, 0, 32), 1);
        t.insert(v4(192, 168, 0, 0, 16), 2);

        let mut seen = Vec::new();
        t.entries_for_peer(&1, |prefix| {
            seen.push(prefix);
            true
        });
        assert_eq!(seen, vec![v4(10, 0, 0, 0, 8), v6(0x2001, 0, 0, 0, 32)]);

        t.entries_for_peer(&2, |prefix| {
            seen.push(prefix);
            true
        });
        assert_eq!(seen.len(), 3);

        let mut early = 0;
        t.entries_for_peer(&1, |_prefix| {
            early += 1;
            false
        });
        assert_eq!(early, 1);

        let mut none = 0;
        t.entries_for_peer(&99, |_prefix| {
            none += 1;
            true
        });
        assert_eq!(none, 0);
    }

    /// Deterministic replacement for the Go `allowedips_rand_test.go`, which
    /// cross-checks the trie against a naive longest-prefix router.
    #[test]
    fn trie_random_matches_naive() {
        #[derive(Clone)]
        struct SlowNode {
            peer: u32,
            cidr: u8,
            bits: Vec<u8>,
        }

        #[derive(Default)]
        struct SlowRouter {
            nodes: Vec<SlowNode>,
        }

        impl SlowRouter {
            fn insert(&mut self, addr: &[u8], cidr: u8, peer: u32) {
                for node in &mut self.nodes {
                    if node.cidr == cidr && common_bits(&node.bits, addr) >= cidr {
                        node.peer = peer;
                        node.bits = addr.to_vec();
                        return;
                    }
                }
                self.nodes.push(SlowNode {
                    peer,
                    cidr,
                    bits: addr.to_vec(),
                });
                self.nodes.sort_by_key(|node| std::cmp::Reverse(node.cidr));
            }

            fn lookup(&self, addr: &[u8]) -> Option<u32> {
                for node in &self.nodes {
                    if common_bits(&node.bits, addr) >= node.cidr {
                        return Some(node.peer);
                    }
                }
                None
            }

            fn remove_by_peer(&mut self, peer: u32) {
                self.nodes.retain(|node| node.peer != peer);
            }
        }

        struct Rng(u64);
        impl Rng {
            fn next_u64(&mut self) -> u64 {
                self.0 = self.0.wrapping_add(0x9e3779b97f4a7c15);
                let mut z = self.0;
                z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
                z ^ (z >> 31)
            }

            fn fill(&mut self, out: &mut [u8]) {
                let mut i = 0;
                while i < out.len() {
                    let bytes = self.next_u64().to_le_bytes();
                    let take = (out.len() - i).min(bytes.len());
                    out[i..i + take].copy_from_slice(&bytes[..take]);
                    i += take;
                }
            }

            fn below(&mut self, n: u32) -> u32 {
                (self.next_u64() % u64::from(n)) as u32
            }
        }

        const PEERS: u32 = 100;
        const ADDRESSES: usize = 250;
        const TESTS: usize = 10_000;

        let mut t: AllowedIPs<u32> = AllowedIPs::new();
        let mut slow4 = SlowRouter::default();
        let mut slow6 = SlowRouter::default();
        let mut rng = Rng(1);

        for _ in 0..ADDRESSES {
            let mut addr4 = [0u8; 4];
            rng.fill(&mut addr4);
            let cidr = (rng.below(32) + 1) as u8;
            let peer = rng.below(PEERS);
            t.insert(IpPrefix::V4(Ipv4Addr::from(addr4), cidr), peer);
            slow4.insert(&addr4, cidr, peer);

            let mut addr6 = [0u8; 16];
            rng.fill(&mut addr6);
            let cidr = (rng.below(128) + 1) as u8;
            let peer = rng.below(PEERS);
            t.insert(IpPrefix::V6(Ipv6Addr::from(addr6), cidr), peer);
            slow6.insert(&addr6, cidr, peer);
        }

        for round in 0..=4usize {
            for _ in 0..TESTS {
                let mut addr4 = [0u8; 4];
                rng.fill(&mut addr4);
                assert_eq!(
                    t.lookup(IpAddr::V4(Ipv4Addr::from(addr4))).copied(),
                    slow4.lookup(&addr4),
                    "v4 mismatch for {addr4:?}"
                );

                let mut addr6 = [0u8; 16];
                rng.fill(&mut addr6);
                assert_eq!(
                    t.lookup(IpAddr::V6(Ipv6Addr::from(addr6))).copied(),
                    slow6.lookup(&addr6),
                    "v6 mismatch for {addr6:?}"
                );
            }
            if round < 4 {
                t.remove_by_peer(&(round as u32));
                slow4.remove_by_peer(round as u32);
                slow6.remove_by_peer(round as u32);
            }
        }

        for peer in 0..PEERS {
            t.remove_by_peer(&peer);
        }
        assert!(t.is_empty(), "failed to empty trie by peer");
    }

    #[test]
    fn out_of_range_cidr_is_ignored_without_corrupting_trie() {
        let mut t: AllowedIPs<u32> = AllowedIPs::new();
        for cidr in [33u8, 40, 255] {
            t.insert(v4(192, 0, 2, 1, cidr), 1);
            assert!(t.is_empty(), "v4 /{cidr} must not insert");
            assert_eq!(t.generation(), 0);
            t.remove(v4(192, 0, 2, 1, cidr), &1);
            assert_eq!(t.generation(), 0);
        }
        for cidr in [129u8, 200, 255] {
            t.insert(v6(0x2001_0db8, 0, 0, 1, cidr), 2);
            assert!(t.is_empty(), "v6 /{cidr} must not insert");
            assert_eq!(t.generation(), 0);
            t.remove(v6(0x2001_0db8, 0, 0, 1, cidr), &2);
            assert_eq!(t.generation(), 0);
        }

        // Existing valid host routes must remain intact when out-of-range CIDRs
        // for the same addresses are inserted or removed.
        t.insert(v4(192, 0, 2, 1, 32), 1);
        t.insert(v6(0x2001_0db8, 0, 0, 1, 128), 2);
        let gen = t.generation();

        t.insert(v4(192, 0, 2, 1, 33), 99);
        t.insert(v4(192, 0, 2, 1, 255), 99);
        t.remove(v4(192, 0, 2, 1, 33), &1);
        t.insert(v6(0x2001_0db8, 0, 0, 1, 129), 99);
        t.insert(v6(0x2001_0db8, 0, 0, 1, 255), 99);
        t.remove(v6(0x2001_0db8, 0, 0, 1, 129), &2);

        assert_eq!(t.generation(), gen);
        assert_eq!(lookup4(&t, 192, 0, 2, 1), Some(1));
        assert_eq!(lookup6(&t, 0x2001_0db8, 0, 0, 1), Some(2));
    }
}
