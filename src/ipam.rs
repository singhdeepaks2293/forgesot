//! IPAM primitives (plan 8.2): canonical network-order bytes BLOB +
//! family + prefixlen in DB; API text only. No v4-mapped-v6.
use std::net::IpAddr;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Net {
    pub family: i64, // 4 or 6
    pub addr: u128,  // v4 in low 32 bits
    pub prefixlen: i64,
}

impl Net {
    pub fn bits(&self) -> i64 {
        if self.family == 4 { 32 } else { 128 }
    }
    pub fn bytes(&self) -> Vec<u8> {
        if self.family == 4 {
            (self.addr as u32).to_be_bytes().to_vec()
        } else {
            self.addr.to_be_bytes().to_vec()
        }
    }
    pub fn from_bytes(family: i64, bytes: &[u8], prefixlen: i64) -> Option<Net> {
        let addr = if family == 4 && bytes.len() == 4 {
            u32::from_be_bytes(bytes.try_into().ok()?) as u128
        } else if family == 6 && bytes.len() == 16 {
            u128::from_be_bytes(bytes.try_into().ok()?)
        } else {
            return None;
        };
        Some(Net { family, addr, prefixlen })
    }
    pub fn mask(&self) -> u128 {
        let host = self.bits() - self.prefixlen;
        if host >= 128 {
            0
        } else if self.family == 4 {
            if host >= 32 { 0 } else { (0xffff_ffffu128 << host) & 0xffff_ffff }
        } else {
            u128::MAX << host
        }
    }
    pub fn network(&self) -> u128 {
        self.addr & self.mask()
    }
    pub fn is_network(&self) -> bool {
        self.addr == self.network()
    }
    pub fn last(&self) -> u128 {
        let host = self.bits() - self.prefixlen;
        if host >= 128 {
            u128::MAX
        } else {
            self.network() | ((1u128 << host) - 1)
        }
    }
    pub fn contains(&self, other: &Net) -> bool {
        self.family == other.family
            && self.prefixlen <= other.prefixlen
            && other.network() >= self.network()
            && other.last() <= self.last()
    }
    pub fn contains_addr(&self, family: i64, addr: u128) -> bool {
        self.family == family && addr >= self.network() && addr <= self.last()
    }
    /// Number of addresses as f64 (exact for v4, approximate display for v6).
    pub fn size_f64(&self) -> f64 {
        2f64.powi((self.bits() - self.prefixlen) as i32)
    }
    pub fn text(&self) -> String {
        format!("{}/{}", addr_text(self.family, self.addr), self.prefixlen)
    }
}

pub fn addr_text(family: i64, addr: u128) -> String {
    if family == 4 {
        std::net::Ipv4Addr::from(addr as u32).to_string()
    } else {
        std::net::Ipv6Addr::from(addr).to_string()
    }
}

pub fn parse_ip(s: &str) -> Option<(i64, u128)> {
    match s.parse::<IpAddr>().ok()? {
        IpAddr::V4(v) => Some((4, u32::from(v) as u128)),
        IpAddr::V6(v) => {
            // reject v4-mapped
            let seg = v.segments();
            if seg[..5] == [0, 0, 0, 0, 0] && seg[5] == 0xffff {
                return None;
            }
            Some((6, u128::from(v)))
        }
    }
}

pub fn parse_cidr(s: &str) -> Option<Net> {
    let (a, p) = s.split_once('/')?;
    let (family, addr) = parse_ip(a.trim())?;
    let prefixlen: i64 = p.trim().parse().ok()?;
    let bits = if family == 4 { 32 } else { 128 };
    if !(0..=bits).contains(&prefixlen) {
        return None;
    }
    Some(Net { family, addr, prefixlen })
}

/// Usable-address bounds for allocation inside a prefix (plan 8.2 locked):
/// v4 <=/30 skip network+broadcast, /31 both, /32 single;
/// v6 skip subnet-router anycast (::) except /127 both, /128 single.
pub fn usable_range(net: &Net) -> (u128, u128) {
    let (lo, hi) = (net.network(), net.last());
    if net.family == 4 {
        if net.prefixlen <= 30 {
            (lo + 1, hi - 1)
        } else {
            (lo, hi)
        }
    } else if net.prefixlen <= 126 {
        (lo + 1, hi)
    } else {
        (lo, hi)
    }
}

/// First `count` free child prefixes of `new_len` inside `parent`,
/// avoiding `taken` networks. Returns network addresses.
pub fn free_child_prefixes(parent: &Net, new_len: i64, taken: &[Net], count: usize) -> Vec<Net> {
    let mut out = vec![];
    if new_len < parent.prefixlen || new_len > parent.bits() {
        return out;
    }
    let step_bits = parent.bits() - new_len;
    let step: u128 = if step_bits >= 128 { 0 } else { 1u128 << step_bits };
    let mut cur = parent.network();
    let end = parent.last();
    let mut guard = 0u64;
    while cur <= end && out.len() < count && guard < 1_000_000 {
        guard += 1;
        let cand = Net { family: parent.family, addr: cur, prefixlen: new_len };
        if !taken.iter().any(|t| t.contains(&cand) || cand.contains(t)) {
            out.push(cand);
        }
        if step == 0 {
            break;
        }
        match cur.checked_add(step) {
            Some(n) if n > cur => cur = n,
            _ => break,
        }
    }
    out
}

/// First `count` free addresses in prefix given used address values.
pub fn free_addresses(net: &Net, used: &[u128], count: usize) -> Vec<u128> {
    let (lo, hi) = usable_range(net);
    let used_set: std::collections::HashSet<u128> = used.iter().copied().collect();
    let mut out = vec![];
    let mut cur = lo;
    let mut guard = 0u64;
    while cur <= hi && out.len() < count && guard < 2_000_000 {
        guard += 1;
        if !used_set.contains(&cur) {
            out.push(cur);
        }
        match cur.checked_add(1) {
            Some(n) => cur = n,
            None => break,
        }
    }
    out
}
