// SPDX-License-Identifier: GPL-3.0-only

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const MAX_PACKET: usize = u16::MAX as usize;
const HEADER_LEN: usize = 12;
const IN: u16 = 1;
const A: u16 = 1;
const AAAA: u16 = 28;
const CNAME: u16 = 5;
const OPT: u16 = 41;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Malformed,
    MismatchedQuestion,
    Truncated,
    Rcode(u16),
}

#[derive(Debug, PartialEq, Eq)]
pub enum Answer {
    Addresses { addresses: Vec<IpAddr>, ttl: u32 },
    NoData,
    NxDomain,
}

type Name = Vec<u8>;

fn wire_name(domain: &[u8]) -> Result<Name, Error> {
    let domain = domain.strip_suffix(b".").unwrap_or(domain);
    let mut wire = Vec::with_capacity(domain.len() + 2);

    for label in domain.split(|byte| *byte == b'.') {
        if label.is_empty()
            || label.len() > 63
            || !label
                .iter()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            return Err(Error::Malformed);
        }
        wire.push(label.len() as u8);
        wire.extend(label.iter().map(u8::to_ascii_lowercase));
    }

    wire.push(0);
    if wire.len() > 255 {
        return Err(Error::Malformed);
    }
    Ok(wire)
}

pub fn query(domain: &[u8], kind: u16, ecs: Option<IpAddr>) -> Result<Vec<u8>, Error> {
    if !matches!(kind, A | AAAA) {
        return Err(Error::Malformed);
    }

    let name = wire_name(domain)?;
    let mut packet = Vec::with_capacity(HEADER_LEN + name.len() + 30);
    packet.extend_from_slice(&[0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, u8::from(ecs.is_some())]);
    packet.extend_from_slice(&name);
    packet.extend_from_slice(&kind.to_be_bytes());
    packet.extend_from_slice(&IN.to_be_bytes());

    if let Some(ip) = ecs {
        let (family, prefix, address) = match ip {
            IpAddr::V4(ip) => (1u16, 24u8, ip.octets().to_vec()),
            IpAddr::V6(ip) => (2u16, 56u8, ip.octets().to_vec()),
        };
        let subnet = &address[..usize::from(prefix / 8)];
        let option_len = 4 + subnet.len() as u16;

        packet.push(0);
        packet.extend_from_slice(&OPT.to_be_bytes());
        packet.extend_from_slice(&1232u16.to_be_bytes());
        packet.extend_from_slice(&0u32.to_be_bytes());
        packet.extend_from_slice(&(4 + option_len).to_be_bytes());
        packet.extend_from_slice(&8u16.to_be_bytes());
        packet.extend_from_slice(&option_len.to_be_bytes());
        packet.extend_from_slice(&family.to_be_bytes());
        packet.extend_from_slice(&[prefix, 0]);
        packet.extend_from_slice(subnet);
    }

    Ok(packet)
}

struct Reader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, length: usize) -> Result<&'a [u8], Error> {
        let end = self.offset + length;
        let bytes = self.bytes.get(self.offset..end).ok_or(Error::Malformed)?;
        self.offset = end;
        Ok(bytes)
    }

    fn u16(&mut self) -> Result<u16, Error> {
        let [a, b] = *self.take(2)? else {
            return Err(Error::Malformed);
        };
        Ok(u16::from_be_bytes([a, b]))
    }

    fn u32(&mut self) -> Result<u32, Error> {
        let [a, b, c, d] = *self.take(4)? else {
            return Err(Error::Malformed);
        };
        Ok(u32::from_be_bytes([a, b, c, d]))
    }

    fn name(&mut self) -> Result<Name, Error> {
        let mut name = Vec::new();
        let mut position = self.offset;
        let mut pointer_ceiling = position;
        let mut resume = None;
        let mut jumps = 0;

        loop {
            let first = *self.bytes.get(position).ok_or(Error::Malformed)?;
            match first {
                0 => {
                    name.push(0);
                    self.offset = resume.unwrap_or(position + 1);
                    return Ok(name);
                }
                1..=63 => {
                    let end = position + 1 + usize::from(first);
                    let label = self.bytes.get(position + 1..end).ok_or(Error::Malformed)?;
                    if name.len() + label.len() + 2 > 255 {
                        return Err(Error::Malformed);
                    }
                    name.push(first);
                    name.extend(label.iter().map(u8::to_ascii_lowercase));
                    position = end;
                }
                192..=255 => {
                    let low = *self.bytes.get(position + 1).ok_or(Error::Malformed)?;
                    let target = usize::from(u16::from_be_bytes([first & 63, low]));
                    jumps += 1;
                    if target < HEADER_LEN || target >= pointer_ceiling || jumps > 128 {
                        return Err(Error::Malformed);
                    }
                    resume.get_or_insert(position + 2);
                    pointer_ceiling = target;
                    position = target;
                }
                _ => return Err(Error::Malformed),
            }
        }
    }

    fn record(&mut self) -> Result<Record<'a>, Error> {
        let name = self.name()?;
        let kind = self.u16()?;
        let class = self.u16()?;
        let ttl = self.u32()?;
        let length = usize::from(self.u16()?);
        let start = self.offset;
        let data = self.take(length)?;
        Ok(Record {
            name,
            kind,
            class,
            ttl,
            start,
            data,
        })
    }
}

struct Record<'a> {
    name: Name,
    kind: u16,
    class: u16,
    ttl: u32,
    start: usize,
    data: &'a [u8],
}

fn cache_ttl(ttl: u32) -> u32 {
    if ttl > i32::MAX as u32 { 0 } else { ttl }
}

pub fn response(packet: &[u8], domain: &[u8], kind: u16) -> Result<Answer, Error> {
    if packet.len() > MAX_PACKET || !matches!(kind, A | AAAA) {
        return Err(Error::Malformed);
    }

    let expected = wire_name(domain)?;
    let mut reader = Reader {
        bytes: packet,
        offset: 0,
    };
    let id = reader.u16()?;
    let flags = reader.u16()?;
    let questions = reader.u16()?;
    let answers = reader.u16()?;
    let authority = reader.u16()?;
    let additional = reader.u16()?;

    if id != 0 || questions != 1 || flags & 0xf800 != 0x8000 {
        return Err(Error::MismatchedQuestion);
    }
    if flags & 0x0200 != 0 {
        return Err(Error::Truncated);
    }
    if reader.name()? != expected || reader.u16()? != kind || reader.u16()? != IN {
        return Err(Error::MismatchedQuestion);
    }

    let mut aliases = Vec::new();
    let mut addresses = Vec::new();
    for _ in 0..answers {
        let record = reader.record()?;
        if record.class != IN {
            continue;
        }
        let ttl = cache_ttl(record.ttl);

        match record.kind {
            CNAME => {
                let mut cname = Reader {
                    bytes: packet,
                    offset: record.start,
                };
                let target = cname.name()?;
                if cname.offset != record.start + record.data.len() {
                    return Err(Error::Malformed);
                }
                aliases.push((record.name, target, ttl));
            }
            A if kind == A => {
                let octets: [u8; 4] = record.data.try_into().map_err(|_| Error::Malformed)?;
                addresses.push((record.name, IpAddr::V4(Ipv4Addr::from(octets)), ttl));
            }
            AAAA if kind == AAAA => {
                let octets: [u8; 16] = record.data.try_into().map_err(|_| Error::Malformed)?;
                addresses.push((record.name, IpAddr::V6(Ipv6Addr::from(octets)), ttl));
            }
            _ => (),
        }
    }

    for _ in 0..authority {
        reader.record()?;
    }
    let mut extended_rcode = None;
    for _ in 0..additional {
        let record = reader.record()?;
        if record.kind == OPT
            && (record.name != [0] || extended_rcode.replace((record.ttl >> 24) as u16).is_some())
        {
            return Err(Error::Malformed);
        }
    }
    if reader.offset != packet.len() {
        return Err(Error::Malformed);
    }

    let rcode = (extended_rcode.unwrap_or(0) << 4) | (flags & 15);
    match rcode {
        3 => return Ok(Answer::NxDomain),
        0 => (),
        _ => return Err(Error::Rcode(rcode)),
    }

    let mut owner = &expected;
    let mut visited = Vec::new();
    let mut ttl = u32::MAX;
    loop {
        if visited.len() > 32 || visited.contains(&owner) {
            return Err(Error::Malformed);
        }
        visited.push(owner);
        let mut matching = aliases.iter().filter(|(name, _, _)| name == owner);
        let Some((_, target, alias_ttl)) = matching.next() else {
            break;
        };
        ttl = ttl.min(*alias_ttl);
        for (_, other_target, other_ttl) in matching {
            if target != other_target {
                return Err(Error::Malformed);
            }
            ttl = ttl.min(*other_ttl);
        }
        owner = target;
    }

    let mut unique = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for (name, address, record_ttl) in addresses {
        if &name == owner {
            ttl = ttl.min(record_ttl);
            if seen.insert(address) {
                unique.push(address);
            }
        }
    }
    if unique.is_empty() {
        Ok(Answer::NoData)
    } else {
        Ok(Answer::Addresses {
            addresses: unique,
            ttl,
        })
    }
}

#[cfg(test)]
mod tests;
