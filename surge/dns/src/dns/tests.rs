// SPDX-License-Identifier: GPL-3.0-only

use super::*;

const HOST: &[u8] = b"example.org";
const OWNER: &[u8] = &[0xc0, 12];

fn header(kind: u16, flags: u16, answer_count: u16) -> Vec<u8> {
    let mut packet = query(HOST, kind, None).unwrap();
    packet[2..4].copy_from_slice(&flags.to_be_bytes());
    packet[6..8].copy_from_slice(&answer_count.to_be_bytes());
    packet
}

fn record(packet: &mut Vec<u8>, owner: &[u8], kind: u16, class: u16, ttl: u32, data: &[u8]) {
    packet.extend_from_slice(owner);
    packet.extend_from_slice(&kind.to_be_bytes());
    packet.extend_from_slice(&class.to_be_bytes());
    packet.extend_from_slice(&ttl.to_be_bytes());
    packet.extend_from_slice(&(data.len() as u16).to_be_bytes());
    packet.extend_from_slice(data);
}

#[test]
fn query_canonicalizes_and_uses_no_ecs_by_default() {
    let packet = query(b"ExamPLe.org.", A, None).unwrap();
    assert_eq!(&packet[..12], &[0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    assert_eq!(&packet[12..], b"\x07example\x03org\x00\x00\x01\x00\x01");
    assert!(query(b"www..example.org", A, None).is_err());
    assert!(query(&[b'a'; 64], A, None).is_err());
}

#[test]
fn ecs_truncates_to_the_configured_prefix_lengths() {
    let ipv4 = query(HOST, A, Some("192.0.2.99".parse().unwrap())).unwrap();
    assert_eq!(ipv4[11], 1);
    assert!(ipv4.ends_with(&[0, 8, 0, 7, 0, 1, 24, 0, 192, 0, 2]));

    let ipv6 = query(HOST, AAAA, Some("2001:db8:abcd:1234::1".parse().unwrap())).unwrap();
    assert_eq!(ipv6[11], 1);
    assert!(ipv6.ends_with(&[
        0, 8, 0, 11, 0, 2, 56, 0, 0x20, 1, 0x0d, 0xb8, 0xab, 0xcd, 0x12
    ]));
}

#[test]
fn chain_ttl_is_the_minimum_and_unrelated_addresses_are_ignored() {
    let mut packet = header(A, 0x8180, 5);
    let target = wire_name(b"cdn.example.org").unwrap();
    let cname_offset = packet.len() + 12;
    let compressed_target = (0xc000 | cname_offset as u16).to_be_bytes();
    let unrelated = wire_name(b"unrelated.example.org").unwrap();
    record(&mut packet, OWNER, CNAME, IN, 25, &target);
    record(&mut packet, &compressed_target, A, IN, 75, &[192, 0, 2, 2]);
    record(&mut packet, &unrelated, A, IN, 0, &[192, 0, 2, 3]);
    record(&mut packet, &compressed_target, A, IN, 40, &[192, 0, 2, 2]);
    record(&mut packet, &compressed_target, A, IN, 70, &[192, 0, 2, 4]);

    assert_eq!(
        response(&packet, b"EXAMPLE.org.", A),
        Ok(Answer::Addresses {
            addresses: vec!["192.0.2.2".parse().unwrap(), "192.0.2.4".parse().unwrap()],
            ttl: 25,
        })
    );
}

#[test]
fn preserves_zero_ttl_for_ipv6() {
    let mut packet = header(AAAA, 0x8180, 1);
    let ip: Ipv6Addr = "2001:db8::1".parse().unwrap();
    record(&mut packet, OWNER, AAAA, IN, 0, &ip.octets());
    assert_eq!(
        response(&packet, HOST, AAAA),
        Ok(Answer::Addresses {
            addresses: vec![ip.into()],
            ttl: 0
        })
    );
}

#[test]
fn distinguishes_nxdomain_nodata_and_errors() {
    assert_eq!(
        response(&header(A, 0x8183, 0), HOST, A),
        Ok(Answer::NxDomain)
    );
    assert_eq!(response(&header(A, 0x8180, 0), HOST, A), Ok(Answer::NoData));
    assert_eq!(
        response(&header(A, 0x8182, 0), HOST, A),
        Err(Error::Rcode(2))
    );
    assert_eq!(
        response(&header(A, 0x8185, 0), HOST, A),
        Err(Error::Rcode(5))
    );

    let mut extended = header(A, 0x8180, 0);
    extended[11] = 1;
    record(&mut extended, &[0], OPT, 1232, 1 << 24, &[]);
    assert_eq!(response(&extended, HOST, A), Err(Error::Rcode(16)));
}

#[test]
fn rejects_wrong_question_id_and_truncated_packets() {
    let mut wrong_id = header(A, 0x8180, 0);
    wrong_id[1] = 1;
    assert_eq!(response(&wrong_id, HOST, A), Err(Error::MismatchedQuestion));
    let packet = header(A, 0x8180, 0);
    assert_eq!(
        response(&packet, b"example.net", A),
        Err(Error::MismatchedQuestion)
    );
    assert_eq!(
        response(&packet, HOST, AAAA),
        Err(Error::MismatchedQuestion)
    );
    assert_eq!(
        response(&packet[..packet.len() - 1], HOST, A),
        Err(Error::Malformed)
    );
    assert_eq!(
        response(&header(A, 0x8380, 0), HOST, A),
        Err(Error::Truncated)
    );
}

#[test]
fn rejects_bad_name_compression_and_cname_loops() {
    let mut invalid = header(A, 0x8180, 1);
    let offset = invalid.len();
    record(
        &mut invalid,
        &(0xc000 | offset as u16).to_be_bytes(),
        A,
        IN,
        10,
        &[192, 0, 2, 2],
    );
    assert_eq!(response(&invalid, HOST, A), Err(Error::Malformed));

    let mut looped = header(A, 0x8180, 1);
    record(&mut looped, OWNER, CNAME, IN, 10, OWNER);
    assert_eq!(response(&looped, HOST, A), Err(Error::Malformed));
}

#[test]
fn rejects_an_address_with_the_wrong_data_length() {
    let mut packet = header(A, 0x8180, 1);
    record(&mut packet, OWNER, A, IN, 30, &[192, 0, 2]);
    assert_eq!(response(&packet, HOST, A), Err(Error::Malformed));
}
