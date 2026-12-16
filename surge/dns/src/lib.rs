// SPDX-License-Identifier: GPL-3.0-only

#[cfg(any(target_arch = "wasm32", test))]
mod dns;

#[cfg(target_arch = "wasm32")]
mod wasm {
    use crate::dns::{self, Answer, Error};
    use std::fmt::Write;
    use std::net::IpAddr;
    use std::{ptr, slice, str};

    const ARGUMENTS_SIZE: usize = 300;
    const RESULT_SIZE: usize = 131_072;
    static mut ARGUMENTS: [u8; ARGUMENTS_SIZE] = [0; ARGUMENTS_SIZE];
    static mut PACKET: [u8; dns::MAX_PACKET] = [0; dns::MAX_PACKET];
    static mut RESULT: [u8; RESULT_SIZE] = [0; RESULT_SIZE];

    #[unsafe(no_mangle)]
    extern "C" fn arguments_ptr() -> *mut u8 {
        (&raw mut ARGUMENTS).cast()
    }

    #[unsafe(no_mangle)]
    extern "C" fn packet_ptr() -> *mut u8 {
        (&raw mut PACKET).cast()
    }

    #[unsafe(no_mangle)]
    extern "C" fn result_ptr() -> *mut u8 {
        (&raw mut RESULT).cast()
    }

    fn write_result(bytes: &[u8]) -> i32 {
        if bytes.len() > RESULT_SIZE {
            return -2;
        }
        // Each export finishes synchronously before the host touches linear memory again.
        unsafe { ptr::copy_nonoverlapping(bytes.as_ptr(), result_ptr(), bytes.len()) };
        bytes.len() as i32
    }

    #[unsafe(no_mangle)]
    extern "C" fn encode(domain_len: usize, kind: u16, ecs_len: usize) -> i32 {
        let Some(total_len) = domain_len
            .checked_add(ecs_len)
            .filter(|len| *len <= ARGUMENTS_SIZE)
        else {
            return -2;
        };
        // The checked length stays inside ARGUMENTS, which the host filled before this call.
        let arguments = unsafe { slice::from_raw_parts(arguments_ptr(), total_len) };
        let (domain, ecs) = arguments.split_at(domain_len);
        let ecs: Option<IpAddr> = if ecs.is_empty() {
            None
        } else {
            let Some(address) = str::from_utf8(ecs).ok().and_then(|text| text.parse().ok()) else {
                return -5;
            };
            Some(address)
        };

        match dns::query(domain, kind, ecs) {
            Ok(packet) => write_result(&packet),
            Err(_) => -2,
        }
    }

    #[unsafe(no_mangle)]
    extern "C" fn decode(domain_len: usize, kind: u16, packet_len: usize) -> i32 {
        if domain_len > ARGUMENTS_SIZE || packet_len > dns::MAX_PACKET {
            return -2;
        }

        // These disjoint buffers are borrowed only until the synchronous decode finishes.
        let domain = unsafe { slice::from_raw_parts(arguments_ptr(), domain_len) };
        let packet = unsafe { slice::from_raw_parts(packet_ptr(), packet_len) };
        match dns::response(packet, domain, kind) {
            Ok(Answer::NoData) => 0,
            Ok(Answer::NxDomain) => -1,
            Ok(Answer::Addresses { addresses, ttl }) => {
                let mut json = format!("{{\"ttl\":{ttl},\"addresses\":[");
                for (index, address) in addresses.iter().enumerate() {
                    if index != 0 {
                        json.push(',');
                    }
                    write!(json, "\"{address}\"").expect("writing to a String cannot fail");
                }
                json.push_str("]}");
                write_result(json.as_bytes())
            }
            Err(Error::Malformed) => -2,
            Err(Error::MismatchedQuestion) => -3,
            Err(Error::Truncated) => -4,
            Err(Error::Rcode(rcode)) => -4096 - i32::from(rcode),
        }
    }
}
