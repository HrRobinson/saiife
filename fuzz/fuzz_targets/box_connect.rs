#![no_main]
use libfuzzer_sys::fuzz_target;

// The whole input is the head a box guest sends on its CONNECT proxy port
// (normally `CONNECT host:port HTTP/1.1\r\n...\r\n\r\n`). Its first 4 and
// first 16 bytes are also read as an IPv4 and an IPv6 address for
// `egress::public`.
//
// `box_gateway` is unix-only; elsewhere the target does nothing.

#[cfg(unix)]
fn run(data: &[u8]) {
    use saiife_boxes::template::EgressRule;
    use saiife_daemon::box_gateway::egress::{allowed, parse_connect, public};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    if let Ok((host, port)) = parse_connect(data) {
        assert_ne!(port, 0);
        assert!(!host.is_empty() && host.len() <= 253, "{host:?}");
        assert!(!host.ends_with('.'), "{host:?}");
        assert_eq!(host, host.to_ascii_lowercase());
        assert!(host.parse::<IpAddr>().is_err(), "{host:?}");
        for label in host.split('.') {
            let b = label.as_bytes();
            assert!(!b.is_empty() && b.len() <= 63, "{host:?}");
            assert!(b[0] != b'-' && b[b.len() - 1] != b'-', "{host:?}");
            assert!(
                b.iter()
                    .all(|c| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'-')),
                "{host:?}"
            );
        }
        // The last label is never numeric (a URL parser would read IPv4).
        let last = host.rsplit('.').next().unwrap_or("");
        assert!(!last.bytes().all(|b| b.is_ascii_digit()), "{host:?}");
        assert!(
            !last
                .strip_prefix("0x")
                .is_some_and(|h| h.bytes().all(|b| b.is_ascii_hexdigit())),
            "{host:?}"
        );
        // The name parses again to itself, through the same entry point.
        let again = format!("CONNECT {host}:{port} HTTP/1.1\r\n\r\n");
        assert_eq!(parse_connect(again.as_bytes()), Ok((host.clone(), port)));

        // An exact rule for the parsed name and port allows it; another
        // port does not.
        let rule = |h: &str, p: u16| EgressRule {
            host: h.to_string(),
            port: p,
        };
        assert!(allowed(&[rule(&host, port)], &host, port), "{host:?}");
        assert!(!allowed(&[rule(&host, port ^ 1)], &host, port), "{host:?}");
        // `*.<name>` never allows the name itself.
        assert!(!allowed(&[rule(&format!("*.{host}"), port)], &host, port));
        // `*.<parent>` allows it when the parent has at least two labels.
        if let Some((_, parent)) = host.split_once('.') {
            let ok = allowed(&[rule(&format!("*.{parent}"), port)], &host, port);
            assert_eq!(ok, parent.split('.').count() >= 2, "{host:?}");
        }
    }

    // Embedded IPv4 forms are judged by their IPv4 address.
    if let Some(b) = data.get(..4) {
        let a = Ipv4Addr::new(b[0], b[1], b[2], b[3]);
        let p = public(&IpAddr::V4(a));
        assert_eq!(public(&IpAddr::V6(a.to_ipv6_mapped())), p, "{a}");
        let [x, y, z, w] = a.octets();
        let six_to_four = Ipv6Addr::new(
            0x2002,
            u16::from_be_bytes([x, y]),
            u16::from_be_bytes([z, w]),
            0,
            0,
            0,
            0,
            1,
        );
        assert_eq!(public(&IpAddr::V6(six_to_four)), p, "{a}");
    }
    if let Some(b) = data.get(..16) {
        let a = Ipv6Addr::from(<[u8; 16]>::try_from(b).expect("16 bytes"));
        let _ = public(&IpAddr::V6(a));
    }
}

#[cfg(not(unix))]
fn run(_data: &[u8]) {}

fuzz_target!(|data: &[u8]| run(data));
