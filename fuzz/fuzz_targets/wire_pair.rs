#![no_main]
use libfuzzer_sys::fuzz_target;
use saiife_wire::device::DeviceList;
use saiife_wire::pair::{fragment, parse_fragment, PairOffer};
use saiife_wire::sig::machine_id_of;

// The whole input goes to both parsers: as UTF-8 text to
// `pair::parse_fragment` (the QR/link fragment), and as raw bytes to
// `device::DeviceList::parse` (the paired-device file).

fn offer(t: &(String, [u8; 32], String, [u8; 65])) -> PairOffer {
    PairOffer {
        pair_id: t.0.clone(),
        secret: t.1,
        machine_id: t.2.clone(),
        machine_pub: t.3,
        expires_at: 0,
        owner_user: String::new(),
        label_hint: None,
    }
}

fn run(data: &[u8]) {
    if let Ok(s) = std::str::from_utf8(data) {
        if let Ok(t) = parse_fragment(s) {
            assert_eq!(machine_id_of(&t.3), t.2);
            // `fragment` is the inverse: it parses back to the same offer,
            // and is a fixed point from then on.
            let frag = fragment(&offer(&t));
            let back = parse_fragment(&frag).expect("fragment() output parses");
            assert_eq!(back, t);
            assert_eq!(fragment(&offer(&back)), frag);
        }
    }

    if let Ok(list) = DeviceList::parse(data) {
        assert_eq!(list.v, 1);
        let bytes = list.to_bytes();
        let back = DeviceList::parse(&bytes).expect("to_bytes() output parses");
        assert_eq!(back.v, 1);
        // Sorted by id, ids unique, same devices.
        assert!(back.devices.windows(2).all(|w| w[0].id < w[1].id));
        let mut want = list.devices.clone();
        want.sort_by(|a, b| a.id.cmp(&b.id));
        assert_eq!(back.devices, want);
        assert_eq!(back.to_bytes(), bytes);
    }
}

fuzz_target!(|data: &[u8]| run(data));
