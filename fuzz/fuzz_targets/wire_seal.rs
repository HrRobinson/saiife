#![no_main]
use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use ring::rand::SystemRandom;
use saiife_wire::seal::{
    BrowserChannel, Channel, MachineHandshake, SealBinding, TestBrowserEnd, MACHINE_HELLO_DOMAIN,
};
use saiife_wire::sig::{device_id_of, is_p256_point, MachineKey, TestDevice};

// Byte 0: bit 0 picks the mode, bit 1 a device-bound (set) or pairing
// session (mode 0 only).
//
// Mode 0, a session script. The rest is ops `[op, len, len bytes]` (the
// chunk is cut short at the end of the input), against a real machine
// `Channel` and `BrowserChannel` pair:
//   0 the chunk goes to the machine's `open` as is
//   1 the browser seals the chunk, the machine opens it
//   2 one of the browser's earlier sealed messages (chunk[0] picks) goes
//     to the machine again
//   3 the browser seals the chunk and it is lost
//   4 the browser seals the chunk, one bit (chunk[0], chunk[1]) flips,
//     the machine opens it
//   5 the machine seals the chunk, the browser opens it
//   6 the chunk goes to the browser's `open` as is
// A model tracks what must happen: a genuine message opens iff its end is
// alive and its counter is the next expected; anything else fails and
// closes that end for good (seal too).
//
// Mode 1: `MachineHandshake::finish` with browser_eph (65), a flag byte
// (bit 0: a signature, bit 1: a device key), sig (64), device_pub (65).
//
// The keys come from the system RNG: ring's `SecureRandom` is sealed and
// `TestBrowserEnd` draws its own. No outcome below depends on key values.

const MAX_OPS: usize = 64;

static MACHINE: LazyLock<(MachineKey, [u8; 65])> = LazyLock::new(|| {
    let (k, _) = MachineKey::generate(&SystemRandom::new()).unwrap();
    let p = k.public_raw();
    (k, p)
});
static DEVICE: LazyLock<TestDevice> = LazyLock::new(TestDevice::generate);

fn session(bound: bool) -> (Channel, BrowserChannel) {
    let rng = SystemRandom::new();
    let (mk, mpub) = &*MACHINE;
    let device = bound.then(|| &*DEVICE);
    let binding = match device {
        Some(d) => SealBinding::Device(d.device_id()),
        None => SealBinding::Pair("p-fuzz".into()),
    };
    let mh = MachineHandshake::new(&rng).unwrap();
    let machine_sig = mk.sign(MACHINE_HELLO_DOMAIN, &mh.to_sign(&binding), &rng);
    let be = TestBrowserEnd::new(device);
    let bsig = be.sign_handshake(&mh.session_id(), &mh.eph_pub());
    let beph = be.eph_pub();
    let (meph, sid) = (mh.eph_pub(), mh.session_id());
    let dpub = device.map(|d| d.public_raw());
    let ch = mh.finish(&beph, bsig.as_ref(), dpub.as_ref()).unwrap();
    assert_eq!(ch.pairing_only(), !bound);
    let bc = be
        .finish(&meph, &sid, &machine_sig, mpub, &binding)
        .unwrap();
    (ch, bc)
}

/// One end in the model: closed or not, and the next counter it expects.
#[derive(Default)]
struct End {
    dead: bool,
    next_rx: u64,
}

fn counter_of(sealed: &[u8]) -> u64 {
    u64::from_be_bytes(sealed[..8].try_into().unwrap())
}

fn script(bound: bool, mut rest: &[u8]) {
    let (mut m, mut b) = session(bound);
    let (mut me, mut be) = (End::default(), End::default());
    let mut sent: Vec<Vec<u8>> = Vec::new();

    // A genuine browser message reaches the machine.
    let deliver = |m: &mut Channel, me: &mut End, sealed: &[u8], want: Option<&[u8]>| {
        let ok = !me.dead && counter_of(sealed) == me.next_rx && want.is_some();
        match m.open(sealed) {
            Ok(p) => {
                assert!(ok, "machine opened a message it must refuse");
                assert_eq!(Some(p.as_slice()), want);
                me.next_rx += 1;
            }
            Err(_) => {
                assert!(!ok, "machine refused a genuine in-order message");
                me.dead = true;
            }
        }
    };

    for _ in 0..MAX_OPS {
        let [op, len, tail @ ..] = rest else { break };
        let n = (*len as usize).min(tail.len());
        let (chunk, next) = tail.split_at(n);
        rest = next;
        match op % 7 {
            0 => {
                assert!(m.open(chunk).is_err(), "machine opened fuzz bytes");
                me.dead = true;
            }
            1 | 3 | 4 => match b.seal(chunk) {
                Ok(s) => {
                    assert!(!be.dead, "a closed browser end sealed");
                    sent.push(s.clone());
                    match op % 7 {
                        1 => deliver(&mut m, &mut me, &s, Some(chunk)),
                        4 => {
                            let mut t = s;
                            let i = chunk.first().map_or(0, |&x| x as usize) % t.len();
                            let bit = chunk.get(1).map_or(0, |&x| x % 8);
                            t[i] ^= 1 << bit;
                            deliver(&mut m, &mut me, &t, None);
                        }
                        _ => {}
                    }
                }
                Err(_) => assert!(be.dead, "a live browser end refused to seal"),
            },
            2 => {
                if !sent.is_empty() {
                    let i = chunk.first().map_or(0, |&x| x as usize) % sent.len();
                    let s = sent[i].clone();
                    // A message lost earlier (op 3) may still be the next
                    // one; anything already delivered is a replay.
                    let ok = !me.dead && counter_of(&s) == me.next_rx;
                    match m.open(&s) {
                        Ok(_) => {
                            assert!(ok, "machine accepted a replay");
                            me.next_rx += 1;
                        }
                        Err(_) => {
                            assert!(!ok, "machine refused the next genuine message");
                            me.dead = true;
                        }
                    }
                }
            }
            5 => match m.seal(chunk) {
                Ok(s) => {
                    assert!(!me.dead, "a closed machine end sealed");
                    // The machine-to-browser path carries only genuine
                    // messages in order, so only a closed browser end refuses.
                    assert!(be.dead || counter_of(&s) == be.next_rx);
                    match b.open(&s) {
                        Ok(p) => {
                            assert!(!be.dead, "a closed browser end opened");
                            assert_eq!(p, chunk);
                            be.next_rx += 1;
                        }
                        Err(_) => assert!(be.dead, "browser refused a genuine in-order message"),
                    }
                }
                Err(_) => assert!(me.dead, "a live machine end refused to seal"),
            },
            _ => {
                assert!(b.open(chunk).is_err(), "browser opened fuzz bytes");
                be.dead = true;
            }
        }
    }
}

fn handshake(rest: &[u8]) {
    let Some((eph, rest)) = rest.split_first_chunk::<65>() else {
        return;
    };
    let Some((&flags, rest)) = rest.split_first() else {
        return;
    };
    let mut sig = [0u8; 64];
    let mut dpub = [0u8; 65];
    let n = rest.len().min(64);
    sig[..n].copy_from_slice(&rest[..n]);
    let rest = &rest[n..];
    let n = rest.len().min(65);
    dpub[..n].copy_from_slice(&rest[..n]);

    let mh = MachineHandshake::new(&SystemRandom::new()).unwrap();
    let s = (flags & 1 != 0).then_some(&sig);
    let p = (flags & 2 != 0).then_some(&dpub);
    let r = mh.finish(eph, s, p);
    match (s, p) {
        (None, None) => {
            assert_eq!(r.is_ok(), is_p256_point(eph));
            if let Ok(ch) = r {
                assert!(ch.pairing_only());
                assert_eq!(ch.device_id(), None);
            }
        }
        (Some(_), Some(pk)) => {
            if let Ok(ch) = r {
                assert!(!ch.pairing_only());
                assert_eq!(ch.device_id(), Some(device_id_of(pk).as_str()));
            }
        }
        // A signature and a device key go together.
        _ => assert!(r.is_err()),
    }
}

fn run(data: &[u8]) {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    if mode & 1 == 0 {
        script(mode & 2 != 0, rest);
    } else {
        handshake(rest);
    }
}

fuzz_target!(|data: &[u8]| run(data));
