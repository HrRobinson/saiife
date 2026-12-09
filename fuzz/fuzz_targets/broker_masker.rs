#![no_main]
use libfuzzer_sys::fuzz_target;
use saiife_broker::mask::{Carry, Masker, MASK};
use saiife_broker::oauth2;

// Byte 0: seed for the chunk sizes of the streaming pass. Then line 1: the
// vault values, `;`-separated (UTF-8). The rest: the body (raw bytes). The
// whole input after byte 0 also goes to `oauth2::parse_token`.

/// `mask::MIN_VALUE_LEN` is private; values shorter than this are skipped.
const MIN_VALUE_LEN: usize = 4;

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

/// Collapse adjacent `[MASKED][MASKED]` into one: `apply_spans` merges
/// touching spans into one mask, but the streaming pass emits one mask per
/// side of a cut that falls exactly between two touching spans.
fn collapse(b: &[u8]) -> Vec<u8> {
    let two: Vec<u8> = [MASK.as_bytes(), MASK.as_bytes()].concat();
    let mut out = b.to_vec();
    loop {
        let Some(i) = out.windows(two.len()).position(|w| w == two.as_slice()) else {
            return out;
        };
        out.drain(i..i + MASK.len());
    }
}

thread_local! {
    static CACHE: std::cell::RefCell<Vec<(Vec<String>, std::rc::Rc<Masker>)>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

fn cached(values: &[&str]) -> std::rc::Rc<Masker> {
    CACHE.with(|c| {
        let mut c = c.borrow_mut();
        if let Some(i) = c
            .iter()
            .position(|(k, _)| k.iter().map(String::as_str).eq(values.iter().copied()))
        {
            let hit = c.remove(i);
            let m = hit.1.clone();
            c.push(hit);
            return m;
        }
        let m = std::rc::Rc::new(Masker::new(values));
        if c.len() == 16 {
            c.remove(0);
        }
        c.push((values.iter().map(|v| v.to_string()).collect(), m.clone()));
        m
    })
}

fn run(data: &[u8]) {
    let Some((&seed, rest)) = data.split_first() else {
        return;
    };

    // oauth2::parse_token: never panics; an accepted token is usable.
    for (host, req) in [("example.my.salesforce.com", false), ("example.com", true)] {
        if let Ok(t) = oauth2::parse_token(rest, host, req) {
            let usable = |s: &str| {
                (4..=8 * 1024).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_graphic())
            };
            assert!(usable(&t.access));
            assert!(t.refresh.as_deref().is_none_or(|r| usable(r)));
            assert!(t.ttl <= std::time::Duration::from_secs(24 * 3600));
        }
    }

    let (head, body) = match rest.iter().position(|&b| b == b'\n') {
        Some(i) => (&rest[..i], &rest[i + 1..]),
        None => (rest, &[][..]),
    };
    let Ok(head) = std::str::from_utf8(head) else {
        return;
    };
    // Bound the automaton: a handful of short values.
    let values: Vec<&str> = head.split(';').take(8).filter(|v| v.len() <= 64).collect();
    // Building a Masker compiles its regexes; mutations mostly keep line 1,
    // so reuse the last few. Masker has no state between calls.
    let masker = cached(&values);

    let whole = masker.mask_bytes(body);

    // Streaming: fuzz-chosen read sizes through a `Carry`, exactly as
    // `saiife-cli`'s `pump` does.
    let mut x = u32::from(seed) | 0x100;
    let max_read = masker.max_span().max(8) * 2;
    let bound = masker.max_span().saturating_sub(1) + 11;
    let mut carry = Carry::default();
    let mut streamed: Vec<u8> = Vec::new();
    let mut pos = 0;
    while pos < body.len() {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        // Reads of 0 bytes too: a step that can write nothing keeps its carry.
        let n = ((x as usize) % max_read).min(body.len() - pos);
        streamed.extend(masker.mask_chunk(&mut carry, &body[pos..pos + n], false));
        pos += n;
        // Documented bound: at most max_span() - 1 bytes plus one escape.
        assert!(carry.held() <= bound, "held {} > {bound}", carry.held());
    }
    streamed.extend(masker.mask_chunk(&mut carry, &[], true));
    assert_eq!(carry.held(), 0, "nothing is held after the last step");

    // No value survives raw in either output. A value sharing a byte with
    // `[MASKED]` can be formed anew across an inserted mask, so only values
    // disjoint from it are checked.
    for v in &values {
        let v = v.as_bytes();
        if v.len() < MIN_VALUE_LEN || v.iter().any(|b| MASK.as_bytes().contains(b)) {
            continue;
        }
        assert!(!contains(&whole, v), "value left in mask_bytes output");
        assert!(!contains(&streamed, v), "value left in streamed output");
    }

    // Without a backslash only the raw view is scanned, and every span is at
    // most max_span long, so streaming finds exactly the whole pass's spans.
    // (With a backslash a cut may split an escape, and the JSON-unescaped view
    // of a chunk differs from the whole's, so equality is not guaranteed.)
    if !body.contains(&b'\\') {
        assert_eq!(collapse(&streamed), collapse(&whole), "streamed != whole");
    }

    // mask_text never panics on text.
    if let Ok(s) = std::str::from_utf8(body) {
        let _ = masker.mask_text(s);
    }
}

fuzz_target!(|data: &[u8]| run(data));
