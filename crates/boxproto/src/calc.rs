//! The Data Shield calculator VM's guest protocol (plan 52 R52-4): the
//! fixed values and the request line a connection starts with. Tokio-free.
//! The frames after the line are the shield's `calc_proto` frames; this
//! crate does not depend on the shield, so only the line and `PING`'s
//! answer shape live here.

use serde::{Deserialize, Serialize};
use std::io::{self, Read};

/// The protocol name in `PING`'s answer.
pub const PROTO_CALC: &str = "saiife-calc/1";
/// The vsock port the guest listens on (host to guest).
pub const CALC_PORT: u32 = 1100;
/// The guest's calculator socket (the vsock multiplexer's target).
pub const GUEST_CALC_SOCK: &str = "/run/saiife-calc/calc.sock";
/// Where the guest mounts the data disk, read-only.
pub const GUEST_DATA_DIR: &str = "/data";
/// The one file on the data disk; the only snapshot path a job may name.
pub const GUEST_SNAPSHOT: &str = "/data/snapshot.sqlite";
/// At most this many calculator children at once in the guest.
pub const MAX_GUEST_JOBS: usize = 4;
/// The longest request line before the newline.
pub const MAX_REQUEST_LINE: usize = 8;

/// `PING`'s answer frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pong {
    pub proto: String,
    pub calc_job_version: u32,
    /// The guest binary's version.
    pub saiife: String,
    /// The snapshot file is there.
    pub snapshot: bool,
    /// The guest kernel enforces Landlock.
    pub landlock: bool,
}

/// What a connection asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CalcRequest {
    Ping,
    Job,
}

/// Reads the request line (`PING\n` or `JOB\n`) one byte at a time, so no
/// byte of the frame after it is consumed. A longer line, an unknown word,
/// or an end of input before the newline is `InvalidData` or
/// `UnexpectedEof`; the error texts hold no input.
pub fn read_request(r: &mut impl Read) -> io::Result<CalcRequest> {
    let mut line = [0u8; MAX_REQUEST_LINE];
    let mut n = 0;
    loop {
        let mut b = [0u8; 1];
        r.read_exact(&mut b)?;
        if b[0] == b'\n' {
            break;
        }
        if n == MAX_REQUEST_LINE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the request line is too long",
            ));
        }
        line[n] = b[0];
        n += 1;
    }
    match &line[..n] {
        b"PING" => Ok(CalcRequest::Ping),
        b"JOB" => Ok(CalcRequest::Job),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unknown request",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(b: &[u8]) -> io::Result<CalcRequest> {
        let mut r = b;
        read_request(&mut r)
    }

    #[test]
    fn read_request_lines() {
        assert_eq!(req(b"PING\n").unwrap(), CalcRequest::Ping);
        assert_eq!(req(b"JOB\n").unwrap(), CalcRequest::Job);
        assert!(req(b"HELLO\n").is_err());
        assert!(req(b"ping\n").is_err());
        assert!(req(b"PING\r\n").is_err());
        assert!(req(b"\n").is_err());
        // Nine bytes before the newline: too long, even if it ends in one.
        assert!(req(b"JOBJOBJOB\n").is_err());
        assert!(req(b"JOBJOBJOBJOB").is_err());
        // No newline before the end of input.
        assert_eq!(
            req(b"PING").unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
        assert!(req(b"").is_err());
    }

    #[test]
    fn read_request_leaves_the_frame() {
        let mut r: &[u8] = b"JOB\n\x00\x00\x00\x02{}";
        assert_eq!(read_request(&mut r).unwrap(), CalcRequest::Job);
        assert_eq!(r, b"\x00\x00\x00\x02{}");
    }

    #[test]
    fn pong_round_trips_and_refuses_extra_fields() {
        let p = Pong {
            proto: PROTO_CALC.into(),
            calc_job_version: 1,
            saiife: "0.0.0".into(),
            snapshot: true,
            landlock: false,
        };
        let s = serde_json::to_string(&p).unwrap();
        assert_eq!(serde_json::from_str::<Pong>(&s).unwrap(), p);
        let extra = s.replacen('{', "{\"x\":1,", 1);
        assert!(serde_json::from_str::<Pong>(&extra).is_err());
    }
}
