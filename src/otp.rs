//! One-time codes (RFC 6238), from a key or an `otpauth://` address.

use hmac::{Hmac, Mac};
use zeroize::Zeroizing;

#[derive(PartialEq)]
enum Hash {
    Sha1,
    Sha256,
    Sha512,
}

#[derive(PartialEq)]
pub struct Otp {
    key: Zeroizing<Vec<u8>>,
    hash: Hash,
    digits: u32,
    period: u64,
    steam: bool,
}

fn base32(text: &str) -> Option<Zeroizing<Vec<u8>>> {
    let (mut out, mut have, mut bits) = (Zeroizing::new(Vec::new()), 0u32, 0);
    for c in text.chars().filter(|c| !matches!(c, ' ' | '-' | '=')) {
        let v = match c.to_ascii_uppercase() {
            c @ 'A'..='Z' => c as u32 - 'A' as u32,
            c @ '2'..='7' => c as u32 - '2' as u32 + 26,
            _ => return None,
        };
        have = have << 5 | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((have >> bits) as u8);
            have &= (1 << bits) - 1;
        }
    }
    (!out.is_empty()).then_some(out)
}

impl Otp {
    pub fn parse(text: &str) -> Option<Otp> {
        let text = text.trim();
        let mut o = Otp { key: Zeroizing::default(), hash: Hash::Sha1, digits: 6, period: 30, steam: false };
        if let Some(key) = text.strip_prefix("steam://") {
            return Some(Otp { key: base32(key)?, steam: true, digits: 5, ..o });
        }
        if !text.starts_with("otpauth://") {
            o.key = base32(text)?;
            return Some(o);
        }
        let url = url::Url::parse(text).ok()?;
        if url.host_str() != Some("totp") {
            return None;
        }
        for (k, v) in url.query_pairs() {
            match (k.to_lowercase().as_str(), v.to_uppercase().as_str()) {
                ("secret", _) => o.key = base32(&v)?,
                ("algorithm", "SHA256") => o.hash = Hash::Sha256,
                ("algorithm", "SHA512") => o.hash = Hash::Sha512,
                ("digits", d) => o.digits = d.parse().ok().filter(|d| (4..=9).contains(d))?,
                ("period", p) => o.period = p.parse().ok().filter(|p| (1..=3600).contains(p))?,
                ("encoder", "STEAM") => (o.steam, o.digits) = (true, 5),
                _ => {}
            }
        }
        (!o.key.is_empty()).then_some(o)
    }

    /// The code at a time (seconds), and how long it still is good.
    pub fn at(&self, time: u64) -> (String, u64) {
        let count = (time / self.period).to_be_bytes();
        macro_rules! mac {
            ($h:ty) => {{
                let mut m = Hmac::<$h>::new_from_slice(&self.key).expect("any length");
                m.update(&count);
                m.finalize().into_bytes().to_vec()
            }};
        }
        let h = match self.hash {
            Hash::Sha1 => mac!(sha1::Sha1),
            Hash::Sha256 => mac!(sha2::Sha256),
            Hash::Sha512 => mac!(sha2::Sha512),
        };
        let at = (h[h.len() - 1] & 15) as usize;
        let mut n = u32::from_be_bytes([h[at] & 127, h[at + 1], h[at + 2], h[at + 3]]);
        let code = if self.steam {
            const LETTERS: &[u8] = b"23456789BCDFGHJKMNPQRTVWXY";
            (0..5).map(|_| {
                let c = LETTERS[n as usize % 26] as char;
                n /= 26;
                c
            }).collect()
        } else {
            format!("{:0w$}", n as u64 % 10u64.pow(self.digits), w = self.digits as usize)
        };
        (code, self.period - time % self.period)
    }

    pub fn now(&self) -> (String, u64) {
        self.at((glib::real_time() / 1_000_000) as u64)
    }

    pub fn period(&self) -> u64 {
        self.period
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The examples of the RFC.
    #[test]
    fn codes() {
        let b32 = |s: &str| {
            let (mut out, mut have, mut bits) = (String::new(), 0u32, 0);
            for b in s.bytes() {
                have = have << 8 | b as u32;
                bits += 8;
                while bits >= 5 {
                    bits -= 5;
                    out.push(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"[(have >> bits) as usize & 31] as char);
                    have &= (1 << bits) - 1;
                }
            }
            if bits > 0 {
                out.push(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"[(have << (5 - bits)) as usize & 31] as char);
            }
            out
        };
        let ten = "1234567890";
        for (hash, key, code) in [("SHA1", ten.repeat(2), "94287082"), ("SHA256", ten.repeat(4)[..32].into(), "46119246"), ("SHA512", ten.repeat(7)[..64].into(), "90693936")] {
            let o = Otp::parse(&format!("otpauth://totp/A:b?secret={}&algorithm={hash}&digits=8&period=30", b32(&key))).unwrap();
            assert_eq!(o.at(59), (code.to_string(), 1));
        }
        assert_eq!(Otp::parse("jbsw y3dp ehpk 3pxp").unwrap().at(0).0, "282760");
        let s = Otp::parse("steam://JBSWY3DPEHPK3PXP").unwrap().at(0).0;
        assert_eq!(s.len(), 5);
        for bad in ["", "1!", "otpauth://hotp/x?secret=JBSW", "otpauth://totp/x", "otpauth://totp/x?secret=JBSW&digits=99", "otpauth://totp/x?secret=JBSW&period=0"] {
            assert!(Otp::parse(bad).is_none(), "{bad}");
        }
    }
}
