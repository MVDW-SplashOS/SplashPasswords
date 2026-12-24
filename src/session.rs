//! How secrets go over the bus: as they are, or encrypted for one client
//! (Diffie-Hellman in the second Oakley group, HKDF, AES-128-CBC), so that who
//! watches the bus does not see them.

use aes::cipher::{block_padding::Pkcs7, BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use num_bigint::BigUint;
use zeroize::Zeroizing;

pub const PLAIN: &str = "plain";
pub const DH: &str = "dh-ietf1024-sha256-aes128-cbc-pkcs7";

const PRIME: &[u8] = b"FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF";

pub enum Session {
    Plain,
    Encrypted(Zeroizing<[u8; 16]>),
}

fn padded(n: &BigUint) -> Zeroizing<[u8; 128]> {
    let (mut out, bytes) = (Zeroizing::new([0; 128]), Zeroizing::new(n.to_bytes_be()));
    out[128 - bytes.len()..].copy_from_slice(&bytes);
    out
}

fn key(shared: &BigUint) -> Zeroizing<[u8; 16]> {
    let mut key = Zeroizing::new([0; 16]);
    hkdf::Hkdf::<sha2::Sha256>::new(None, &*padded(shared)).expand(&[], &mut *key).expect("short enough");
    key
}

impl Session {
    /// Their public key; ours, and the session.
    pub fn agree(theirs: &[u8]) -> Option<(Vec<u8>, Session)> {
        let prime = BigUint::parse_bytes(PRIME, 16).expect("a number");
        let theirs = BigUint::from_bytes_be(theirs);
        // (1 and p-1 would give a key that anybody knows)
        if theirs <= BigUint::from(1u8) || theirs >= &prime - 1u8 {
            return None;
        }
        let mine = BigUint::from_bytes_be(&*Zeroizing::new(crate::vault::random::<128>())) % &prime;
        let public = BigUint::from(2u8).modpow(&mine, &prime);
        Some((padded(&public).to_vec(), Session::Encrypted(key(&theirs.modpow(&mine, &prime)))))
    }

    /// (parameters, value)
    pub fn seal(&self, secret: &[u8]) -> (Vec<u8>, Vec<u8>) {
        match self {
            Session::Plain => (Vec::new(), secret.to_vec()),
            Session::Encrypted(key) => {
                let iv = crate::vault::random::<16>();
                let sealed = cbc::Encryptor::<aes::Aes128>::new((&**key).into(), &iv.into()).encrypt_padded_vec_mut::<Pkcs7>(secret);
                (iv.to_vec(), sealed)
            }
        }
    }

    pub fn open(&self, iv: &[u8], value: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        match self {
            Session::Plain => Some(Zeroizing::new(value.to_vec())),
            Session::Encrypted(key) => {
                let iv: [u8; 16] = iv.try_into().ok()?;
                cbc::Decryptor::<aes::Aes128>::new((&**key).into(), &iv.into()).decrypt_padded_vec_mut::<Pkcs7>(value).ok().map(Zeroizing::new)
            }
        }
    }
}

#[test]
fn agrees() {
    let prime = BigUint::parse_bytes(PRIME, 16).unwrap();
    let mine = BigUint::from(987654321u64);
    let public = BigUint::from(2u8).modpow(&mine, &prime);
    let (theirs, s) = Session::agree(&public.to_bytes_be()).unwrap();
    let me = Session::Encrypted(key(&BigUint::from_bytes_be(&theirs).modpow(&mine, &prime)));
    let (iv, sealed) = s.seal("geheim é".as_bytes());
    assert_ne!(sealed, "geheim é".as_bytes());
    assert_eq!(me.open(&iv, &sealed).unwrap().as_slice(), "geheim é".as_bytes());
    assert!(me.open(b"short", &sealed).is_none() && me.open(&iv, b"x").is_none());
    assert!(Session::agree(&[1]).is_none() && Session::agree(&(&prime - 1u8).to_bytes_be()).is_none() && Session::agree(&[]).is_none());
}
