//! Primitives anciennes (`legacy`) par l'interface publique : FIPS 180-4
//! (SHA-1), RFC 2202 (HMAC-SHA1), RFC 6070 et IEEE 802.11 annexe J.4
//! (PBKDF2-HMAC-SHA1), RFC 3394 § 4.1 et 4.6 (AES key wrap), et les refus.
//! Wycheproof est rejoué dans la crate (`src/vecteurs/wycheproof.rs`).
//! Aucune clé réelle : des vecteurs publics.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
#![cfg(feature = "legacy")]

#[allow(dead_code)]
mod commun;

use commun::hex;
use onyx_crypto::legacy::{self, Protocol};
use onyx_crypto::{CryptoError, Key16, Key32};

const P: Protocol = Protocol::Wpa2;

#[test]
fn sha1_fips_180_4() {
    let cases: [(&[u8], &str); 3] = [
        (b"", "da39a3ee5e6b4b0d3255bfef95601890afd80709"),
        (b"abc", "a9993e364706816aba3e25717850c26c9cd0d89d"),
        (
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
            "84983e441c3bd26ebaae4aa1f95129e5e54670f1",
        ),
    ];
    for (message, expected) in cases {
        assert_eq!(legacy::sha1(P, &[message]).to_vec(), hex(expected));
    }
}

/// Le million de « a » de FIPS 180-4 (ignoré sous Miri, voir
/// scripts/miri-ignores.txt).
#[test]
#[cfg_attr(miri, ignore)]
fn sha1_fips_180_4_million_a() {
    let million = vec![b'a'; 1_000_000];
    assert_eq!(
        legacy::sha1(P, &[&million]).to_vec(),
        hex("34aa973cd4c4daa4f61eeb2bdbad27316534016f")
    );
}

#[test]
fn sha1_of_parts_is_sha1_of_the_concatenation() {
    assert_eq!(
        legacy::sha1(P, &[b"a", b"", b"bc"]),
        legacy::sha1(P, &[b"abc"])
    );
}

fn rfc2202() -> [(Vec<u8>, Vec<u8>, &'static str); 5] {
    [
        (
            vec![0x0b; 20],
            b"Hi There".to_vec(),
            "b617318655057264e28bc0b6fb378c8ef146be00",
        ),
        (
            b"Jefe".to_vec(),
            b"what do ya want for nothing?".to_vec(),
            "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79",
        ),
        (
            vec![0xaa; 20],
            vec![0xdd; 50],
            "125d7342b9ac11cd91a39af48aa17b4f63f175d3",
        ),
        (
            vec![0xaa; 80],
            b"Test Using Larger Than Block-Size Key - Hash Key First".to_vec(),
            "aa4ae5e15272d00e95705637ce8a3b55ed402112",
        ),
        (
            vec![0xaa; 80],
            b"Test Using Larger Than Block-Size Key and Larger Than One Block-Size Data".to_vec(),
            "e8e99d0f45237d786d6bbaa7965c7808bbff1a91",
        ),
    ]
}

#[test]
fn hmac_sha1_rfc_2202() {
    for (key, data, expected) in rfc2202() {
        assert_eq!(legacy::hmac_sha1(P, &key, &[&data]).to_vec(), hex(expected));
        legacy::hmac_sha1_verify(P, &key, &[&data], &hex(expected)).unwrap();
    }
}

#[test]
fn hmac_sha1_verify_checks_every_byte_of_a_truncated_tag() {
    let key: &[u8] = b"Jefe";
    let parts: [&[u8]; 1] = [b"what do ya want for nothing?"];
    let tag = legacy::hmac_sha1(P, key, &parts);
    // Sous Miri, les deux longueurs extrêmes seulement (10 et 20 octets),
    // chaque octet compris ; toutes hors Miri.
    let lengths: Vec<usize> = if cfg!(miri) {
        vec![legacy::MIN_TRUNCATED_TAG, legacy::SHA1_LEN]
    } else {
        (legacy::MIN_TRUNCATED_TAG..=legacy::SHA1_LEN).collect()
    };
    for len in lengths {
        legacy::hmac_sha1_verify(P, key, &parts, &tag[..len]).unwrap();
        for i in 0..len {
            let mut wrong = tag;
            wrong[i] ^= 1;
            assert_eq!(
                legacy::hmac_sha1_verify(P, key, &parts, &wrong[..len]),
                Err(CryptoError::Authentication)
            );
        }
    }
    // Trop courte (rien ne serait prouvé) ou trop longue.
    for len in 0..legacy::MIN_TRUNCATED_TAG {
        assert_eq!(
            legacy::hmac_sha1_verify(P, key, &parts, &tag[..len]),
            Err(CryptoError::Authentication)
        );
    }
    let mut long = tag.to_vec();
    long.push(0);
    assert_eq!(
        legacy::hmac_sha1_verify(P, key, &parts, &long),
        Err(CryptoError::Authentication)
    );
    // Autre clé, autre message.
    assert!(legacy::hmac_sha1_verify(P, b"Jeff", &parts, &tag).is_err());
    assert!(legacy::hmac_sha1_verify(P, key, &[b"what do ya want for nothing!"], &tag).is_err());
}

/// RFC 6070 : la sortie de 32 octets commence par celle du vecteur
/// (PBKDF2 concatène T1 ‖ T2 ‖ … : une sortie plus longue prolonge la plus
/// courte). Le cas à 16 777 216 tours est rejoué par Wycheproof.
/// Plus grand nombre de tours de PBKDF2 joué sous Miri.
const MIRI_MAX_ROUNDS: u32 = 64;

#[test]
fn pbkdf2_hmac_sha1_rfc_6070() {
    let cases: [(&[u8], &[u8], u32, &str); 4] = [
        (
            b"password",
            b"salt",
            1,
            "0c60c80f961f0e71f3a9b524af6012062fe037a6",
        ),
        (
            b"password",
            b"salt",
            2,
            "ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957",
        ),
        (
            b"password",
            b"salt",
            4096,
            "4b007901b765489abead49d926f721d065a429c1",
        ),
        (
            b"passwordPASSWORDpassword",
            b"saltSALTsaltSALTsaltSALTsaltSALTsalt",
            4096,
            "3d2eec4fe41c849b80c8d83662c0e44a8b291a964cf2f07038",
        ),
    ];
    for (password, salt, rounds, expected) in cases {
        // Sous Miri, 4 096 tours dépassent le plafond de 600 s : les cas à
        // 1 et 2 tours y passent, tous hors Miri.
        if cfg!(miri) && rounds > MIRI_MAX_ROUNDS {
            continue;
        }
        let expected = hex(expected);
        let key = legacy::pbkdf2_hmac_sha1(P, password, salt, rounds).unwrap();
        assert_eq!(&key.expose()[..expected.len()], &expected[..]);
    }
}

/// IEEE 802.11-2020, annexe J.4.2 : PSK de WPA2 (phrase secrète, SSID,
/// 4 096 tours, 32 octets), recoupés par OpenSSL.
#[test]
#[cfg_attr(miri, ignore = "raison écrite dans scripts/miri-ignores.txt")]
fn pbkdf2_hmac_sha1_ieee_802_11_psk() {
    let cases: [(&[u8], &[u8], &str); 2] = [
        (
            b"password",
            b"IEEE",
            "f42c6fc52df0ebef9ebb4b90b38a5f902e83fe1b135a70e23aed762e9710a12e",
        ),
        (
            b"ThisIsAPassword",
            b"ThisIsASSID",
            "0dc0d6eb90555ed6419756b9a15ec3e3209b63df707dd508d14581f8982721af",
        ),
    ];
    for (passphrase, ssid, expected) in cases {
        let psk = legacy::pbkdf2_hmac_sha1(P, passphrase, ssid, 4096).unwrap();
        assert_eq!(psk.expose().to_vec(), hex(expected));
    }
}

#[test]
fn pbkdf2_refuses_an_empty_passphrase_or_zero_rounds() {
    assert_eq!(
        legacy::pbkdf2_hmac_sha1(P, b"", b"salt", 4096).unwrap_err(),
        CryptoError::EmptyPassphrase
    );
    assert_eq!(
        legacy::pbkdf2_hmac_sha1(P, b"password", b"salt", 0).unwrap_err(),
        CryptoError::KdfParams
    );
}

fn key16(s: &str) -> Key16 {
    Key16::from_bytes(hex(s).try_into().unwrap())
}

fn key32(s: &str) -> Key32 {
    Key32::from_bytes(hex(s).try_into().unwrap())
}

/// RFC 3394, § 4.1 (128 bits sous une clé de 128 bits) et § 4.6 (256 bits
/// sous une clé de 256 bits).
#[test]
fn aes_key_wrap_rfc_3394() {
    let kek = key16("000102030405060708090A0B0C0D0E0F");
    let key = hex("00112233445566778899AABBCCDDEEFF");
    let wrapped = hex("1FA68B0A8112B447AEF34BD8FB5A7B829D3E862371D2CFE5");
    assert_eq!(legacy::aes128_wrap(P, &kek, &key).unwrap(), wrapped);
    assert_eq!(
        legacy::aes128_unwrap(P, &kek, &wrapped).unwrap().expose(),
        &key[..]
    );

    let kek = key32("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F");
    let key = hex("00112233445566778899AABBCCDDEEFF000102030405060708090A0B0C0D0E0F");
    let wrapped =
        hex("28C9F404C4B810F4CBCCB35CFB87F8263F5786E2D80ED326CBC7F0E71A99F43BFB988B9B7A02DD21");
    assert_eq!(legacy::aes256_wrap(P, &kek, &key).unwrap(), wrapped);
    assert_eq!(
        legacy::aes256_unwrap(P, &kek, &wrapped).unwrap().expose(),
        &key[..]
    );
}

/// Pas des bits modifiés sous Miri.
const MIRI_BIT_STRIDE: usize = if cfg!(miri) { 13 } else { 1 };

#[test]
fn aes_key_unwrap_refuses_any_modified_bit() {
    let kek = key16("000102030405060708090A0B0C0D0E0F");
    let wrapped = legacy::aes128_wrap(P, &kek, &[7; 32]).unwrap();
    // Sous Miri, un bit sur `MIRI_BIT_STRIDE` (13, premier avec 8 : chaque
    // position dans l'octet est touchée, dans 25 octets sur 40), pour rester
    // loin du plafond de 600 s de la CI ; tous les 320 hors Miri.
    for i in (0..wrapped.len() * 8).step_by(MIRI_BIT_STRIDE) {
        let mut bad = wrapped.clone();
        bad[i / 8] ^= 1 << (i % 8);
        assert_eq!(
            legacy::aes128_unwrap(P, &kek, &bad).unwrap_err(),
            CryptoError::Authentication,
            "bit {i}"
        );
    }
    let other = key16("0F0E0D0C0B0A09080706050403020100");
    assert_eq!(
        legacy::aes128_unwrap(P, &other, &wrapped).unwrap_err(),
        CryptoError::Authentication
    );
}

#[test]
fn aes_key_wrap_refuses_bad_sizes() {
    let kek = key16("000102030405060708090A0B0C0D0E0F");
    for len in [0, 1, 7, 8, 9, 15, 17, 23, 31] {
        assert_eq!(
            legacy::aes128_wrap(P, &kek, &vec![0; len]).unwrap_err(),
            CryptoError::Length,
            "clé de {len} octets"
        );
    }
    for len in [0, 1, 8, 15, 16, 17, 23, 25, 31] {
        assert_eq!(
            legacy::aes128_unwrap(P, &kek, &vec![0; len]).unwrap_err(),
            CryptoError::Length,
            "enveloppe de {len} octets"
        );
    }
}
