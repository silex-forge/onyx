//! Banc de mesure (0.17.0) : débit de XChaCha20-Poly1305 détaché, coût du
//! balayage de pile par opération, tirage d'un nonce, HKDF et Argon2id au
//! plancher. Rien n'y est vérifié : il mesure et imprime.
//!
//! Sans SIMD, comme sur la cible nue de Silex (moteurs portables) :
//!
//! ```text
//! RUSTFLAGS='--cfg chacha20_backend="soft" --cfg poly1305_backend="soft"' \
//!   cargo run --release --locked -p onyx-crypto --example banc \
//!   --features aead,kdf,password --target-dir target/banc
//! ```
//!
//! Aucune primitive n'emploie d'instruction AES : XChaCha20-Poly1305 n'en a
//! pas l'usage.

// Outil de mesure, pas de code livré : un échec s'y lit en panique.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::hint::black_box;
use std::time::{Duration, Instant};

use onyx_crypto::{
    Domain, EntropySource, Generator, KdfParams, Key32, RandomError, aead, argon, hkdf_sha512,
    scrub_stack,
};

/// Compteur : source de **mesure** seulement, jamais une vraie entropie.
struct Counter(u64);

impl EntropySource for Counter {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
        for chunk in out.chunks_mut(8) {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            let bytes = self.0.to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
        Ok(())
    }
}

/// Durée moyenne d'un appel de `op`, sur au moins `budget`.
fn per_call(budget: Duration, mut op: impl FnMut()) -> Duration {
    for _ in 0..8 {
        op();
    }
    let start = Instant::now();
    let mut n: u32 = 0;
    while start.elapsed() < budget {
        for _ in 0..16 {
            op();
        }
        n += 16;
    }
    start.elapsed() / n
}

fn mib_per_s(bytes: usize, d: Duration) -> f64 {
    bytes as f64 / d.as_secs_f64() / (1024.0 * 1024.0)
}

fn main() {
    let budget = Duration::from_millis(400);
    let backend = if cfg!(chacha20_backend = "soft") {
        "portables (soft)"
    } else {
        "détectés à l'exécution (SIMD possible)"
    };
    println!(
        "onyx-crypto {} — moteurs ChaCha20 {backend}",
        env!("CARGO_PKG_VERSION")
    );
    println!("SCRUB_BYTES = {} octets", onyx_crypto::SCRUB_BYTES);

    let key = Key32::from_bytes([0x5a; 32]);
    let mut rng = Generator::new(Counter(1)).expect("générateur");
    let scrub = per_call(budget, scrub_stack);
    let nonce = per_call(budget, || {
        black_box(aead::Nonce::random(&mut rng).expect("nonce"));
    });
    println!(
        "balayage seul : {:.2} µs ; nonce tiré : {:.2} µs",
        us(scrub),
        us(nonce)
    );
    println!();
    println!(
        "| taille | nonce + seal_detached | open_detached | débit open | part du balayage dans open |"
    );
    println!("|---:|---:|---:|---:|---:|");
    for size in [512usize, 4096, 16_384, 65_536, 1 << 20] {
        let mut buf = vec![0x33u8; size];
        let mut nonces: Vec<aead::Nonce> = Vec::new();
        // Un nonce par scellement, comme une écriture d'étendue : le
        // tirage est compté (lots de 64, sa part est la même).
        let mut tag = [0u8; aead::TAG_LEN];
        let mut last = [0u8; aead::NONCE_LEN];
        let seal = per_call(budget, || {
            if nonces.is_empty() {
                nonces = (0..64)
                    .map(|_| aead::Nonce::random(&mut rng).unwrap())
                    .collect();
            }
            let n = nonces.pop().unwrap();
            last = *n.bytes();
            tag = aead::seal_detached(&key, n, b"aad", &mut buf).unwrap();
        });
        // Ouvre le dernier scellement, rescellé à chaque tour pour rester
        // authentique : on mesure une ouverture qui réussit.
        let n = aead::Nonce::random(&mut rng).unwrap();
        last = *n.bytes();
        tag = aead::seal_detached(&key, n, b"aad", &mut buf).unwrap();
        let sealed = buf.clone();
        let open = per_call(budget, || {
            buf.copy_from_slice(&sealed);
            aead::open_detached(&key, &last, b"aad", &mut buf, &tag).unwrap();
        });
        println!(
            "| {} | {:.2} µs | {:.2} µs | {:.0} Mio/s | {:.0} % |",
            size,
            us(seal),
            us(open),
            mib_per_s(size, open),
            100.0 * scrub.as_secs_f64() / open.as_secs_f64()
        );
    }
    println!();
    const D: Domain = Domain::new(b"onyx.banc.v1");
    let hkdf = per_call(budget, || {
        black_box(hkdf_sha512(&D, b"sel", &[&[1u8; 32]], &[b"objet"]).unwrap());
    });
    println!("hkdf_sha512 (sous-clé) : {:.2} µs", us(hkdf));
    let floor = KdfParams::new(argon::M_KIB_MIN, argon::T_MIN, 1).unwrap();
    let start = Instant::now();
    black_box(onyx_crypto::argon::argon2id(&floor, b"phrase de mesure", &[7; 16]).unwrap());
    println!(
        "argon2id au plancher (64 Mio, t = 3, p = 1) : {:.0} ms",
        start.elapsed().as_secs_f64() * 1000.0
    );
}

fn us(d: Duration) -> f64 {
    d.as_secs_f64() * 1e6
}
