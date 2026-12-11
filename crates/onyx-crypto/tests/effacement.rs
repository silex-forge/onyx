//! Effacement des secrets (conception d'Onyx, §5). Hors Miri : ces tests lisent
//! des blocs libérés et la pile morte, ce que seule la machine réelle montre.
//! Toutes les clés sont des **vecteurs de test**.

// Allocateur de test et lecture de la pile morte : `unsafe` limité à ce
// fichier de test, jamais dans les bibliothèques (`forbid(unsafe_code)`).
#![allow(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
#![cfg(not(miri))]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::hint::black_box;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use onyx_crypto::{Key32, SecretBytes};

#[allow(dead_code)]
mod commun;

/// Motif reconnaissable : 32 octets qu'aucun autre bloc ne contient.
const MARK: u8 = 0xa7;

/// Allocateur qui, pendant une mesure, compte les blocs libérés contenant
/// encore 32 octets du motif.
struct Watch;

// Seul le fil qui mesure regarde : les autres tests tournent en parallèle.
thread_local! {
    static WATCHING: Cell<bool> = const { Cell::new(false) };
}
static DIRTY: AtomicUsize = AtomicUsize::new(0);
static SERIAL: Mutex<()> = Mutex::new(());

unsafe impl GlobalAlloc for Watch {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if WATCHING.with(Cell::get) {
            // SAFETY : le bloc est encore à nous jusqu'au `dealloc` système.
            let block = unsafe { std::slice::from_raw_parts(ptr, layout.size()) };
            if block.windows(32).any(|w| w.iter().all(|b| *b == MARK)) {
                DIRTY.fetch_add(1, Ordering::SeqCst);
            }
        }
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Watch = Watch;

fn dirty_frees(work: impl FnOnce()) -> usize {
    let _guard = SERIAL.lock().unwrap();
    DIRTY.store(0, Ordering::SeqCst);
    WATCHING.with(|w| w.set(true));
    work();
    WATCHING.with(|w| w.set(false));
    DIRTY.load(Ordering::SeqCst)
}

#[test]
fn secret_efface_a_la_liberation() {
    // Témoin : un `Vec` ordinaire laisse le motif dans le bloc libéré.
    assert_eq!(dirty_frees(|| drop(black_box(vec![MARK; 64]))), 1);
    assert_eq!(
        dirty_frees(|| drop(black_box(Box::new(Key32::from_bytes([MARK; 32]))))),
        0
    );
    assert_eq!(
        dirty_frees(|| drop(black_box(SecretBytes::new(vec![MARK; 4096])))),
        0
    );
    assert_eq!(
        dirty_frees(|| drop(black_box(SecretBytes::copy_of(&[MARK; 100])))),
        0
    );
}

/// La clé secrète Ed25519 (graine du motif) est effacée à la libération.
#[test]
#[cfg(feature = "sign")]
fn cle_de_signature_effacee_a_la_liberation() {
    use onyx_crypto::sign::SigningKey;
    let seed = Key32::from_bytes([MARK; 32]);
    assert_eq!(
        dirty_frees(|| drop(black_box(Box::new(SigningKey::from_seed(&seed))))),
        0
    );
}

#[test]
fn debug_ne_montre_rien() {
    let k = Key32::from_bytes([MARK; 32]);
    let s = SecretBytes::copy_of(b"vecteur de test");
    assert!(!format!("{k:?}").contains("167"));
    assert!(!format!("{s:?}").contains("vecteur"));
}

/// `SecretBytes` efface toute sa capacité, pas seulement sa longueur
/// (relecture M-9, mutant M27) : un `Vec` dont la longueur a été réduite
/// garde le motif au-delà de sa longueur.
#[test]
fn secret_efface_sur_toute_sa_capacite() {
    let shortened = || {
        let mut v = vec![MARK; 4096];
        v.truncate(8);
        v
    };
    assert_eq!(dirty_frees(|| drop(black_box(shortened()))), 1);
    assert_eq!(
        dirty_frees(|| drop(black_box(SecretBytes::new(shortened())))),
        0
    );
}

/// Pile morte (relectures I-3 et M-8) : après chaque opération d'Onyx qui
/// touche un secret, on lit 64 Kio de pile morte sous l'appelant et l'on y
/// cherche 16 octets de chaque secret, entrées et intermédiaires compris.
/// Tourne dans les deux profils (`check.sh` : `cargo test` et
/// `cargo test --release`). Ne voit pas les registres ni les zones de
/// sauvegarde du processeur.
#[cfg_attr(
    not(any(
        feature = "kdf",
        feature = "aead",
        feature = "password",
        feature = "random"
    )),
    allow(dead_code, unused_imports)
)]
mod pile {
    use std::hint::black_box;
    use std::mem::MaybeUninit;

    #[cfg(feature = "random")]
    use onyx_crypto::{RandomError, RandomSource};

    const STACK: usize = 64 * 1024;

    /// Compte, pour chaque aiguille, ses copies dans les `STACK` octets de
    /// pile morte sous l'appelant.
    #[inline(never)]
    fn dead_stack_copies(needles: &[[u8; 16]]) -> Vec<usize> {
        let mut area = MaybeUninit::<[u8; STACK]>::uninit();
        let base = area.as_mut_ptr().cast::<u8>();
        let mut bytes = vec![0u8; STACK];
        for (i, b) in bytes.iter_mut().enumerate() {
            // SAFETY (au sens pratique) : lecture d'octets non initialisés de
            // notre propre cadre ; c'est précisément la mesure voulue.
            *b = unsafe { std::ptr::read_volatile(base.add(i)) };
        }
        black_box(&mut area);
        needles
            .iter()
            .map(|n| bytes.windows(16).filter(|w| *w == n).count())
            .collect()
    }

    /// Lance `op`, puis mesure la pile morte qu'il a laissée.
    #[inline(never)]
    fn measure(op: fn(), needles: &[[u8; 16]]) -> Vec<usize> {
        op();
        dead_stack_copies(black_box(needles))
    }

    #[cfg_attr(
        not(any(
            feature = "kdf",
            feature = "aead",
            feature = "password",
            feature = "sign"
        )),
        allow(dead_code)
    )]
    fn first16(b: &[u8]) -> [u8; 16] {
        b[..16].try_into().unwrap()
    }

    /// Source de test : un motif fixe écrit directement dans le tampon
    /// (aucune copie sur la pile de l'appelant).
    #[cfg(feature = "random")]
    #[cfg_attr(not(any(feature = "aead", feature = "sign")), allow(dead_code))]
    struct Pattern(u8);

    #[cfg(feature = "random")]
    impl RandomSource for Pattern {
        fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
            for (i, b) in out.iter_mut().enumerate() {
                *b = self
                    .0
                    .wrapping_add(u8::try_from(i % 256).unwrap())
                    .wrapping_mul(29)
                    ^ 0xc3;
                self.0 = self.0.wrapping_add(1);
            }
            Ok(())
        }
    }

    #[cfg(feature = "random")]
    #[cfg_attr(not(any(feature = "aead", feature = "sign")), allow(dead_code))]
    fn pattern(seed: u8, len: usize) -> Vec<u8> {
        let mut out = vec![0; len];
        Pattern(seed).fill(&mut out).unwrap();
        out
    }

    #[cfg(feature = "kdf")]
    mod kdf {
        use super::{black_box, first16, measure};
        use onyx_crypto::{Domain, hkdf_sha512};

        const SALT: &[u8] = b"sel de test";
        const IKM: &[u8] = b"IKM-SECRET-0123456789abcdefghijk";
        const D: Domain = Domain::new(b"onyx.mesure.pile.v1");
        const RAW_INFO: &[u8] = b"onyx.mesure.pile.brute.v1";

        /// Dérivation par la crate `hkdf` nue, sans balayage de la pile.
        #[inline(never)]
        fn raw() {
            let hk = hkdf::Hkdf::<sha2::Sha512>::new(Some(SALT), IKM);
            let mut out = [0u8; 32];
            hk.expand(RAW_INFO, &mut out).unwrap();
            black_box(&mut out);
        }

        fn raw_out() -> [u8; 16] {
            let hk = hkdf::Hkdf::<sha2::Sha512>::new(Some(SALT), IKM);
            let mut out = [0u8; 32];
            hk.expand(RAW_INFO, &mut out).unwrap();
            first16(&out)
        }

        #[inline(never)]
        fn ours() {
            let key = hkdf_sha512(&D, SALT, &[IKM], &[b"contexte"]).unwrap();
            black_box(key.expose());
        }

        /// PRK de la dérivation d'Onyx, recalculé par la crate nue sur
        /// l'IKM encadré (conception N8).
        fn prk() -> Vec<u8> {
            let mut framed = (IKM.len() as u64).to_le_bytes().to_vec();
            framed.extend_from_slice(IKM);
            let (prk, _) = hkdf::Hkdf::<sha2::Sha512>::extract(Some(SALT), &framed);
            prk.to_vec()
        }

        /// La crate `hkdf` nue laisse des copies de sa sortie (témoin,
        /// RustCrypto/KDFs#215) ; Onyx ne laisse ni sortie, ni IKM, ni PRK.
        #[test]
        fn hkdf() {
            let witness = measure(raw, &[raw_out()]);
            let key = hkdf_sha512(&D, SALT, &[IKM], &[b"contexte"]).unwrap();
            let prk = prk();
            let found = measure(
                ours,
                &[
                    first16(key.expose()),
                    first16(IKM),
                    first16(&prk),
                    first16(&prk[16..]),
                    first16(&prk[48..]),
                ],
            );
            eprintln!("hkdf — crate nue : {witness:?} ; Onyx (sortie, IKM, PRK×3) : {found:?}");
            assert!(
                witness[0] > 0,
                "la mesure ne voit plus les copies de la crate nue"
            );
            assert_eq!(found, [0; 5], "secrets restés dans la pile");
        }
    }

    /// Une seule opération par mesure : une opération suivante balaierait
    /// les restes de la précédente et masquerait un balayage manquant.
    #[cfg(feature = "aead")]
    mod aead {
        use std::sync::OnceLock;

        use super::{Pattern, black_box, first16, measure, pattern};
        use chacha20poly1305::aead::AeadInOut as _;
        use chacha20poly1305::{KeyInit as _, XChaCha20Poly1305};
        use onyx_crypto::{Key32, aead};

        const PLAIN: &[u8; 64] =
            b"CLAIR-SECRET-0123456789abcdef-CLAIR-SECRET-0123456789abcdef-1234";
        const NONCE: [u8; 24] = [
            1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24,
        ];

        fn key() -> &'static Key32 {
            static KEY: OnceLock<Key32> = OnceLock::new();
            KEY.get_or_init(|| Key32::random(&mut Pattern(21)).unwrap())
        }

        fn sealed() -> &'static [u8] {
            static SEALED: OnceLock<Vec<u8>> = OnceLock::new();
            SEALED.get_or_init(|| {
                let n = aead::Nonce::random(&mut crate::commun::Exact(NONCE.to_vec())).unwrap();
                aead::seal(key(), n, b"aad", PLAIN).unwrap()
            })
        }

        fn needles() -> [[u8; 16]; 3] {
            [
                first16(&pattern(21, 32)),
                first16(PLAIN),
                first16(&PLAIN[32..]),
            ]
        }

        /// Témoin : la crate nue, sans balayage.
        #[inline(never)]
        fn raw_seal() {
            let cipher = XChaCha20Poly1305::new(&(*key().expose()).into());
            let mut buf = *PLAIN;
            let tag = cipher
                .encrypt_inout_detached(&NONCE.into(), b"aad", buf.as_mut_slice().into())
                .unwrap();
            black_box((&buf, tag));
        }

        #[inline(never)]
        fn seal() {
            let n = aead::Nonce::random(&mut crate::commun::Exact(NONCE.to_vec())).unwrap();
            black_box(aead::seal(key(), n, b"aad", PLAIN).unwrap());
        }

        #[inline(never)]
        fn open() {
            let opened = aead::open(key(), &NONCE, b"aad", sealed()).unwrap();
            black_box(opened.expose());
        }

        /// Ni la clé ni le clair, après `seal` seul puis après `open` seul.
        #[test]
        fn seal_then_open_separately() {
            let _ = sealed();
            let witness = measure(raw_seal, &needles());
            let after_seal = measure(seal, &needles());
            let after_open = measure(open, &needles());
            eprintln!(
                "aead (clé, clair×2) — crate nue : {witness:?} ; seal : {after_seal:?} ; open : {after_open:?}"
            );
            assert_eq!(after_seal, [0; 3], "secrets restés dans la pile après seal");
            assert_eq!(after_open, [0; 3], "secrets restés dans la pile après open");
        }
    }

    #[cfg(feature = "random")]
    mod random {
        use super::{Pattern, black_box, first16, measure, pattern};
        use onyx_crypto::Key32;

        #[inline(never)]
        fn draw() {
            let key = Key32::random(&mut Pattern(33)).unwrap();
            black_box(key.expose());
        }

        /// `Key32::random` (tests de santé compris) ne laisse pas la clé.
        #[test]
        fn key32_random() {
            let found = measure(
                draw,
                &[first16(&pattern(33, 32)), first16(&pattern(33, 32)[16..])],
            );
            eprintln!("Key32::random (clé×2) : {found:?}");
            assert_eq!(found, [0; 2], "clé restée dans la pile");
        }
    }

    #[cfg(feature = "password")]
    mod argon {
        use super::{black_box, first16, measure};
        use onyx_crypto::{KdfParams, argon};

        const PHRASE: &[u8] = b"PHRASE-SECRETE-0123456789-de-test";

        fn params() -> KdfParams {
            KdfParams::new(65_536, 3, 1).unwrap()
        }

        #[inline(never)]
        fn ours() {
            let key = argon::argon2id(&params(), PHRASE, &[5; 16]).unwrap();
            black_box(key.expose());
        }

        /// Ni la sortie d'Argon2id, ni la phrase.
        #[test]
        fn argon2id() {
            let key = argon::argon2id(&params(), PHRASE, &[5; 16]).unwrap();
            let found = measure(ours, &[first16(key.expose()), first16(PHRASE)]);
            eprintln!("argon2id (sortie, phrase) : {found:?}");
            assert_eq!(found, [0; 2], "secrets restés dans la pile");
        }
    }

    #[cfg(all(feature = "sign", feature = "random"))]
    mod sign {
        use std::sync::OnceLock;

        use super::{Pattern, black_box, first16, measure, pattern};
        use onyx_crypto::Domain;
        use onyx_crypto::sign::SigningKey;
        use sha2::Digest as _;

        const D: Domain = Domain::new(b"onyx.mesure.signe.v1");

        fn key() -> &'static SigningKey {
            static KEY: OnceLock<SigningKey> = OnceLock::new();
            KEY.get_or_init(|| SigningKey::random(&mut Pattern(11)).unwrap())
        }

        /// Graine, préfixe de nonce (moitié haute de SHA-512(graine) : qui le
        /// connaît et voit deux signatures retrouve la clé), scalaire secret
        /// serré (moitié basse, RFC 8032 §5.1.5), et nonce de signature
        /// `r = SHA-512(préfixe ‖ message) mod ℓ`, avant et après réduction
        /// (qui connaît `r` d'une seule signature retrouve la clé).
        fn needles(message: &[u8]) -> [[u8; 16]; 6] {
            let seed = pattern(11, 32);
            let h = sha2::Sha512::digest(&seed);
            let mut scalar: [u8; 32] = h[..32].try_into().unwrap();
            scalar[0] &= 248;
            scalar[31] &= 127;
            scalar[31] |= 64;
            let mut hr = sha2::Sha512::new();
            hr.update(&h[32..]);
            hr.update(message);
            let wide: [u8; 64] = hr.finalize().into();
            let r = curve25519_dalek::Scalar::from_bytes_mod_order_wide(&wide).to_bytes();
            [
                first16(&seed),
                first16(&h[32..]),
                first16(&h[48..]),
                first16(&scalar),
                first16(&wide),
                first16(&r),
            ]
        }

        /// Témoin : la crate nue, sans balayage.
        #[inline(never)]
        fn raw_sign() {
            use ed25519_dalek::Signer as _;
            let seed: [u8; 32] = pattern(11, 32).try_into().unwrap();
            let key = ed25519_dalek::SigningKey::from_bytes(&seed);
            black_box(key.sign(b"message"));
        }

        #[inline(never)]
        fn create() {
            let key = SigningKey::random(&mut Pattern(11)).unwrap();
            black_box(key.public_key());
        }

        #[inline(never)]
        fn sign() {
            black_box(key().sign(&D, b"message"));
        }

        /// Rien après `SigningKey::random` seul, rien après `sign` seul.
        #[test]
        fn create_then_sign_separately() {
            let _ = key();
            let framed = onyx_crypto::sign::signed_message(&D, b"message");
            let witness = measure(raw_sign, &needles(b"message"));
            let after_create = measure(create, &needles(&framed));
            let after_sign = measure(sign, &needles(&framed));
            eprintln!(
                "signature (graine, préfixe×2, scalaire, r brut, r) — crate nue : {witness:?} ; random : {after_create:?} ; sign : {after_sign:?}"
            );
            // Témoin : la crate nue laisse le nonce `r` de la signature.
            assert!(
                witness[5] > 0,
                "la mesure ne voit plus le nonce laissé par la crate nue"
            );
            assert_eq!(
                after_create, [0; 6],
                "secrets restés après SigningKey::random"
            );
            assert_eq!(after_sign, [0; 6], "secrets restés après sign");
        }
    }
}
