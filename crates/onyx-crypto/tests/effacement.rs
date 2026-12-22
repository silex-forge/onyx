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
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]
#![cfg(not(miri))]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::hint::black_box;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use onyx_crypto::{Key32, SecretBytes};

/// Motif reconnaissable : 32 octets qu'aucun autre bloc ne contient.
const MARK: u8 = 0xa7;

/// Allocateur qui, pendant une mesure, compte les blocs libérés contenant
/// encore l'aiguille de 16 octets surveillée (par défaut, le motif).
struct Watch;

// Seul le fil qui mesure regarde : les autres tests tournent en parallèle.
thread_local! {
    static WATCHING: Cell<bool> = const { Cell::new(false) };
    static NEEDLE: Cell<[u8; 16]> = const { Cell::new([MARK; 16]) };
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
            let needle = NEEDLE.with(Cell::get);
            if block.windows(16).any(|w| w == needle) {
                DIRTY.fetch_add(1, Ordering::SeqCst);
            }
        }
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Watch = Watch;

fn dirty_frees(work: impl FnOnce()) -> usize {
    dirty_frees_of([MARK; 16], work)
}

/// Blocs libérés pendant `work` qui contiennent encore `needle`.
fn dirty_frees_of(needle: [u8; 16], work: impl FnOnce()) -> usize {
    let _guard = SERIAL.lock().unwrap();
    DIRTY.store(0, Ordering::SeqCst);
    NEEDLE.with(|n| n.set(needle));
    WATCHING.with(|w| w.set(true));
    work();
    WATCHING.with(|w| w.set(false));
    DIRTY.load(Ordering::SeqCst)
}

/// L'état du générateur (clé courante et dernière graine, un seul tableau
/// effacé d'un geste) ne repart pas à l'allocateur : la dernière graine
/// acceptée, connue du test, n'est dans aucun bloc libéré.
#[test]
#[cfg(feature = "random")]
fn etat_du_generateur_efface_a_la_liberation() {
    use onyx_crypto::{EntropySource, Generator, RandomError};

    struct Varied(u8);
    impl EntropySource for Varied {
        fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
            for (i, b) in out.iter_mut().enumerate() {
                *b = (i as u8).wrapping_mul(7).wrapping_add(self.0) | 0x80;
            }
            self.0 = self.0.wrapping_add(1);
            Ok(())
        }
    }
    let seed = |n: u8| -> [u8; 16] {
        core::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(n) | 0x80)
    };
    // Témoin : la graine dans un bloc ordinaire est vue.
    let witness = || {
        let mut block = vec![0u8; 80];
        block[8..24].copy_from_slice(&seed(1));
        drop(black_box(block));
    };
    assert_eq!(dirty_frees_of(seed(1), witness), 1);
    // Après la création seule, puis après un tirage (la graine retenue est
    // alors la seconde).
    assert_eq!(
        dirty_frees_of(seed(0), || drop(black_box(
            Generator::new(Varied(0)).unwrap()
        ))),
        0
    );
    let drawn = || {
        let mut generator = Generator::new(Varied(0)).unwrap();
        let mut out = [0u8; 8];
        generator.fill(&mut out).unwrap();
        drop(black_box(generator));
    };
    assert_eq!(dirty_frees_of(seed(1), drawn), 0);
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
        feature = "legacy",
        feature = "password",
        feature = "random",
        feature = "tls"
    )),
    allow(dead_code, unused_imports)
)]
mod pile {
    use std::hint::black_box;
    use std::mem::MaybeUninit;

    #[cfg(feature = "random")]
    use onyx_crypto::{EntropySource, RandomError};

    const STACK: usize = 64 * 1024;

    /// Copie des `STACK` octets de pile morte sous l'appelant.
    #[inline(never)]
    fn dead_stack() -> Vec<u8> {
        let mut area = MaybeUninit::<[u8; STACK]>::uninit();
        let base = area.as_mut_ptr().cast::<u8>();
        let mut bytes = vec![0u8; STACK];
        for (i, b) in bytes.iter_mut().enumerate() {
            // SAFETY (au sens pratique) : lecture d'octets non initialisés de
            // notre propre cadre ; c'est précisément la mesure voulue.
            *b = unsafe { std::ptr::read_volatile(base.add(i)) };
        }
        black_box(&mut area);
        bytes
    }

    /// Octet dont [`paint`] couvre la pile morte.
    const PAINT: u8 = 0x5c;

    /// Peint les `STACK` octets de pile morte sous l'appelant.
    #[inline(never)]
    fn paint() {
        let mut area = MaybeUninit::<[u8; STACK]>::uninit();
        let base = area.as_mut_ptr().cast::<u8>();
        for i in 0..STACK {
            // SAFETY : écriture dans notre propre cadre.
            unsafe { std::ptr::write_volatile(base.add(i), PAINT) };
        }
        black_box(&mut area);
    }

    /// Pile morte laissée par `op` sur une pile fraîchement peinte.
    #[inline(never)]
    fn painted_then(op: fn()) -> Vec<u8> {
        paint();
        op();
        dead_stack()
    }

    /// Profondeur de pile, en octets sous l'appelant, qu'`op` a écrite : la
    /// pile morte peinte qu'il laisse est comparée, du plus profond vers
    /// l'appelant, à celle que laisse une fonction vide (la comparaison, et
    /// non la peinture seule, parce que le prologue d'un grand cadre sonde
    /// chaque page en y écrivant).
    fn depth(op: fn()) -> usize {
        let (reference, after) = (painted_then(nothing), painted_then(op));
        let same = reference
            .iter()
            .zip(&after)
            .take_while(|(a, b)| a == b)
            .count();
        STACK - same
    }

    /// Témoin de [`depth`] : un cadre de 8 Kio écrit en entier.
    #[inline(never)]
    fn eight_kib() {
        let mut area = MaybeUninit::<[u8; 8192]>::uninit();
        let base = area.as_mut_ptr().cast::<u8>();
        for i in 0..8192 {
            // SAFETY : écriture dans notre propre cadre.
            unsafe { std::ptr::write_volatile(base.add(i), 0x11) };
        }
        black_box(&mut area);
    }

    #[inline(never)]
    fn nothing() {
        black_box(());
    }

    /// Soupçon de la relecture 2, « marge de `SCRUB_BYTES` » : la zone
    /// réécrite n'était justifiée que par « 4 Kio échouent, 8 Kio passent »
    /// sur une chaîne. La profondeur de pile que chaque crate nue écrit est
    /// mesurée ici, dans chaque profil, et la zone doit en faire au moins
    /// le double : sur une chaîne dont les cadres grossiraient, ce test
    /// échoue au lieu de laisser un secret sous la zone.
    #[test]
    fn scrub_zone_is_twice_the_deepest_bare_crate() {
        // La mesure mesure : rien, puis un cadre connu.
        let (empty, known) = (depth(nothing), depth(eight_kib));
        assert!(empty < 512, "pile écrite par une fonction vide : {empty}");
        assert!(
            (8192..8192 + 512).contains(&known),
            "cadre de 8 Kio mesuré à {known}"
        );
        let depths: Vec<(&str, usize)> = vec![
            #[cfg(feature = "kdf")]
            ("hkdf", depth(kdf::raw)),
            #[cfg(feature = "aead")]
            ("chacha20poly1305", depth(aead::raw_seal)),
            #[cfg(feature = "password")]
            ("argon2", depth(argon::raw)),
            #[cfg(feature = "sign")]
            ("ed25519-dalek", depth(sign::raw_sign)),
            #[cfg(feature = "legacy")]
            ("pbkdf2", depth(legacy::raw_pbkdf2)),
            #[cfg(feature = "legacy")]
            ("aes-kw", depth(legacy::raw_unwrap)),
            #[cfg(feature = "tls")]
            ("aes-gcm", depth(tls::raw_seal)),
            #[cfg(feature = "tls")]
            ("x25519", depth(tls::raw_x25519)),
        ];
        eprintln!(
            "profondeur de pile des crates nues : {depths:?} ; zone réécrite : {}",
            onyx_crypto::SCRUB_BYTES
        );
        for (name, d) in depths {
            assert!(d > 64, "{name} : la mesure ne voit rien ({d})");
            assert!(
                2 * d <= onyx_crypto::SCRUB_BYTES,
                "{name} écrit {d} octets de pile : plus de la moitié de la zone réécrite"
            );
        }
    }

    /// Lance `op`, copie la pile morte qu'il a laissée, puis seulement
    /// calcule les aiguilles (`needles` peut dépendre de ce qu'`op` a
    /// produit) et compte les copies de chacune.
    #[inline(never)]
    fn measure_then(op: fn(), needles: impl FnOnce() -> Vec<[u8; 16]>) -> Vec<usize> {
        op();
        let bytes = dead_stack();
        needles()
            .iter()
            .map(|n| bytes.windows(16).filter(|w| *w == n).count())
            .collect()
    }

    /// Lance `op`, puis mesure la pile morte qu'il a laissée.
    fn measure(op: fn(), needles: &[[u8; 16]]) -> Vec<usize> {
        measure_then(op, || needles.to_vec())
    }

    #[cfg_attr(
        not(any(
            feature = "kdf",
            feature = "aead",
            feature = "legacy",
            feature = "password",
            feature = "sign",
            feature = "tls"
        )),
        allow(dead_code)
    )]
    fn first16(b: &[u8]) -> [u8; 16] {
        b[..16].try_into().unwrap()
    }

    /// Motif fixe de test (clés et graines des mesures).
    #[cfg_attr(
        not(any(feature = "aead", feature = "sign", feature = "tls")),
        allow(dead_code)
    )]
    fn pattern(seed: u8) -> [u8; 32] {
        core::array::from_fn(|i| {
            seed.wrapping_add(u8::try_from(2 * i).unwrap())
                .wrapping_mul(29)
                ^ 0xc3
        })
    }

    /// Octet `i` de la réponse numéro `call` de [`Leaky`].
    #[cfg(feature = "random")]
    fn leaky_byte(call: u32, i: usize) -> u8 {
        ((call as usize * 97 + i) as u8).wrapping_mul(29) ^ 0xc3
    }

    /// Source de la preuve `n5` du relecteur (relecture N-5) : elle fabrique
    /// ses octets dans un bloc de sa propre pile avant de les recopier, comme
    /// un générateur à blocs, et y laisse donc une copie de chaque réponse,
    /// à un endroit différent d'un appel à l'autre.
    #[cfg(feature = "random")]
    struct Leaky(u32);

    #[cfg(feature = "random")]
    impl EntropySource for Leaky {
        #[inline(never)]
        fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
            let mut block = MaybeUninit::<[u8; 4096]>::uninit();
            let base = block.as_mut_ptr().cast::<u8>();
            let offset = if self.0 == 0 { 64 } else { 2048 };
            for (i, b) in out.iter_mut().enumerate() {
                let v = leaky_byte(self.0, i);
                // SAFETY : écriture dans notre propre bloc de pile.
                unsafe { std::ptr::write_volatile(base.add(offset + i), v) };
                *b = v;
            }
            self.0 += 1;
            black_box(&mut block);
            Ok(())
        }
    }

    /// Les deux moitiés de la réponse numéro `call` de [`Leaky`].
    #[cfg(feature = "random")]
    fn leaky_needles(call: u32) -> [[u8; 16]; 2] {
        [
            core::array::from_fn(|i| leaky_byte(call, i)),
            core::array::from_fn(|i| leaky_byte(call, 16 + i)),
        ]
    }

    #[cfg(feature = "tls")]
    mod tls {
        use super::{black_box, first16, measure, measure_then, pattern};
        use aes_gcm::aead::AeadInOut as _;
        use aes_gcm::{Aes128Gcm, KeyInit as _};
        use curve25519_dalek::montgomery::MontgomeryPoint;
        use hmac::{Hmac, Mac as _};
        use onyx_crypto::tls::hash::{HashAlgorithm, HmacKey, Prk};
        use onyx_crypto::tls::kx::X25519Secret;
        use onyx_crypto::tls::record::{AeadAlgorithm, RecordOpener, RecordSealer, TAG_LEN};
        use onyx_crypto::{EntropySource, Generator, RandomError};
        use sha2::Sha384;
        use std::sync::{Mutex, OnceLock};

        const PLAIN: &[u8; 64] =
            b"CLAIR-SECRET-0123456789abcdef-CLAIR-SECRET-0123456789abcdef-1234";
        const IV: [u8; 12] = [7; 12];
        /// Clé hors de la pile (une copie dans le cadre du test fausserait
        /// la mesure).
        static KEY: [u8; 16] = *b"CLE-AES-DE-TEST!";

        /// Témoin : AES-128-GCM par la crate nue, sans balayage.
        #[inline(never)]
        pub(super) fn raw_seal() {
            let cipher = Aes128Gcm::new(&KEY.into());
            let mut buf = *PLAIN;
            let tag = cipher
                .encrypt_inout_detached(&IV.into(), b"aad", buf.as_mut_slice().into())
                .unwrap();
            black_box((&buf, tag));
        }

        /// Témoin : X25519 par la crate nue, sans balayage.
        #[inline(never)]
        pub(super) fn raw_x25519() {
            let shared = MontgomeryPoint(pattern(43)).mul_clamped(pattern(45));
            black_box(shared.to_bytes());
        }

        /// Scelleur fait d'avance : la mesure ne voit que `seal`.
        fn sealer() -> &'static Mutex<RecordSealer> {
            static SEALER: OnceLock<Mutex<RecordSealer>> = OnceLock::new();
            SEALER.get_or_init(|| {
                Mutex::new(RecordSealer::new(AeadAlgorithm::Aes128Gcm, &KEY, &IV).unwrap())
            })
        }

        /// Un enregistrement scellé une fois, au numéro 0, et son étiquette.
        fn sealed() -> &'static (Vec<u8>, [u8; TAG_LEN]) {
            static SEALED: OnceLock<(Vec<u8>, [u8; TAG_LEN])> = OnceLock::new();
            SEALED.get_or_init(|| {
                let mut s = RecordSealer::new(AeadAlgorithm::Aes128Gcm, &KEY, &IV).unwrap();
                let mut buf = PLAIN.to_vec();
                let nonce = s.next_nonce().unwrap();
                let tag = s.seal(nonce, b"aad", &mut buf).unwrap();
                (buf, tag)
            })
        }

        /// `seal` seul ; clair sur le tas : seules les copies d'Onyx tombent
        /// sur la pile.
        #[inline(never)]
        fn seal() {
            let mut sealer = sealer().lock().unwrap();
            let mut buf = PLAIN.to_vec();
            let nonce = sealer.next_nonce().unwrap();
            black_box(sealer.seal(nonce, b"aad", &mut buf).unwrap());
            black_box(&mut buf);
        }

        /// `RecordSealer::new` seul : l'extension de la clé (clés de tour
        /// construites sur la pile avant d'être rangées sur le tas).
        #[inline(never)]
        fn create() {
            black_box(RecordSealer::new(AeadAlgorithm::Aes128Gcm, &KEY, &IV).unwrap());
        }

        /// `RecordOpener::new` puis `open` seuls.
        #[inline(never)]
        fn open() {
            let (body, tag) = sealed();
            let mut opener = RecordOpener::new(AeadAlgorithm::Aes128Gcm, &KEY, &IV).unwrap();
            let mut buf = body.clone();
            opener.open(0, b"aad", &mut buf, tag).unwrap();
            black_box(&mut buf);
        }

        /// Ni la clé ni le clair dans la pile après `seal` seul, puis après
        /// `open` seul (AES « fixslice » : les clés de tour sont dans
        /// l'état, sur le tas, effacées à la libération).
        #[test]
        fn record() {
            let _ = (sealer(), sealed());
            let needles = [KEY, first16(PLAIN), first16(&PLAIN[32..])];
            let witness = measure(raw_seal, &needles);
            let after_new = measure(create, &needles);
            let after_seal = measure(seal, &needles);
            let after_open = measure(open, &needles);
            eprintln!(
                "aes-gcm (clé, clair×2) — crate nue : {witness:?} ; new : {after_new:?} ; seal : {after_seal:?} ; open : {after_open:?}"
            );
            assert!(
                witness.iter().sum::<usize>() > 0,
                "la mesure ne voit plus les copies de la crate nue"
            );
            assert_eq!(after_new, [0; 3], "clé restée dans la pile après new");
            assert_eq!(after_seal, [0; 3], "secrets restés dans la pile après seal");
            assert_eq!(after_open, [0; 3], "secrets restés dans la pile après open");
        }

        /// Source d'essai : suite congruentielle.
        struct Lcg(u64);
        impl EntropySource for Lcg {
            fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
                for b in out {
                    self.0 = self
                        .0
                        .wrapping_mul(6_364_136_223_846_793_005)
                        .wrapping_add(1_442_695_040_888_963_407);
                    *b = self.0.to_be_bytes()[0];
                }
                Ok(())
            }
        }

        static SHARED: Mutex<[u8; 32]> = Mutex::new([0; 32]);

        #[inline(never)]
        fn agree() {
            let mut rng = Generator::new(Lcg(3)).unwrap();
            let secret = X25519Secret::random(&mut rng).unwrap();
            let shared = secret.agree(&pattern(43)).unwrap();
            SHARED.lock().unwrap().copy_from_slice(shared.expose());
        }

        /// Le secret partagé ne reste pas dans la pile après `agree` (il
        /// n'est rendu que dans une `Key32`, sur le tas) ; témoin : la
        /// crate nue.
        #[test]
        fn x25519() {
            let shared = MontgomeryPoint(pattern(43))
                .mul_clamped(pattern(45))
                .to_bytes();
            let witness = measure(raw_x25519, &[first16(&shared), first16(&shared[16..])]);
            let found = measure_then(agree, || {
                let shared = *SHARED.lock().unwrap();
                vec![first16(&shared), first16(&shared[16..])]
            });
            eprintln!("x25519 (secret×2) — crate nue : {witness:?} ; Onyx : {found:?}");
            assert_eq!(found, [0; 2], "secret partagé resté dans la pile");
        }

        const IKM: [u8; 32] = *b"MATIERE-SECRETE-HKDF-0123456789a";

        /// PRK de `extract(Sha384, "sel", IKM)`, calculé par la crate nue.
        fn prk() -> Vec<u8> {
            let mut mac = <Hmac<Sha384> as hmac::KeyInit>::new_from_slice(b"sel").unwrap();
            mac.update(&IKM);
            mac.finalize().into_bytes().to_vec()
        }

        /// Témoin : l'extraction par la crate nue, sans balayage.
        #[inline(never)]
        pub(super) fn raw_extract() {
            black_box(prk());
        }

        #[inline(never)]
        fn extract() {
            black_box(Prk::extract(HashAlgorithm::Sha384, b"sel", &IKM).unwrap());
        }

        #[inline(never)]
        fn expand_and_hmac() {
            let prk = Prk::from_okm(HashAlgorithm::Sha384, &prk()[..48]).unwrap();
            let mut okm = [0u8; 48];
            prk.expand(&[b"info"], &mut okm).unwrap();
            black_box(&okm);
            let mac = HmacKey::new(HashAlgorithm::Sha256, &IKM);
            black_box(mac.sign(&[b"m"]));
        }

        /// Ni le PRK après l'extraction ; ni la matière d'entrée, ni sa clé
        /// HMAC masquée après l'expansion et un HMAC.
        #[test]
        fn hkdf() {
            let prk = prk();
            let padded = |pad: u8| -> [u8; 16] { core::array::from_fn(|i| IKM[i] ^ pad) };
            let after_extract_needles = [first16(&prk), first16(&prk[16..]), first16(&IKM)];
            let witness = measure(raw_extract, &after_extract_needles);
            let after_extract = measure(extract, &after_extract_needles);
            let needles = [first16(&IKM), padded(0x36), padded(0x5c), first16(&prk)];
            let after_expand = measure(expand_and_hmac, &needles);
            eprintln!(
                "hkdf (tls) — extraction nue : {witness:?} ; extract : {after_extract:?} ; expand et hmac : {after_expand:?}"
            );
            assert_eq!(after_extract, [0; 3], "PRK resté dans la pile");
            assert_eq!(after_expand, [0; 4], "secrets restés dans la pile");
        }
    }

    #[cfg(feature = "legacy")]
    mod legacy {
        use super::{black_box, first16, measure};
        use aes_kw::KwAes128;
        use hmac::{Hmac, KeyInit};
        use onyx_crypto::Key16;
        use onyx_crypto::legacy::{self, Protocol};
        use sha1::Sha1;

        const PASS: &[u8] = b"PHRASE-SECRETE-DE-TEST-0123456789";
        const SSID: &[u8] = b"ssid de test";
        const KEK: [u8; 16] = *b"KEK-DE-TEST-0123";
        const KEY: [u8; 32] = *b"CLE-ENVELOPPEE-DE-TEST-012345678";

        /// PBKDF2 par la crate nue, sans balayage de la pile.
        #[inline(never)]
        pub(super) fn raw_pbkdf2() {
            let mut out = [0u8; 32];
            pbkdf2::pbkdf2::<Hmac<Sha1>>(PASS, SSID, 64, &mut out).unwrap();
            black_box(&mut out);
        }

        fn wrapped() -> Vec<u8> {
            let mut out = [0u8; 40];
            KwAes128::new(&KEK.into()).wrap_key(&KEY, &mut out).unwrap();
            out.to_vec()
        }

        /// AES key unwrap par la crate nue, sans balayage de la pile.
        #[inline(never)]
        pub(super) fn raw_unwrap() {
            let mut out = [0u8; 32];
            KwAes128::new(&KEK.into())
                .unwrap_key(&wrapped(), &mut out)
                .unwrap();
            black_box(&mut out);
        }

        #[inline(never)]
        fn ours_pbkdf2() {
            let psk = legacy::pbkdf2_hmac_sha1(Protocol::Wpa2, PASS, SSID, 64).unwrap();
            black_box(psk.expose());
        }

        #[inline(never)]
        fn ours_unwrap() {
            let kek = Key16::from_bytes(KEK);
            let key = legacy::aes128_unwrap(Protocol::Wpa2, &kek, &wrapped()).unwrap();
            black_box(key.expose());
        }

        /// Clé de HMAC complétée et masquée (`clé ⊕ ipad`, puis `⊕ opad`) :
        /// ce que l'état de HMAC garde de la phrase secrète.
        fn padded(pad: u8) -> [u8; 16] {
            core::array::from_fn(|i| PASS.get(i).copied().unwrap_or(0) ^ pad)
        }

        /// Ni la PSK, ni la phrase secrète, ni sa clé HMAC masquée ne
        /// restent dans la pile après `pbkdf2_hmac_sha1`.
        #[test]
        fn pbkdf2() {
            let mut psk = [0u8; 32];
            pbkdf2::pbkdf2::<Hmac<Sha1>>(PASS, SSID, 64, &mut psk).unwrap();
            let needles = [
                first16(&psk),
                first16(&psk[16..]),
                first16(PASS),
                padded(0x36),
                padded(0x5c),
            ];
            let witness = measure(raw_pbkdf2, &needles);
            let found = measure(ours_pbkdf2, &needles);
            eprintln!("pbkdf2 — crate nue : {witness:?} ; Onyx : {found:?}");
            assert_eq!(found, [0; 5], "secrets restés dans la pile");
        }

        /// Ni la clé désenveloppée ni la clé de chiffrement de clé ne
        /// restent dans la pile après `aes128_unwrap`.
        #[test]
        fn aes_unwrap() {
            let needles = [first16(&KEY), first16(&KEY[16..]), KEK];
            let witness = measure(raw_unwrap, &needles);
            let found = measure(ours_unwrap, &needles);
            eprintln!("aes-kw — crate nue : {witness:?} ; Onyx : {found:?}");
            assert!(
                witness.iter().sum::<usize>() > 0,
                "la mesure ne voit plus les copies de la crate nue"
            );
            assert_eq!(found, [0; 3], "secrets restés dans la pile");
        }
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
        pub(super) fn raw() {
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

        use super::{Leaky, black_box, first16, measure, pattern};
        use chacha20poly1305::aead::AeadInOut as _;
        use chacha20poly1305::{KeyInit as _, XChaCha20Poly1305};
        use onyx_crypto::{Generator, Key32, aead};

        const PLAIN: &[u8; 64] =
            b"CLAIR-SECRET-0123456789abcdef-CLAIR-SECRET-0123456789abcdef-1234";
        const NONCE: [u8; 24] = [
            1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24,
        ];

        fn key() -> &'static Key32 {
            static KEY: OnceLock<Key32> = OnceLock::new();
            KEY.get_or_init(|| Key32::from_bytes(pattern(21)))
        }

        fn fresh_nonce() -> aead::Nonce {
            let mut rng = Generator::new(Leaky(0)).unwrap();
            aead::Nonce::random(&mut rng).unwrap()
        }

        /// Nonce et chiffré d'un scellement fait une fois.
        fn sealed() -> &'static ([u8; 24], Vec<u8>) {
            static SEALED: OnceLock<([u8; 24], Vec<u8>)> = OnceLock::new();
            SEALED.get_or_init(|| {
                let n = fresh_nonce();
                (*n.bytes(), aead::seal(key(), n, b"aad", PLAIN).unwrap())
            })
        }

        fn needles() -> [[u8; 16]; 3] {
            [first16(&pattern(21)), first16(PLAIN), first16(&PLAIN[32..])]
        }

        /// Témoin : la crate nue, sans balayage.
        #[inline(never)]
        pub(super) fn raw_seal() {
            let cipher = XChaCha20Poly1305::new(&(*key().expose()).into());
            let mut buf = *PLAIN;
            let tag = cipher
                .encrypt_inout_detached(&NONCE.into(), b"aad", buf.as_mut_slice().into())
                .unwrap();
            black_box((&buf, tag));
        }

        /// Le nonce est tiré avant : `seal` est la dernière opération.
        #[inline(never)]
        fn seal() {
            let n = fresh_nonce();
            black_box(aead::seal(key(), n, b"aad", PLAIN).unwrap());
        }

        #[inline(never)]
        fn open() {
            let (nonce, sealed) = sealed();
            let opened = aead::open(key(), nonce, b"aad", sealed).unwrap();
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

        /// Scellement détaché, sur place : le clair est sur le tas de
        /// l'appelant ; seules les copies d'Onyx tomberaient dans la pile.
        #[inline(never)]
        fn seal_detached() {
            let n = fresh_nonce();
            let mut buf = PLAIN.to_vec();
            black_box(aead::seal_detached(key(), n, b"aad", &mut buf).unwrap());
            black_box(&buf);
        }

        #[inline(never)]
        fn open_detached() {
            let (nonce, sealed) = sealed();
            let (body, tag) = sealed.split_at(PLAIN.len());
            let mut buf = body.to_vec();
            aead::open_detached(key(), nonce, b"aad", &mut buf, tag.try_into().unwrap()).unwrap();
            black_box(&buf);
        }

        /// Ni la clé ni le clair, après `seal_detached` seul puis après
        /// `open_detached` seul (0.17.0).
        #[test]
        fn detached_seal_then_open_separately() {
            let _ = sealed();
            let after_seal = measure(seal_detached, &needles());
            let after_open = measure(open_detached, &needles());
            eprintln!(
                "aead détaché (clé, clair×2) — seal : {after_seal:?} ; open : {after_open:?}"
            );
            assert_eq!(
                after_seal, [0; 3],
                "secrets restés dans la pile après seal_detached"
            );
            assert_eq!(
                after_open, [0; 3],
                "secrets restés dans la pile après open_detached"
            );
        }
    }

    #[cfg(feature = "random")]
    mod random {
        use std::sync::atomic::{AtomicPtr, Ordering};

        use super::{Leaky, black_box, leaky_needles, measure, measure_then};
        use onyx_crypto::{EntropySource as _, Generator, Key32};

        /// Clé tirée par [`draw`], gardée sur le tas pour être lue après la
        /// mesure (jamais libérée : mesure de test).
        static DRAWN: AtomicPtr<[u8; 32]> = AtomicPtr::new(std::ptr::null_mut());

        /// Témoin : la source seule, sans Onyx, laisse sa réponse.
        #[inline(never)]
        fn source_alone() {
            let mut out = [0u8; 32];
            Leaky(0).fill(&mut out).unwrap();
            black_box(&mut out);
        }

        /// `Generator::new` seul (le générateur n'est pas libéré).
        #[inline(never)]
        fn create() {
            let generator = Generator::new(Leaky(0)).unwrap();
            std::mem::forget(black_box(generator));
        }

        /// Un tirage, dernière opération : la clé reste sur le tas.
        #[inline(never)]
        fn draw() {
            let mut generator = Generator::new(Leaky(0)).unwrap();
            let key = Key32::random(&mut generator).unwrap();
            DRAWN.store(
                std::ptr::from_ref(key.expose()).cast_mut(),
                Ordering::SeqCst,
            );
            std::mem::forget(key);
            std::mem::forget(generator);
        }

        /// Relecture N-5 : la source laisse chaque graine dans sa propre
        /// pile ; le balayage de `Generator::new` et celui de
        /// `Generator::fill` l'effacent (ces deux balayages ne sont pas des
        /// mutants équivalents : sans eux, ce test est rouge). Ni la graine
        /// de la création, ni celle du tirage, ni la clé tirée ne restent.
        #[test]
        fn generator_leaves_neither_seed_nor_key() {
            let witness = measure(source_alone, &leaky_needles(0));
            let after_create = measure(create, &leaky_needles(0));
            let after_draw = measure_then(draw, || {
                // SAFETY : pointeur vers la clé que `draw` a laissée vivante.
                let key = unsafe { *DRAWN.load(Ordering::SeqCst) };
                let mut needles = leaky_needles(0).to_vec();
                needles.extend(leaky_needles(1));
                needles.push(key[..16].try_into().unwrap());
                needles.push(key[16..].try_into().unwrap());
                needles
            });
            eprintln!(
                "générateur (graine×2 ; puis graines×4, clé×2) — source seule : {witness:?} ; new : {after_create:?} ; tirage : {after_draw:?}"
            );
            assert!(
                witness.iter().all(|n| *n > 0),
                "la mesure ne voit plus la copie que la source laisse"
            );
            assert_eq!(after_create, [0; 2], "graine restée après Generator::new");
            assert_eq!(after_draw, [0; 6], "graine ou clé restée après un tirage");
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

        /// La crate nue, sans balayage (mesure de profondeur).
        #[inline(never)]
        pub(super) fn raw() {
            use argon2::{Algorithm, Argon2, Params, Version};
            let params = Params::new(65_536, 3, 1, Some(32)).unwrap();
            let mut out = [0u8; 32];
            Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
                .hash_password_into(PHRASE, &[5; 16], &mut out)
                .unwrap();
            black_box(&mut out);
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

    #[cfg(feature = "sign")]
    mod sign {
        use std::sync::OnceLock;

        use super::{black_box, first16, measure, pattern};
        use onyx_crypto::sign::SigningKey;
        use onyx_crypto::{Domain, Key32};
        use sha2::Digest as _;

        const D: Domain = Domain::new(b"onyx.mesure.signe.v1");

        fn key() -> &'static SigningKey {
            static KEY: OnceLock<SigningKey> = OnceLock::new();
            KEY.get_or_init(|| SigningKey::from_seed(seed()))
        }

        /// Graine de test, sur le tas avant toute mesure.
        fn seed() -> &'static Key32 {
            static SEED: OnceLock<Key32> = OnceLock::new();
            SEED.get_or_init(|| Key32::from_bytes(pattern(11)))
        }

        /// Graine, préfixe de nonce (moitié haute de SHA-512(graine) : qui le
        /// connaît et voit deux signatures retrouve la clé), scalaire secret
        /// serré (moitié basse, RFC 8032 §5.1.5), et nonce de signature
        /// `r = SHA-512(préfixe ‖ message) mod ℓ`, avant et après réduction
        /// (qui connaît `r` d'une seule signature retrouve la clé).
        fn needles(message: &[u8]) -> [[u8; 16]; 6] {
            let seed = pattern(11);
            let h = sha2::Sha512::digest(seed);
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
        pub(super) fn raw_sign() {
            use ed25519_dalek::Signer as _;
            let key = ed25519_dalek::SigningKey::from_bytes(seed().expose());
            black_box(key.sign(b"message"));
        }

        /// `SigningKey::random` est `Key32::random` (mesuré dans `random`)
        /// puis `from_seed`, mesuré ici sur une graine connue.
        #[inline(never)]
        fn create() {
            let key = SigningKey::from_seed(seed());
            black_box(key.public_key());
        }

        #[inline(never)]
        fn sign() {
            black_box(key().sign(&D, b"message"));
        }

        /// Rien après `SigningKey::from_seed` seul, rien après `sign` seul.
        #[test]
        fn create_then_sign_separately() {
            let _ = (key(), seed());
            let framed = onyx_crypto::sign::signed_message(&D, b"message");
            let witness = measure(raw_sign, &needles(b"message"));
            let after_create = measure(create, &needles(&framed));
            let after_sign = measure(sign, &needles(&framed));
            eprintln!(
                "signature (graine, préfixe×2, scalaire, r brut, r) — crate nue : {witness:?} ; from_seed : {after_create:?} ; sign : {after_sign:?}"
            );
            // Témoin : la crate nue laisse le nonce `r` de la signature.
            assert!(
                witness[5] > 0,
                "la mesure ne voit plus le nonce laissé par la crate nue"
            );
            assert_eq!(
                after_create, [0; 6],
                "secrets restés après SigningKey::from_seed"
            );
            assert_eq!(after_sign, [0; 6], "secrets restés après sign");
        }
    }
}
