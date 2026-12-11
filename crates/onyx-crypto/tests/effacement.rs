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

/// Pile morte après HKDF : ce que laisse la crate nue, ce que laisse Onyx.
#[cfg(feature = "kdf")]
mod pile {
    use std::hint::black_box;
    use std::mem::MaybeUninit;

    use onyx_crypto::{Domain, hkdf_sha512};

    const SALT: &[u8] = b"sel de test";
    const IKM: &[u8] = b"cle d'entree de test, 32 octets!";
    const INFO: &[u8] = b"onyx.mesure.pile.v1";
    const STACK: usize = 64 * 1024;

    /// Dérivation par la crate `hkdf` nue, sans balayage de la pile.
    #[inline(never)]
    fn derive_raw(out: &mut [u8; 32]) {
        let hk = hkdf::Hkdf::<sha2::Sha512>::new(Some(SALT), IKM);
        hk.expand(INFO, out).unwrap();
    }

    /// Dérivation par Onyx (`hkdf_sha512`, qui balaie la pile).
    #[inline(never)]
    fn derive_ours(out: &mut [u8; 32]) {
        let key = hkdf_sha512(&Domain::new(INFO), SALT, &[IKM], &[]).unwrap();
        out.copy_from_slice(key.expose());
    }

    /// Compte les copies des 16 premiers octets de `needle` dans les `STACK`
    /// octets de pile morte sous l'appelant.
    #[inline(never)]
    fn dead_stack_copies(needle: &[u8; 32]) -> usize {
        let mut area = MaybeUninit::<[u8; STACK]>::uninit();
        let base = area.as_mut_ptr().cast::<u8>();
        let mut bytes = vec![0u8; STACK];
        for (i, b) in bytes.iter_mut().enumerate() {
            // SAFETY (au sens pratique) : lecture d'octets non initialisés de
            // notre propre cadre ; c'est précisément la mesure voulue.
            *b = unsafe { std::ptr::read_volatile(base.add(i)) };
        }
        black_box(&mut area);
        bytes.windows(16).filter(|w| *w == &needle[..16]).count()
    }

    #[inline(never)]
    fn measure(derive: fn(&mut [u8; 32])) -> usize {
        let mut key = [0u8; 32];
        derive(&mut key);
        let found = dead_stack_copies(black_box(&key));
        key.fill(0);
        found
    }

    /// La crate `hkdf` laisse des copies de la sortie dans la pile morte
    /// (RustCrypto/KDFs#215) ; la dérivation d'Onyx n'en laisse aucune.
    #[test]
    fn pile_morte_apres_hkdf() {
        let raw = measure(derive_raw);
        let ours = measure(derive_ours);
        eprintln!("copies dans la pile morte — hkdf nue : {raw}, Onyx : {ours}");
        // Témoin : la mesure voit bien les copies de la crate nue (si une version
        // future de `hkdf` corrige #215, ce témoin le signalera).
        assert!(raw > 0, "la mesure ne voit plus les copies de la crate nue");
        assert_eq!(ours, 0, "copies de la clé dérivée restées dans la pile");
    }
}
