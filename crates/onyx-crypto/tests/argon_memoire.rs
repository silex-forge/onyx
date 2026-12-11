//! Relecture I-1 : la mémoire de travail d'Argon2id est effacée avant
//! d'être rendue. Preuve du relecteur reprise telle quelle : un allocateur
//! espion copie le dernier bloc (1 Kio) de la zone de 64 Mio au moment où
//! elle est rendue, et l'on recalcule `H'(dernier bloc)` (RFC 9106, §3.3),
//! qui **est** la clé pour `p = 1`. Avant 0.5.0, la clé se reconstruisait ;
//! depuis, la zone rendue est entièrement nulle. Hors Miri (mesure de la
//! machine réelle). Vecteurs de test seulement.

// Allocateur de mesure : `unsafe` limité à ce fichier de test.
#![allow(
    unsafe_code,
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
#![cfg(all(feature = "password", not(miri)))]

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use blake2::{Blake2b256, Digest};
use onyx_crypto::{KdfParams, argon};

static WATCH_SIZE: AtomicUsize = AtomicUsize::new(0);
static ARMED: AtomicBool = AtomicBool::new(false);
static CAPTURE: Mutex<[u8; 1024]> = Mutex::new([0; 1024]);
static CAPTURED: AtomicBool = AtomicBool::new(false);
static ALL_ZERO: AtomicBool = AtomicBool::new(false);

struct Spy;

// SAFETY : délègue à l'allocateur système ; la lecture du bloc rendu se
// fait avant son `dealloc`, quand il appartient encore au programme.
unsafe impl GlobalAlloc for Spy {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        unsafe { System.alloc(l) }
    }
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        unsafe { System.alloc_zeroed(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        if ARMED.load(Ordering::SeqCst) && l.size() == WATCH_SIZE.load(Ordering::SeqCst) {
            // SAFETY : le bloc nous appartient jusqu'au `dealloc` système.
            let all = unsafe { std::slice::from_raw_parts(p, l.size()) };
            if let Ok(mut c) = CAPTURE.try_lock() {
                c.copy_from_slice(&all[l.size() - 1024..]);
                ALL_ZERO.store(all.iter().all(|b| *b == 0), Ordering::SeqCst);
                CAPTURED.store(true, Ordering::SeqCst);
            }
        }
        unsafe { System.dealloc(p, l) }
    }
}

#[global_allocator]
static A: Spy = Spy;

#[test]
fn regression_i1_argon2_memory_is_erased_before_release() {
    let params = KdfParams::new(65_536, 3, 1).unwrap();
    WATCH_SIZE.store(65_536 * 1024, Ordering::SeqCst);
    ARMED.store(true, Ordering::SeqCst);
    let key = argon::argon2id(&params, b"phrase de passe de test", &[7; 16]).unwrap();
    ARMED.store(false, Ordering::SeqCst);
    assert!(
        CAPTURED.load(Ordering::SeqCst),
        "zone de 64 Mio jamais rendue ?"
    );
    let last = *CAPTURE.lock().unwrap();
    let mut h = Blake2b256::new();
    h.update(32u32.to_le_bytes());
    h.update(last);
    let rebuilt: [u8; 32] = h.finalize().into();
    assert_ne!(
        &rebuilt,
        key.expose(),
        "clé reconstruite depuis la mémoire rendue"
    );
    assert!(
        ALL_ZERO.load(Ordering::SeqCst),
        "mémoire rendue sans être effacée"
    );
}
