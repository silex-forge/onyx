//! Relectures I-1 et N-8 : la mémoire de travail d'Argon2id est effacée
//! avant d'être rendue. Preuve du relecteur reprise : un allocateur espion
//! examine **chaque** grande zone au moment où elle est rendue (et non la
//! dernière seulement, relecture N-8 : une zone sale rendue avant une zone
//! propre passait), en copie le dernier bloc (1 Kio), et l'on recalcule
//! `H'(dernier bloc)` (RFC 9106, §3.3), qui **est** la clé pour `p = 1`.
//! Avant 0.5.0, la clé se reconstruisait ; depuis, toute zone rendue est
//! entièrement nulle. Hors Miri (mesure de la machine réelle). Vecteurs de
//! test seulement.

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
use std::time::Instant;

use blake2::{Blake2b256, Digest};
use onyx_crypto::{KdfParams, argon};

/// Toute zone d'au moins cette taille, rendue pendant une mesure, est
/// examinée : la mémoire de travail d'Argon2id fait 64 Mio au moins.
const WATCHED: usize = 1 << 20;
/// Derniers blocs gardés (au-delà, seuls les compteurs avancent).
const KEPT: usize = 8;

static ARMED: AtomicBool = AtomicBool::new(false);
/// Grandes zones rendues, et celles qui n'étaient pas entièrement nulles.
static ZONES: AtomicUsize = AtomicUsize::new(0);
static DIRTY: AtomicUsize = AtomicUsize::new(0);
/// Dernier Kio de chaque grande zone rendue, dans l'ordre.
static LAST_BLOCKS: Mutex<[[u8; 1024]; KEPT]> = Mutex::new([[0; 1024]; KEPT]);
/// Une mesure à la fois : l'espion est global.
static SERIAL: Mutex<()> = Mutex::new(());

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
        if ARMED.load(Ordering::SeqCst) && l.size() >= WATCHED {
            // SAFETY : le bloc nous appartient jusqu'au `dealloc` système.
            let all = unsafe { std::slice::from_raw_parts(p, l.size()) };
            let index = ZONES.fetch_add(1, Ordering::SeqCst);
            if !all.iter().all(|b| *b == 0) {
                DIRTY.fetch_add(1, Ordering::SeqCst);
            }
            if let Ok(mut kept) = LAST_BLOCKS.try_lock()
                && let Some(slot) = kept.get_mut(index)
            {
                slot.copy_from_slice(&all[l.size() - 1024..]);
            }
        }
        unsafe { System.dealloc(p, l) }
    }
}

#[global_allocator]
static A: Spy = Spy;

/// Lance `work` sous l'espion ; rend (zones rendues, zones sales, derniers
/// blocs gardés).
fn watched<T>(work: impl FnOnce() -> T) -> (T, usize, usize, Vec<[u8; 1024]>) {
    ZONES.store(0, Ordering::SeqCst);
    DIRTY.store(0, Ordering::SeqCst);
    ARMED.store(true, Ordering::SeqCst);
    let out = work();
    ARMED.store(false, Ordering::SeqCst);
    let zones = ZONES.load(Ordering::SeqCst);
    let kept = LAST_BLOCKS.lock().unwrap()[..zones.min(KEPT)].to_vec();
    (out, zones, DIRTY.load(Ordering::SeqCst), kept)
}

/// Témoin : l'espion voit une grande zone rendue sale, et la compte même
/// quand une zone propre est rendue après elle (ce que le test d'avant
/// 0.9.0 ne voyait pas).
#[test]
fn spy_judges_every_zone_not_only_the_last() {
    let _serial = SERIAL.lock().unwrap();
    let ((), zones, dirty, kept) = watched(|| {
        drop(std::hint::black_box(vec![0xa7u8; 2 * WATCHED]));
        drop(std::hint::black_box(vec![0u8; 2 * WATCHED]));
    });
    assert_eq!((zones, dirty), (2, 1));
    assert_eq!(kept[0], [0xa7; 1024]);
    assert_eq!(kept[1], [0; 1024]);
}

#[test]
fn regression_i1_argon2_memory_is_erased_before_release() {
    let _serial = SERIAL.lock().unwrap();
    let params = KdfParams::new(65_536, 3, 1).unwrap();
    let (key, zones, dirty, kept) =
        watched(|| argon::argon2id(&params, b"phrase de passe de test", &[7; 16]).unwrap());
    assert!(zones >= 1, "aucune grande zone rendue ?");
    for (i, last) in kept.iter().enumerate() {
        let mut h = Blake2b256::new();
        h.update(32u32.to_le_bytes());
        h.update(last);
        let rebuilt: [u8; 32] = h.finalize().into();
        assert_ne!(
            &rebuilt,
            key.expose(),
            "clé reconstruite depuis la zone rendue numéro {i}"
        );
    }
    assert_eq!(
        dirty, 0,
        "{dirty} zones sur {zones} rendues sans être effacées"
    );
}

/// Au plafond d'Onyx (256 Mio, 4 passes, 4 voies), le calcul aboutit et sa
/// mémoire est effacée.
#[test]
fn ceiling_parameters_run_and_are_erased() {
    use onyx_crypto::argon::{M_KIB_MAX, P_MAX, T_MAX};
    let _serial = SERIAL.lock().unwrap();
    let params = KdfParams::new(M_KIB_MAX, T_MAX, P_MAX).unwrap();
    let (key, zones, dirty, _) =
        watched(|| argon::argon2id(&params, b"phrase de mesure", &[9; 16]).unwrap());
    assert_ne!(key.expose(), &[0; 32]);
    assert!(zones >= 1);
    assert_eq!(
        dirty, 0,
        "{dirty} zones sur {zones} rendues sans être effacées"
    );
}

/// Mesure, non exigence : durée d'une dérivation au plafond (le plus qu'un
/// en-tête hostile puisse faire dépenser par essai, relecture I-5) et aux
/// valeurs proposées pour une connexion. À lire avec
/// `cargo test --release --test argon_memoire -- --ignored --nocapture`, sur
/// une machine au calme ; ignoré ailleurs, parce qu'il n'affirme rien.
#[test]
#[ignore = "mesure de durée, sans affirmation : à lancer à la main"]
fn report_the_cost_of_ceiling_and_login_parameters() {
    let _serial = SERIAL.lock().unwrap();
    for (m, t, p) in [
        (262_144, 4, 4),
        (262_144, 3, 4),
        (131_072, 3, 4),
        (65_536, 3, 4),
        (65_536, 3, 1),
    ] {
        let params = KdfParams::new(m, t, p).unwrap();
        let start = Instant::now();
        argon::argon2id(&params, b"phrase de mesure", &[9; 16]).unwrap();
        eprintln!(
            "argon2id {} Mio, {t} passes, {p} voies : {:.2} s",
            m / 1024,
            start.elapsed().as_secs_f64()
        );
    }
}
