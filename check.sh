#!/usr/bin/env bash
# Porte de qualité d'Onyx : documents, format, lints, tests, documentation,
# chaque combinaison de fonctionnalités (familles seules, toutes, celles des
# clients, puis toutes pour clippy), effacement mesuré en profil optimisé et
# mutants écrits à la main, construction sans `std` et garde du plantage de
# rustc, absence de code C, essai de la porte elle-même, fuzzing court, Miri. Chaque étape vérifie ce qui existe. Construction
# reproductible pour un chemin donné : Cargo.lock versionné, toute commande
# en `--locked` ; deux dossiers différents donnent des `.rlib` différents
# (chemins embarqués, aucun `--remap-path-prefix`).
# Usage : ./check.sh                    (tout)
#         ./check.sh --no-miri          (sans Miri, pour itérer vite)
#         ./check.sh --miri-only [crate] (Miri seul, d'une crate ou de toutes)
# REQUIRE_MIRI=1 : échec si la chaîne de Miri manque (au lieu de sauter).
# Compilation bornée à 2 tâches par défaut (CARGO_BUILD_JOBS pour changer) ;
# Miri, 2 processus à la fois (MIRI_JOBS), chaque test plafonné à
# MIRI_TEST_SECONDS secondes (600 par défaut) ; fuzzing, FUZZ_SECONDS
# secondes par cible (20 par défaut, 0 pour sauter), FUZZ_JOBS cibles à la
# fois (2 par défaut) ; MUTANTS=0 saute les mutants écrits à la main (une
# centaine de compilations).
# Sur une machine partagée, lancer dans un cgroup à mémoire plafonnée
# (cœurs réservés, sans swap) : un défaut d'allocation tue alors ce seul
# processus. Le fuzzing tourne en plus sous `ulimit -v` (FUZZ_MEMORY_KIB,
# 2 Gio par défaut) et sous un délai (`timeout`).
set -euo pipefail

cd "$(dirname "$0")"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}"
export RUST_TEST_THREADS="${RUST_TEST_THREADS:-2}"
# Pas de cache incrémental : une porte se passe d'un trait, et ce cache
# coûte des centaines de Mio de disque par combinaison de fonctionnalités.
export CARGO_INCREMENTAL="${CARGO_INCREMENTAL:-0}"

# Chaîne nocturne figée qui porte Miri (la chaîne stable vient de
# `rust-toolchain.toml`).
MIRI_TOOLCHAIN="${MIRI_TOOLCHAIN:-nightly-2026-12-06}"
# Crates passées sous Miri : la bibliothèque (le banc de fuzzing ne fait
# qu'appeler son code).
MIRI_PACKAGES=(onyx-crypto)

step() { printf '\n== %s\n' "$*"; }
# Miri, fuzzing et fichiers de travail : voir scripts/porte.sh.
# shellcheck source=scripts/porte.sh
source scripts/porte.sh

MODE="${1:-}"
case "$MODE" in
    "" | --no-miri) ;;
    --miri-only)
        if [[ -n "${2:-}" ]]; then MIRI_PACKAGES=("$2"); fi
        ;;
    *) echo "usage : $0 [--no-miri | --miri-only [crate]]" >&2; exit 2 ;;
esac

if [[ "$MODE" != "--miri-only" ]]; then
    step "documents, versions, contenus interdits (scripts/verifier-docs.py)"
    python3 -I scripts/verifier-docs.py

    step "cargo fmt --check"
    cargo fmt --all -- --check

    step "cargo clippy --all-targets -- -D warnings"
    cargo clippy --locked --workspace --all-targets --all-features -- -D warnings

    step "cargo test"
    cargo test --locked --workspace --all-features

    # Effacement mesuré aussi dans le profil que livrent les clients
    # (relecture I-3) ; puis les mutants qui retirent un balayage ou un
    # effacement, que `cargo mutants` n'engendre pas (relecture M-9).
    step "effacement en profil optimisé (cargo test --release)"
    cargo test --locked --release -p onyx-crypto --all-features \
        --test effacement --test argon_memoire -- --test-threads=1

    if [[ "${MUTANTS:-1}" != "0" ]]; then
        step "mutants écrits à la main (scripts/mutants.py)"
        python3 -I scripts/mutants.py
    fi

    step "cargo doc (avertissements refusés)"
    RUSTDOCFLAGS="-D warnings" cargo doc --locked --workspace --all-features --no-deps --quiet

    # Fonctionnalités : une par famille, aucune par défaut. Chaque
    # combinaison passe clippy, les tests, la documentation et la
    # construction sans `std` (moteurs portables de `.cargo/config.toml`) :
    # le socle seul, chaque famille seule, toutes ensemble, et celle de
    # chaque client. Dans l'espace de travail, le banc de fuzzing tire `std` :
    # seule une construction pour une cible sans `std` prouve que la
    # bibliothèque reste `no_std` + `alloc`.
    combos=(
        ""
        hash kdf password random aead sign legacy tls
        "aead,hash,kdf,legacy,password,random,sign,tls"
        "hash,sign"                     # Géode
        "aead,hash,kdf,password,random" # Obsidienne
        "legacy"                        # Tourmaline (WPA2)
        "legacy,tls"                    # Tourmaline (WPA2, TLS 1.3)
    )
    for features in "${combos[@]}"; do
        step "fonctionnalités [${features:-socle seul}] : clippy, tests, doc, no_std"
        one=(--locked -p onyx-crypto --no-default-features --features "$features")
        cargo clippy "${one[@]}" --all-targets -- -D warnings
        cargo test "${one[@]}" --quiet
        RUSTDOCFLAGS="-D warnings" cargo doc "${one[@]}" --no-deps --quiet
        cargo build "${one[@]}" --quiet --target x86_64-unknown-none
    done

    # Toutes les combinaisons des familles (2^n) passent `clippy -D
    # warnings`, code de test compris (relecture N-12 : quatorze des 64 de
    # 0.13.0 avertissaient, que les combinaisons ci-dessus ne jouaient pas).
    families=(hash kdf password random aead sign legacy tls)
    total=$((1 << ${#families[@]}))
    step "les $total combinaisons de fonctionnalités : clippy -D warnings"
    for ((mask = 0; mask < total; mask++)); do
        features=""
        for ((bit = 0; bit < ${#families[@]}; bit++)); do
            if (((mask >> bit) & 1)); then features+="${features:+,}${families[bit]}"; fi
        done
        cargo clippy --locked --quiet -p onyx-crypto --no-default-features \
            --features "$features" --all-targets -- -D warnings || {
            echo "clippy refuse la combinaison [${features:-socle seul}]" >&2
            exit 1
        }
    done
    echo "$total combinaisons sur $total sans avertissement"

    # Garde du plantage de rustc 1.96.0 (SIGILL sur `poly1305` AVX2 et sur
    # le dorsal vectoriel de `curve25519-dalek` pour x86_64-unknown-none) :
    # une famille qui en dépend refuse de se construire sans ses moteurs
    # portables, avec la marche à suivre ; avec ses seules options, elle se
    # construit (par LLVM, `cargo build`) ; les autres familles n'en
    # demandent aucune. `cargo check` ne passe pas par LLVM : le refus se
    # vérifie sans déclencher le plantage. `RUSTFLAGS` remplace les options
    # de `.cargo/config.toml`.
    step "garde : chaque famille n'exige que ses moteurs portables sur x86_64 sans SSE2 (none, uefi)"
    refused() {
        local features=$1 flags=$2 out
        if out="$(RUSTFLAGS="$flags" cargo check "${nostd[@]}" --features "$features" 2>&1)"; then
            echo "onyx-crypto [$features] se construit sans ses moteurs portables : la garde a disparu" >&2
            exit 1
        fi
        if ! grep -q "($features) sur x86_64 sans SSE2 : moteurs portables exigés" <<<"$out"; then
            echo "échec inattendu de onyx-crypto [$features] sans moteurs portables :" >&2
            echo "$out" >&2
            exit 1
        fi
    }
    soft_random='--cfg chacha20_backend="soft"'
    soft_aead='--cfg poly1305_backend="soft" --cfg chacha20_backend="soft"'
    soft_sign='--cfg curve25519_dalek_backend="serial"'
    soft_legacy='--cfg aes_backend="soft" --cfg sha1_backend="soft"'
    soft_tls="--cfg aes_backend=\"soft\" --cfg polyval_backend=\"soft\" $soft_aead $soft_sign"
    # x86_64-unknown-uefi (Galet) plante comme la cible nue (relecture S-3,
    # vérifié en 0.7.1) : la garde la couvre aussi.
    for bare in x86_64-unknown-none x86_64-unknown-uefi; do
        nostd=(--locked --quiet -p onyx-crypto --no-default-features --target "$bare"
            --target-dir target/garde)
        refused random ""
        refused random "$soft_sign"
        refused aead ""
        refused aead "$soft_sign"
        refused aead "$soft_random"
        refused sign ""
        refused sign "$soft_aead"
        refused legacy ""
        refused legacy "$soft_aead"
        refused legacy '--cfg aes_backend="soft"'
        refused legacy '--cfg sha1_backend="soft"'
        RUSTFLAGS="$soft_legacy" cargo build "${nostd[@]}" --features legacy
        refused tls "$soft_sign"
        refused tls "$soft_aead $soft_sign"
        refused tls "$soft_aead $soft_sign --cfg aes_backend=\"soft\""
        refused tls "$soft_aead $soft_sign --cfg polyval_backend=\"soft\""
        refused tls "$soft_legacy --cfg polyval_backend=\"soft\" $soft_sign"
        RUSTFLAGS="$soft_tls" cargo build "${nostd[@]}" --features tls
        RUSTFLAGS="$soft_random" cargo build "${nostd[@]}" --features hash,kdf,password,random
        RUSTFLAGS="$soft_aead" cargo build "${nostd[@]}" --features aead
        RUSTFLAGS="$soft_sign" cargo build "${nostd[@]}" --features sign
        RUSTFLAGS="" cargo build "${nostd[@]}" --features hash,kdf,password
    done

    # Le fournisseur de `rustls` : `no_std` + `alloc` sur les deux cibles
    # sans `std`, avec les seuls moteurs portables de `tls`, en dev et en
    # release ; puis les poignées de main TLS 1.3 de l'hôte en release.
    step "onyx-rustls : no_std (none, uefi), poignées de main TLS 1.3 en release"
    for bare in x86_64-unknown-none x86_64-unknown-uefi; do
        for profile in "" --release; do
            RUSTFLAGS="$soft_tls" cargo build --locked --quiet -p onyx-rustls $profile \
                --target "$bare" --target-dir target/garde
        done
    done
    cargo test --locked --release --quiet -p onyx-rustls

    # Aucun code C (décision du 2026-12-11) : toute crate de l'arbre, locale
    # ou non, dépendances de développement et de construction comprises, pour
    # l'hôte et pour la cible sans `std`. Ni liaison ni outil de construction
    # de C, ni `links`, ni script de construction hors d'une liste blanche
    # relue (aucun dans une crate locale), ni bloc `extern`, ni fichier de C ;
    # et un `cargo` qui échoue fait échouer le contrôle (relectures M-7 et
    # N-B). `scripts/essai-porte.sh` l'éprouve sur des dépôts factices.
    step "aucun code C (scripts/aucun-c.py)"
    python3 -I scripts/aucun-c.py

    # La porte elle-même : chaque étape qui compte ses résultats échoue s'il
    # en manque, aucun fichier de travail suspect n'est relu, un test ignoré
    # n'est pas un test vert, un mutant n'est tué que par un test qui échoue,
    # et le contrôle « aucun C » refuse une crate locale qui en compile.
    step "essai de la porte (scripts/essai-porte.sh)"
    bash scripts/essai-porte.sh

    # Et l'essai lui-même : chaque contrôle retiré de la porte, des mutants
    # ou du contrôle « aucun C » doit le faire échouer (relecture N-C).
    step "mutants de la porte (scripts/mutants-porte.py)"
    python3 -I scripts/mutants-porte.py

    # Fuzzing maison, déterministe : chaque cible tourne FUZZ_SECONDS
    # secondes, FUZZ_JOBS à la fois ; un échec affiche la graine du cas et
    # la commande qui le rejoue.
    if [[ -f crates/onyx-fuzz/src/main.rs && "${FUZZ_SECONDS:-20}" != "0" ]]; then
        step "fuzzing : ${FUZZ_SECONDS:-20} s par cible"
        cargo build --locked --release --quiet -p onyx-fuzz --bin onyx-fuzz
        fuzz_all target/release/onyx-fuzz
    fi
fi

if [[ "$MODE" == "--no-miri" ]]; then
    step "Miri sauté (--no-miri)"
elif cargo "+${MIRI_TOOLCHAIN}" miri --version >/dev/null 2>&1; then
    step "cargo +${MIRI_TOOLCHAIN} miri test (un processus par test)"
    miri_all
elif [[ "${REQUIRE_MIRI:-0}" == "1" || "$MODE" == "--miri-only" ]]; then
    echo "Miri absent pour ${MIRI_TOOLCHAIN} alors qu'il est exigé" >&2
    exit 1
else
    step "Miri absent pour ${MIRI_TOOLCHAIN} : étape sautée"
fi

step "check.sh : tout est vert"
