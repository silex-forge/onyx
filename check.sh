#!/usr/bin/env bash
# Porte de qualité d'Onyx : documents, format, lints, tests, documentation,
# chaque combinaison de fonctionnalités (familles seules, toutes, celles des
# clients), effacement mesuré en profil optimisé et mutants d'effacement,
# construction sans `std` et garde du plantage de rustc, absence de code C,
# fuzzing court, Miri. Chaque étape vérifie ce qui existe. Construction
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
# fois (2 par défaut) ; MUTANTS_EFFACEMENT=0 saute les mutants
# d'effacement (une vingtaine de compilations).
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

    if [[ "${MUTANTS_EFFACEMENT:-1}" != "0" ]]; then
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
        hash kdf password random aead sign
        "aead,hash,kdf,password,random,sign"
        "hash,sign"                     # Géode
        "aead,hash,kdf,password,random" # Obsidienne
    )
    for features in "${combos[@]}"; do
        step "fonctionnalités [${features:-socle seul}] : clippy, tests, doc, no_std"
        one=(--locked -p onyx-crypto --no-default-features --features "$features")
        cargo clippy "${one[@]}" --all-targets -- -D warnings
        cargo test "${one[@]}" --quiet
        RUSTDOCFLAGS="-D warnings" cargo doc "${one[@]}" --no-deps --quiet
        cargo build "${one[@]}" --quiet --target x86_64-unknown-none
    done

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
        RUSTFLAGS="$soft_random" cargo build "${nostd[@]}" --features hash,kdf,password,random
        RUSTFLAGS="$soft_aead" cargo build "${nostd[@]}" --features aead
        RUSTFLAGS="$soft_sign" cargo build "${nostd[@]}" --features sign
        RUSTFLAGS="" cargo build "${nostd[@]}" --features hash,kdf,password
    done

    # Aucun code C (décision du 2026-12-11) : ni crate `*-sys`, ni liaison
    # FFI, ni outil de construction de C (`cc`, `cmake`, `bindgen`,
    # `pkg-config`), dépendances de développement et de construction
    # comprises, pour l'hôte et pour la cible sans `std`. La vérification
    # croisée passe par les vecteurs versés dans tests/vecteurs/.
    step "aucun code C dans l'arbre de dépendances"
    host="$(rustc -vV | sed -n 's/^host: //p')"
    for target in "$host" x86_64-unknown-none; do
        bad="$(cargo tree --locked --workspace --all-features -e all --target "$target" \
            --prefix none --format '{p}' | awk '{print $1}' | sort -u |
            grep -E -- '-sys$|^(cc|cmake|bindgen|pkg-config|libc|vcpkg|openssl|autocfg-c)$' || true)"
        if [[ -n "$bad" ]]; then
            echo "code C ou FFI dans l'arbre pour $target : $bad" >&2
            exit 1
        fi
    done

    # Liste noire complétée par deux contrôles positifs (relecture M-7) :
    # aucune crate ne déclare `links` (lien vers une bibliothèque native), et
    # seules les crates de la liste blanche, à leur version épinglée, ont un
    # script de construction. Chacun a été lu : il n'exécute que `rustc`
    # (version ou fonctions de la cible), aucun compilateur de C. Une version
    # nouvelle doit être relue avant d'entrer dans la liste.
    step "aucun lien natif, scripts de construction en liste blanche"
    for target in "$host" x86_64-unknown-none; do
        cargo tree --locked --workspace --all-features -e all --target "$target" \
            --prefix none --format '{p}'
    done | awk '$2 ~ /^v[0-9]/ && $3 !~ /^\(\// {print $1, substr($2, 2)}' | sort -u |
        python3 -I -c '
import glob, os, sys, tomllib
allowed = {"cpufeatures 0.3.2", "curve25519-dalek 5.1.0", "proc-macro2 1.0.107", "quote 1.0.47"}
home = os.environ.get("CARGO_HOME", os.path.expanduser("~/.cargo"))
bad = []
for line in sys.stdin:
    name, version = line.split()
    found = glob.glob(f"{home}/registry/src/*/{name}-{version}/Cargo.toml")
    if not found:
        bad.append(f"{name} {version} : source introuvable")
        continue
    package = tomllib.load(open(found[0], "rb"))["package"]
    root = os.path.dirname(found[0])
    build = package.get("build", "build.rs" if os.path.exists(f"{root}/build.rs") else False)
    links = package.get("links")
    if links:
        bad.append(f"{name} {version} : links = {links}")
    if build and f"{name} {version}" not in allowed:
        bad.append(f"{name} {version} : script de construction hors liste blanche")
if bad:
    sys.exit("\n".join(bad))
'

    # La porte elle-même : chaque étape qui compte ses résultats échoue s'il
    # en manque, et aucun fichier de travail suspect n'est relu.
    step "essai de la porte (scripts/essai-porte.sh)"
    bash scripts/essai-porte.sh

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
