#!/usr/bin/env bash
# Porte de qualité d'Onyx : documents, format, lints, tests, documentation,
# chaque combinaison de fonctionnalités (familles seules, toutes, celles des
# clients), effacement mesuré en profil optimisé et mutants d'effacement,
# construction sans `std` et garde du plantage de rustc, absence de code C,
# fuzzing court, Miri. Chaque étape vérifie ce qui existe. Construction
# reproductible : Cargo.lock versionné, toute commande en `--locked`.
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
        step "mutants d'effacement (scripts/mutants-effacement.py)"
        python3 -I scripts/mutants-effacement.py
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
    step "garde : chaque famille n'exige que ses moteurs portables sur x86_64-unknown-none"
    nostd=(--locked --quiet -p onyx-crypto --no-default-features --target x86_64-unknown-none
        --target-dir target/garde)
    refused() {
        local features=$1 flags=$2 out
        if out="$(RUSTFLAGS="$flags" cargo check "${nostd[@]}" --features "$features" 2>&1)"; then
            echo "onyx-crypto [$features] se construit sans ses moteurs portables : la garde a disparu" >&2
            exit 1
        fi
        if ! grep -q "($features) sur x86_64-unknown-none : moteurs portables exigés" <<<"$out"; then
            echo "échec inattendu de onyx-crypto [$features] sans moteurs portables :" >&2
            echo "$out" >&2
            exit 1
        fi
    }
    soft_aead='--cfg poly1305_backend="soft" --cfg chacha20_backend="soft"'
    soft_sign='--cfg curve25519_dalek_backend="serial"'
    refused aead ""
    refused aead "$soft_sign"
    refused sign ""
    refused sign "$soft_aead"
    RUSTFLAGS="$soft_aead" cargo build "${nostd[@]}" --features aead
    RUSTFLAGS="$soft_sign" cargo build "${nostd[@]}" --features sign
    RUSTFLAGS="" cargo build "${nostd[@]}" --features hash,kdf,password,random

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

    # Fuzzing maison, déterministe : chaque cible tourne FUZZ_SECONDS
    # secondes, FUZZ_JOBS à la fois ; un échec affiche la graine du cas et
    # la commande qui le rejoue.
    if [[ -f crates/onyx-fuzz/src/main.rs && "${FUZZ_SECONDS:-20}" != "0" ]]; then
        step "fuzzing : ${FUZZ_SECONDS:-20} s par cible"
        cargo build --locked --release --quiet -p onyx-fuzz --bin onyx-fuzz
        fuzz_jobs="${FUZZ_JOBS:-2}"
        status=0
        while IFS= read -r target; do
            while (($(jobs -rp | wc -l) >= fuzz_jobs)); do
                wait -n || status=1
            done
            (
                ulimit -v "${FUZZ_MEMORY_KIB:-2097152}"
                exec timeout "$((${FUZZ_SECONDS:-20} + 120))" \
                    target/release/onyx-fuzz "$target" --seconds "${FUZZ_SECONDS:-20}"
            ) &
        done < <(target/release/onyx-fuzz --list)
        while (($(jobs -rp | wc -l) > 0)); do
            wait -n || status=1
        done
        if ((status != 0)); then
            echo "fuzzing : au moins une cible a échoué" >&2
            exit 1
        fi
    fi
fi

# Miri interprète sur un seul fil : chaque test passe dans son propre
# processus, MIRI_JOBS à la fois, après une compilation commune ; un test
# qui dépasse MIRI_TEST_SECONDS échoue.
miri() {
    export MIRIFLAGS="${MIRIFLAGS:-}"
    local cargo=(cargo "+${MIRI_TOOLCHAIN}" miri test --locked --quiet --all-features)
    local jobs="${MIRI_JOBS:-2}" limit="${MIRI_TEST_SECONDS:-600}"
    local dir pkg t name target
    # Journaux sous target/ (et non sous /tmp) : ils restent lisibles après
    # la fin, jusqu'au passage suivant, même après un redémarrage.
    local work="target/miri-check"
    rm -rf "$work"
    mkdir -p "$work"
    : >"$work/list"
    : >"$work/times"
    for pkg in "${MIRI_PACKAGES[@]}"; do
        "${cargo[@]}" -p "$pkg" --no-run
    done
    # Liste des tests : paquet, cible, nom.
    for pkg in "${MIRI_PACKAGES[@]}"; do
        dir="crates/$pkg/"
        local targets=()
        [[ -f "${dir}src/lib.rs" ]] && targets+=("--lib")
        for t in "${dir}"tests/*.rs; do
            [[ -f "$t" ]] && targets+=("--test=$(basename "$t" .rs)")
        done
        for target in "${targets[@]}"; do
            "${cargo[@]}" -p "$pkg" "$target" -- --list --format terse 2>/dev/null \
                | sed -n 's/: test$//p' \
                | while IFS= read -r name; do
                    printf '%s\t%s\t%s\n' "$pkg" "$target" "$name"
                done >>"$work/list"
        done
    done
    run_one() {
        local start=$SECONDS log
        log="$work/$(printf '%s' "$1$2$3" | tr -c 'A-Za-z0-9_' '_').log"
        timeout "$limit" "${cargo[@]}" -p "$1" "$2" -- --exact "$3" >"$log" 2>&1 || {
            echo "$1 $2 $3" >>"$work/failed"
            return
        }
        echo "$((SECONDS - start)) s  $1 $2 $3" >>"$work/times"
    }
    echo "$(wc -l <"$work/list") tests sous Miri, $jobs à la fois, $limit s au plus chacun"
    while IFS=$'\t' read -r pkg target name; do
        while (($(jobs -rp | wc -l) >= jobs)); do
            wait -n || true
        done
        run_one "$pkg" "$target" "$name" &
    done <"$work/list"
    wait
    echo "Les plus lents :"
    # sed lit toute l'entrée : avec head, sort pourrait mourir de SIGPIPE et
    # pipefail ferait échouer le script alors que tout est vert.
    sort -rn "$work/times" | sed -n 1,8p
    if [[ -s "$work/failed" ]]; then
        echo "Échecs sous Miri (ou plafond de durée dépassé) :" >&2
        while IFS= read -r f; do
            echo "--- $f" >&2
            tail -n 40 "$work/$(printf '%s' "${f// /}" | tr -c 'A-Za-z0-9_' '_').log" >&2 || true
        done <"$work/failed"
        return 1
    fi
}

if [[ "$MODE" == "--no-miri" ]]; then
    step "Miri sauté (--no-miri)"
elif cargo "+${MIRI_TOOLCHAIN}" miri --version >/dev/null 2>&1; then
    step "cargo +${MIRI_TOOLCHAIN} miri test (un processus par test)"
    miri
elif [[ "${REQUIRE_MIRI:-0}" == "1" || "$MODE" == "--miri-only" ]]; then
    echo "Miri absent pour ${MIRI_TOOLCHAIN} alors qu'il est exigé" >&2
    exit 1
else
    step "Miri absent pour ${MIRI_TOOLCHAIN} : étape sautée"
fi

step "check.sh : tout est vert"
