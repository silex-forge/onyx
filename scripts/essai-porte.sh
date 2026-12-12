#!/usr/bin/env bash
# Essai de la porte de qualité : ses étapes doivent **échouer** quand elles
# ne produisent pas tous leurs résultats, quand une écriture est refusée,
# quand un fichier de travail n'est pas un fichier ordinaire borné, quand un
# test est ignoré sans raison écrite, quand un mutant échoue à se construire
# (ce n'est pas un mutant tué), quand une crate locale compile du C ; et
# réussir quand tout est vert. Faux `cargo`, faux banc de fuzzing et dépôts
# factices écrits sous target/essai-porte ; les sources du dépôt sont mutées
# par scripts/mutants.py lui-même, puis vérifiées intactes.
#
# Écriture refusée simulée par un dossier et un fichier en lecture seule
# (`chmod a-w`). Jamais de lien vers /dev/full, /dev/zero ou /dev/urandom :
# un fichier relu par la porte rendrait des zéros sans fin. Les liens
# employés visent /dev/null, qui rend la fin de fichier aussitôt, ou un petit
# fichier ordinaire.
#
# Usage : scripts/essai-porte.sh (depuis la racine du dépôt ; check.sh le
# lance). L'essai se plafonne lui-même en mémoire virtuelle (ESSAI_MEMORY_KIB,
# 4 Gio par défaut) : il ne compte pas sur le plafond de qui l'appelle
# (relecture N-13).
set -euo pipefail
cd "$(dirname "$0")/.."
ulimit -v "${ESSAI_MEMORY_KIB:-4194304}"
# shellcheck source=scripts/porte.sh
source scripts/porte.sh

root="target/essai-porte"
restore() { chmod -R u+w "$root" 2>/dev/null || true; }
trap restore EXIT
restore
rm -rf "$root"
mkdir -p "$root/bin" "$root/crates/fake/src" "$root/crates/fake/tests"
: >"$root/crates/fake/src/lib.rs"
: >"$root/crates/fake/tests/t.rs"
failures=0
# ESSAI_PARTS : parties à jouer (toutes par défaut ; scripts/mutants-porte.py
# ne joue que celle que vise chacun de ses mutants).
parts="${ESSAI_PARTS:-fichiers miri fuzz mutants aucun-c}"
part() { [[ " $parts " == *" $1 "* ]]; }

# expect ok|fail QUOI MOTIF COMMANDE… : la commande doit réussir ou échouer,
# et sa sortie contenir MOTIF (la raison attendue, pas une autre).
expect() {
    local want="$1" what="$2" pattern="$3" rc=0
    shift 3
    # Dans un sous-shell : une fonction de la porte qui s'arrêterait
    # (`exit`, `set -e`) n'emporte pas l'essai avec elle.
    ("$@") >"$root/out" 2>&1 || rc=$?
    restore
    if [[ "$want" == ok && $rc -ne 0 ]] || [[ "$want" == fail && $rc -eq 0 ]] ||
        { [[ -n "$pattern" ]] && ! grep -qF -- "$pattern" "$root/out"; }; then
        echo "ÉCHEC de l'essai : $what (attendu $want avec « $pattern », code $rc)" >&2
        sed -n 1,20p "$root/out" >&2
        failures=$((failures + 1))
    else
        echo "  $what : $want, comme attendu"
    fi
}

if part fichiers; then
    # --- fichiers de travail
    printf 'a\n' >"$root/ordinaire"
    ln -s /dev/null "$root/lien"
    # Un lien vers un fichier ordinaire est refusé aussi : `stat` mesurerait le
    # lien, et le plafond de taille ne vaudrait rien (relecture N-C, mutant P10).
    ln -s ordinaire "$root/lien-ordinaire"
    mkfifo "$root/tube"
    mkdir "$root/dossier"
    truncate -s $((WORK_FILE_MAX + 1)) "$root/gros"
    expect ok "fichier ordinaire" "" work_file "$root/ordinaire"
    expect fail "lien vers un périphérique" "pas un fichier ordinaire" work_file "$root/lien"
    expect fail "lien vers un fichier ordinaire" "pas un fichier ordinaire" work_file "$root/lien-ordinaire"
    expect fail "tube" "pas un fichier ordinaire" work_file "$root/tube"
    expect fail "dossier" "pas un fichier ordinaire" work_file "$root/dossier"
    expect fail "fichier trop grand" "octets, plus de" work_file "$root/gros"
    expect fail "fichier absent" "pas un fichier ordinaire" work_file "$root/absent"
fi

if part miri; then
    # --- Miri, par un faux cargo : FAKE dit ce qu'il simule. La fausse crate a
    # deux cibles (`--lib`, `--test=t`), trois tests chacune.
    cat >"$root/bin/cargo" <<'EOF'
#!/usr/bin/env bash
args=" $* "
work="$MIRI_WORK"
ran='test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 2 filtered out'
skipped='test result: ok. 0 passed; 0 failed; 1 ignored; 0 measured; 2 filtered out'
case "$args" in
  *" --no-run "*)
    if [[ "$FAKE" == list-linked ]]; then
      printf 'fake\t--lib\talpha\n' >"$work/ailleurs"
      rm -f "$work/list"; ln -s ailleurs "$work/list"
    fi
    exit 0 ;;
  *" --list "*)
    [[ "$FAKE" == list-fails ]] && exit 1
    [[ "$FAKE" == list-partly-fails && "$args" == *" --test=t "* ]] && exit 1
    [[ "$FAKE" == list-empty ]] && exit 0
    printf 'alpha: test\nbeta: test\ngamma: test\n' ;;
  *" --exact "*)
    lib_beta=0
    [[ "$args" == *" --lib "* && "$args" == *" beta "* ]] && lib_beta=1
    case "$FAKE" in
      refused) chmod a-w "$work" "$work/times" "$work/ignored"; exit 101 ;;
      one-fails) ((lib_beta)) && exit 1 ;;
      lost) ((lib_beta)) && { chmod a-w "$work/times"; echo "$ran"; exit 0; } ;;
      linked) rm -f "$work/times"; ln -s /dev/null "$work/times" ;;
      failed-linked)
        if ((lib_beta)); then
          printf 'fake --lib beta\n' >"$work/ailleurs"
          ln -s ailleurs "$work/failed"
        fi ;;
      ignored | ignored-justified) ((lib_beta)) && { echo "$skipped"; exit 0; } ;;
      nothing-ran)
        ((lib_beta)) && {
          echo 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 3 filtered out'
          exit 0
        } ;;
    esac
    echo "$ran"
    exit 0 ;;
esac
exit 0
EOF
    chmod +x "$root/bin/cargo"
    printf '# essai\nfake\t--lib\tbeta\ttrop lent sous Miri (essai)\n' >"$root/ignores-beta"
    printf 'fake\t--lib\tgamma\tne devrait plus être ignoré (essai)\n' >"$root/ignores-gamma"
    printf '# aucune justification\n' >"$root/ignores-vide"
    miri_case() {
        (
            export FAKE="$1" PATH="$PWD/$root/bin:$PATH"
            MIRI_TOOLCHAIN=faux MIRI_PACKAGES=(fake) MIRI_JOBS=1
            MIRI_IGNORES="${2:-absent}"
            cd "$root" && export MIRI_WORK=miri && miri_all
        )
    }
    expect ok "Miri, tout vert" "6 tests exécutés et verts, 0 ignorés et justifiés, sur 6 listés" miri_case ok
    expect fail "Miri, écritures refusées (disque plein)" "0 tests exécutés et 0 ignorés sur 6" miri_case refused
    expect fail "Miri, un test échoue" "Échecs sous Miri" miri_case one-fails
    expect fail "Miri, des résultats perdus" "1 tests exécutés et 0 ignorés sur 6" miri_case lost
    expect fail "Miri, fichier de travail remplacé par un lien" "pas un fichier ordinaire" miri_case linked
    expect fail "Miri, liste remplacée par un lien" "pas un fichier ordinaire" miri_case list-linked
    expect fail "Miri, fichier des échecs remplacé par un lien" "pas un fichier ordinaire" miri_case failed-linked
    expect fail "Miri, liste illisible" "illisible ou non écrite" miri_case list-fails
    expect fail "Miri, liste illisible pour une cible sur deux" "illisible ou non écrite" miri_case list-partly-fails
    expect fail "Miri, aucun test listé" "aucun test listé" miri_case list-empty
    expect fail "Miri, un test ignoré sans fichier de justifications" "pas de fichier de justifications" miri_case ignored
    expect fail "Miri, un test ignoré sans justification écrite" "ignoré sans justification écrite : fake --lib beta" miri_case ignored ignores-vide
    expect ok "Miri, un test ignoré et justifié" "5 tests exécutés et verts, 1 ignorés et justifiés, sur 6 listés" miri_case ignored-justified ignores-beta
    expect fail "Miri, justification d'un test qui s'exécute" "justification sans objet" miri_case ok ignores-gamma
    expect fail "Miri, code 0 sans test exécuté" "Échecs sous Miri" miri_case nothing-ran
fi

if part fuzz; then
    # --- fuzzing, par un faux banc
    cat >"$root/bin/fuzz" <<'EOF'
#!/usr/bin/env bash
if [[ "$1" == --list ]]; then
  [[ "$FAKE" == list-fails ]] && exit 1
  [[ "$FAKE" == list-empty ]] && exit 0
  printf 'un\ndeux\ntrois\n'
  exit 0
fi
echo "$1" >>"$CALLS"
[[ "$FAKE" == one-fails && "$1" == deux ]] && exit 1
[[ "$FAKE" == first-fails-fast && "$1" == un ]] && exit 1
[[ "$FAKE" == first-fails-fast ]] && sleep 0.3
exit 0
EOF
    chmod +x "$root/bin/fuzz"
    fuzz_case() {
        : >"$root/fuzz-calls"
        FAKE="$1" CALLS="$PWD/$root/fuzz-calls" FUZZ_SECONDS=1 FUZZ_JOBS=2 fuzz_all "$root/bin/fuzz"
    }
    expect ok "fuzzing, tout vert" "3 cibles vertes sur 3" fuzz_case ok
    expect fail "fuzzing, une cible échoue" "deux a échoué" fuzz_case one-fails
    expect fail "fuzzing, une cible échoue avant qu'on l'attende" "un a échoué" fuzz_case first-fails-fast
    expect fail "fuzzing, liste illisible" "--list a échoué" fuzz_case list-fails
    expect fail "fuzzing, aucune cible listée" "aucune cible listée" fuzz_case list-empty
    # Et rien n'est lancé : une liste vide ne devient pas une cible vide.
    if [[ -s "$root/fuzz-calls" ]]; then
        echo "ÉCHEC de l'essai : une cible a été lancée alors que la liste était vide" >&2
        failures=$((failures + 1))
    fi
fi

if part mutants; then
    # --- mutants : scripts/mutants.py mute vraiment les sources, et un faux
    # cargo répond d'après ce qu'il y voit. Il reconnaît une source mutée à son
    # empreinte (BASE), note chaque appel, et simule selon FAKE : un test qui
    # échoue (mutant tué), une construction qui échoue (rien n'est conclu : ce
    # n'est **pas** un mutant tué, relecture N-C), ou un test qui passe (mutant
    # survivant). Deux mutants suffisent à l'essai.
    sources() { find crates/onyx-crypto/src -type f -print0 | sort -z | xargs -0 sha256sum | sha256sum; }
    cat >"$root/bin/cargo" <<'EOF'
#!/usr/bin/env bash
now="$(find crates/onyx-crypto/src -type f -print0 | sort -z | xargs -0 sha256sum | sha256sum)"
if [[ "$now" == "$BASE" ]]; then
  echo intacte >>"$CALLS"
  [[ "$FAKE" == never-builds ]] && { echo "error: No space left on device (os error 28)" >&2; exit 101; }
  echo 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out'
  exit 0
fi
echo mutée >>"$CALLS"
case "$FAKE" in
  killed) echo 'test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out'; exit 101 ;;
  build-fails) echo "error[E0425]: cannot find value" >&2; exit 101 ;;
  disk-full) echo "error: failed to write: No space left on device (os error 28)" >&2; exit 101 ;;
  survives) echo 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out'; exit 0 ;;
  count-differs) printf 'test result: ok. 1 passed; 0 failed\ntest result: ok. 1 passed; 0 failed\n'; exit 0 ;;
esac
exit 0
EOF
    chmod +x "$root/bin/cargo"
    before="$(sources)"
    mutants_case() {
        : >"$root/calls"
        FAKE="$1" BASE="$before" CALLS="$PWD/$root/calls" PATH="$PWD/$root/bin:$PATH" \
            MUTANTS_FILTER='^Key32 non effacée$|^état du générateur non effacé$' \
            python3 -I scripts/mutants.py
    }
    # mutated ATTENDU QUOI : le faux cargo a-t-il vu une source mutée ?
    mutated() {
        local seen=non
        grep -qx mutée "$root/calls" && seen=oui
        if [[ "$seen" != "$1" ]]; then
            echo "ÉCHEC de l'essai : $2 (source mutée vue : $seen, attendu : $1)" >&2
            failures=$((failures + 1))
        fi
        if [[ "$(sources)" != "$before" ]]; then
            echo "ÉCHEC de l'essai : $2 a laissé une source modifiée" >&2
            failures=$((failures + 1))
        fi
    }
    expect ok "mutants, un test échoue : tués" "2 tués, 0 équivalents dits tels, 0 survivant, sur 2" mutants_case killed
    mutated oui "mutants tués"
    expect fail "mutants, la construction du mutant échoue : pas tué" "rien n'est conclu" mutants_case build-fails
    mutated oui "construction du mutant impossible"
    expect fail "mutants, disque plein pendant un mutant : pas tué" "rien n'est conclu" mutants_case disk-full
    mutated oui "disque plein pendant un mutant"
    expect fail "mutants, un test passe : survivant" "Key32 non effacée : survit" mutants_case survives
    mutated oui "mutant survivant"
    expect fail "mutants, nombre de résultats inattendu" "rien n'est conclu" mutants_case count-differs
    mutated oui "nombre de résultats inattendu"
    expect fail "mutants, la version non mutée ne se construit pas" "rien n'est conclu" mutants_case never-builds
    mutated non "version non mutée inconstructible"
fi

if part aucun-c; then
    # --- aucun C : des dépôts factices, examinés par scripts/aucun-c.py avec le
    # vrai cargo (aucune compilation : `cargo metadata` et `cargo tree`).
    c="$root/c"
    # workspace NOM MEMBRE… : espace de travail factice dont `app` est le premier
    # membre ; son Cargo.lock est engendré hors ligne (aucune dépendance externe).
    workspace() {
        local dir="$c/$1" members="" m
        shift
        for m in app "$@"; do members+="\"$m\", "; done
        mkdir -p "$dir/app/src"
        printf '[workspace]\nresolver = "3"\nmembers = [%s]\n' "$members" >"$dir/Cargo.toml"
        printf '[package]\nname = "app"\nversion = "0.0.1"\nedition = "2024"\n' >"$dir/app/Cargo.toml"
        : >"$dir/app/src/lib.rs"
    }
    # crate DÉPÔT NOM : crate locale vide.
    crate() {
        mkdir -p "$c/$1/$2/src"
        printf '[package]\nname = "%s"\nversion = "0.0.1"\nedition = "2024"\n' "$2" >"$c/$1/$2/Cargo.toml"
        : >"$c/$1/$2/src/lib.rs"
    }
    lock() { (cd "$c/$1" && cargo generate-lockfile --offline --quiet); }
    no_c() { python3 -I scripts/aucun-c.py "$c/$1"; }

    workspace propre
    lock propre
    expect ok "aucun C, dépôt propre" "aucun script de construction hors liste blanche" no_c propre

    # La preuve du relecteur (N-B) : une crate locale dont le script de
    # construction lance gcc et ar, sans la crate `cc`, sans clé `links`.
    workspace natif natif
    crate natif natif
    cat >"$c/natif/natif/build.rs" <<'EOF'
use std::{env, path::PathBuf, process::Command};
fn main() {
    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    let obj = out.join("code.o");
    assert!(Command::new("gcc").args(["-c", "-fPIC", "c/code.c", "-o"]).arg(&obj).status().unwrap().success());
    assert!(Command::new("ar").arg("crs").arg(out.join("libnatifc.a")).arg(&obj).status().unwrap().success());
    println!("cargo:rustc-link-search=native={}", out.display());
    println!("cargo:rustc-link-lib=static=natifc");
}
EOF
    printf '\n[dependencies]\nnatif = { path = "../natif" }\n' >>"$c/natif/app/Cargo.toml"
    lock natif
    expect fail "aucun C, crate locale dont le build.rs lance gcc" "aucun n'est admis dans une crate locale" no_c natif

    # Le script de construction du membre lui-même, sous un autre nom.
    workspace membre
    printf 'build = "prepare.rs"\n' >>"$c/membre/app/Cargo.toml"
    printf 'fn main() {}\n' >"$c/membre/app/prepare.rs"
    lock membre
    expect fail "aucun C, script de construction d'un membre, renommé" "aucun n'est admis dans une crate locale" no_c membre

    # Dépendance de construction locale, par chemin, hors de l'espace de travail.
    workspace outil
    crate outil-dehors outil
    printf 'links = "z"\n\n[workspace]\n' >>"$c/outil-dehors/outil/Cargo.toml"
    printf 'fn main() {}\n' >"$c/outil-dehors/outil/build.rs"
    printf '\n[build-dependencies]\noutil = { path = "../../outil-dehors/outil" }\n' >>"$c/outil/app/Cargo.toml"
    lock outil
    expect fail "aucun C, dépendance de construction par chemin qui déclare links" "links = z" no_c outil

    # Ni script ni `links` : un bloc `extern` et un attribut #[link] suffisent à
    # lier une bibliothèque du système.
    workspace externe
    printf '#[link(name = "z")]\nunsafe extern "C" {\n    pub fn zlibVersion() -> *const u8;\n}\n' >"$c/externe/app/src/lib.rs"
    lock externe
    expect fail "aucun C, bloc extern dans une crate locale" "bloc \`extern\` de fonctions étrangères" no_c externe
    expect fail "aucun C, attribut #[link] dans une crate locale" "attribut #[link]" no_c externe

    workspace fichier
    mkdir -p "$c/fichier/app/c"
    printf 'int natif_reponse(void) { return 42; }\n' >"$c/fichier/app/c/code.c"
    lock fichier
    expect fail "aucun C, fichier .c dans une crate locale" "fichier de C" no_c fichier

    workspace macro
    printf '\n[lib]\nproc-macro = true\n' >>"$c/macro/app/Cargo.toml"
    lock macro
    expect fail "aucun C, macro procédurale locale" "macro procédurale" no_c macro

    # `cargo tree` qui échoue : rien n'est conclu (avant 0.13.0, un `|| true`
    # avalait l'erreur et la première étape passait au vert).
    cat >"$root/bin/cargo" <<'EOF'
#!/usr/bin/env bash
if [[ "$1" == tree ]]; then
  echo "error: failed to load manifest" >&2
  exit 101
fi
exec "$REAL_CARGO" "$@"
EOF
    chmod +x "$root/bin/cargo"
    tree_fails() { REAL_CARGO="$(command -v cargo)" PATH="$PWD/$root/bin:$PATH" no_c propre; }
    expect fail "aucun C, cargo tree échoue" "rien n'est conclu" tree_fails
    # Sans Cargo.lock, `--locked` refuse : l'arbre n'est pas lu, rien n'est conclu.
    workspace sans-verrou
    expect fail "aucun C, arbre illisible (pas de Cargo.lock)" "rien n'est conclu" no_c sans-verrou
fi

rm -rf "$root"
if ((failures > 0)); then
    echo "essai de la porte : $failures échecs" >&2
    exit 1
fi
echo "essai de la porte : tout se comporte comme attendu"
