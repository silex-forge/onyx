#!/usr/bin/env bash
# Essai de la porte de qualité : les fonctions de scripts/porte.sh doivent
# **échouer** quand une étape ne produit pas tous ses résultats, quand une
# écriture est refusée, ou quand un fichier de travail n'est pas un fichier
# ordinaire borné ; et réussir quand tout est vert. Faux `cargo` et faux
# banc de fuzzing écrits sous target/essai-porte, rien d'autre n'est touché.
#
# Écriture refusée simulée par un dossier et un fichier en lecture seule
# (`chmod a-w`). Jamais de lien vers /dev/full, /dev/zero ou /dev/urandom :
# un fichier relu par la porte rendrait des zéros sans fin. Le seul lien
# employé vise /dev/null, qui rend la fin de fichier aussitôt.
#
# Usage : scripts/essai-porte.sh (depuis la racine du dépôt ; check.sh le
# lance, sous le plafond de mémoire de qui l'appelle).
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck source=scripts/porte.sh
source scripts/porte.sh

root="target/essai-porte"
restore() { chmod -R u+w "$root" 2>/dev/null || true; }
trap restore EXIT
restore
rm -rf "$root"
mkdir -p "$root/bin" "$root/crates/fake/src"
: >"$root/crates/fake/src/lib.rs"
failures=0

# expect ok|fail QUOI MOTIF COMMANDE… : la commande doit réussir ou échouer,
# et sa sortie contenir MOTIF (la raison attendue, pas une autre).
expect() {
    local want="$1" what="$2" pattern="$3" rc=0
    shift 3
    "$@" >"$root/out" 2>&1 || rc=$?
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

# --- fichiers de travail
printf 'a\n' >"$root/ordinaire"
ln -s /dev/null "$root/lien"
mkfifo "$root/tube"
mkdir "$root/dossier"
truncate -s $((WORK_FILE_MAX + 1)) "$root/gros"
expect ok "fichier ordinaire" "" work_file "$root/ordinaire"
expect fail "lien vers un périphérique" "pas un fichier ordinaire" work_file "$root/lien"
expect fail "tube" "pas un fichier ordinaire" work_file "$root/tube"
expect fail "dossier" "pas un fichier ordinaire" work_file "$root/dossier"
expect fail "fichier trop grand" "octets, plus de" work_file "$root/gros"
expect fail "fichier absent" "pas un fichier ordinaire" work_file "$root/absent"

# --- Miri, par un faux cargo : FAKE dit ce qu'il simule.
cat >"$root/bin/cargo" <<'EOF'
#!/usr/bin/env bash
args=" $* "
work="$MIRI_WORK"
case "$args" in
  *" --no-run "*) exit 0 ;;
  *" --list "*)
    [[ "$FAKE" == list-fails ]] && exit 1
    [[ "$FAKE" == list-empty ]] && exit 0
    printf 'alpha: test\nbeta: test\ngamma: test\n' ;;
  *" --exact "*)
    case "$FAKE" in
      refused) chmod a-w "$work" "$work/times"; exit 101 ;;
      one-fails) [[ "$args" == *" beta "* ]] && exit 1 ;;
      lost) [[ "$args" == *" beta "* ]] && { chmod a-w "$work/times"; exit 0; } ;;
      linked) rm -f "$work/times"; ln -s /dev/null "$work/times" ;;
    esac
    exit 0 ;;
esac
exit 0
EOF
chmod +x "$root/bin/cargo"
miri_case() {
    (
        export FAKE="$1" MIRI_WORK="$root/miri" PATH="$PWD/$root/bin:$PATH"
        MIRI_TOOLCHAIN=faux MIRI_PACKAGES=(fake) MIRI_JOBS=1
        cd "$root" && export MIRI_WORK=miri && miri_all
    )
}
expect ok "Miri, tout vert" "3 tests verts sur 3" miri_case ok
expect fail "Miri, écritures refusées (disque plein)" "0 tests verts sur 3" miri_case refused
expect fail "Miri, un test échoue" "Échecs sous Miri" miri_case one-fails
expect fail "Miri, un résultat perdu" "1 tests verts sur 3" miri_case lost
expect fail "Miri, fichier de travail remplacé par un lien" "pas un fichier ordinaire" miri_case linked
expect fail "Miri, liste illisible" "illisible ou non écrite" miri_case list-fails
expect fail "Miri, aucun test listé" "aucun test listé" miri_case list-empty

# --- fuzzing, par un faux banc
cat >"$root/bin/fuzz" <<'EOF'
#!/usr/bin/env bash
if [[ "$1" == --list ]]; then
  [[ "$FAKE" == list-fails ]] && exit 1
  [[ "$FAKE" == list-empty ]] && exit 0
  printf 'un\ndeux\ntrois\n'
  exit 0
fi
[[ "$FAKE" == one-fails && "$1" == deux ]] && exit 1
[[ "$FAKE" == first-fails-fast && "$1" == un ]] && exit 1
[[ "$FAKE" == first-fails-fast ]] && sleep 0.3
exit 0
EOF
chmod +x "$root/bin/fuzz"
fuzz_case() { FAKE="$1" FUZZ_SECONDS=1 FUZZ_JOBS=2 fuzz_all "$root/bin/fuzz"; }
expect ok "fuzzing, tout vert" "3 cibles vertes sur 3" fuzz_case ok
expect fail "fuzzing, une cible échoue" "deux a échoué" fuzz_case one-fails
expect fail "fuzzing, une cible échoue avant qu'on l'attende" "un a échoué" fuzz_case first-fails-fast
expect fail "fuzzing, liste illisible" "--list a échoué" fuzz_case list-fails
expect fail "fuzzing, aucune cible listée" "aucune cible listée" fuzz_case list-empty

# --- mutants d'effacement : un échec de construction n'est pas un mutant
# tué, et les sources restent intactes.
if [[ -f scripts/mutants-effacement.py ]]; then
    cat >"$root/bin/cargo" <<'EOF'
#!/usr/bin/env bash
echo "error: failed to write: No space left on device (os error 28)" >&2
exit 101
EOF
    chmod +x "$root/bin/cargo"
    mutants_case() { PATH="$PWD/$root/bin:$PATH" python3 -I scripts/mutants-effacement.py; }
    sources() { find crates/onyx-crypto/src -type f -print0 | sort -z | xargs -0 sha256sum | sha256sum; }
    before="$(sources)"
    expect fail "mutants d'effacement, construction impossible" "rien n'est conclu" mutants_case
    if [[ "$(sources)" != "$before" ]]; then
        echo "ÉCHEC de l'essai : les mutants ont laissé une source modifiée" >&2
        failures=$((failures + 1))
    fi
fi

rm -rf "$root"
if ((failures > 0)); then
    echo "essai de la porte : $failures échecs" >&2
    exit 1
fi
echo "essai de la porte : tout se comporte comme attendu"
