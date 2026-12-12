# Fonctions de la porte de qualité, lues par `check.sh` et éprouvées par
# `scripts/essai-porte.sh`. Règle commune : une étape n'est verte que si elle
# a produit **tous** ses résultats attendus, et aucun fichier de travail
# n'est relu sans avoir été reconnu comme un fichier ordinaire de taille
# bornée (un lien vers `/dev/zero` ou `/dev/full` se lirait sans fin).
#
# shellcheck shell=bash

# Plafond de lecture d'un fichier de travail : 1 Mio suffit largement à la
# liste des tests et à leurs durées.
WORK_FILE_MAX="${WORK_FILE_MAX:-1048576}"

# work_file FICHIER : réussit si FICHIER est un fichier ordinaire (ni lien,
# ni périphérique, ni tube, ni dossier) d'au plus WORK_FILE_MAX octets.
work_file() {
    local f="$1" size
    if [[ -L "$f" || ! -f "$f" ]]; then
        echo "fichier de travail refusé (pas un fichier ordinaire) : $f" >&2
        return 1
    fi
    size="$(stat -c %s -- "$f")"
    if ((size > WORK_FILE_MAX)); then
        echo "fichier de travail refusé ($size octets, plus de $WORK_FILE_MAX) : $f" >&2
        return 1
    fi
}

# fuzz_all BINAIRE : lance chaque cible que `BINAIRE --list` donne, FUZZ_JOBS
# à la fois, FUZZ_SECONDS secondes chacune. Échoue si la liste ne se lit pas
# ou est vide, si une cible échoue, ou si le nombre de cibles vertes n'est pas
# celui des cibles listées. Chaque tâche est attendue par son PID
# (`wait -n -p`) : aucune fin ne se perd entre deux tours.
fuzz_all() {
    local bin="$1" seconds="${FUZZ_SECONDS:-20}" jobs="${FUZZ_JOBS:-2}"
    local list ok=0 status=0 target pid rc
    local -a targets
    local -A running=()
    list="$("$bin" --list)" || {
        echo "fuzzing : $bin --list a échoué" >&2
        return 1
    }
    mapfile -t targets <<<"$list"
    if [[ -z "$list" || ${#targets[@]} -eq 0 ]]; then
        echo "fuzzing : aucune cible listée" >&2
        return 1
    fi
    reap() {
        pid="" rc=0
        wait -n -p pid || rc=$?
        if [[ -z "$pid" || -z "${running[$pid]:-}" ]]; then
            echo "fuzzing : fin d'une tâche inconnue" >&2
            status=1
            return
        fi
        if ((rc == 0)); then
            ok=$((ok + 1))
        else
            echo "fuzzing : ${running[$pid]} a échoué (code $rc)" >&2
            status=1
        fi
        unset "running[$pid]"
    }
    for target in "${targets[@]}"; do
        while ((${#running[@]} >= jobs)); do
            reap
        done
        (
            ulimit -v "${FUZZ_MEMORY_KIB:-2097152}"
            exec timeout "$((seconds + 120))" "$bin" "$target" --seconds "$seconds"
        ) &
        running[$!]="$target"
    done
    while ((${#running[@]} > 0)); do
        reap
    done
    if ((ok != ${#targets[@]})); then
        echo "fuzzing : $ok cibles vertes sur ${#targets[@]} listées" >&2
        return 1
    fi
    if ((status != 0)); then
        echo "fuzzing : au moins une cible a échoué" >&2
        return 1
    fi
    echo "fuzzing : $ok cibles vertes sur ${#targets[@]} listées"
}

# miri_all : chaque test des paquets MIRI_PACKAGES dans son propre processus
# Miri, MIRI_JOBS à la fois, MIRI_TEST_SECONDS au plus chacun, après une
# compilation commune. Journaux dans MIRI_WORK (sous target/, et non sous
# /tmp : ils restent lisibles après la fin, même après un redémarrage). Un
# test n'est vert que s'il a écrit sa ligne dans `times` : un disque plein ou
# une écriture refusée (ni `failed` ni `times` écrits) laissent un compte
# court, et l'étape échoue au lieu de passer pour verte.
#
# Un test **ignoré** n'est pas un test vert (relecture N-C) : `--list` le
# donne et `--exact` rend 0 sans l'avoir exécuté. Chaque test est donc classé
# d'après sa ligne `test result:` : exécuté (1 passed), ignoré (1 ignored),
# ou rien d'exécuté (échec). Exécutés et ignorés sont comptés et affichés à
# part ; chaque test ignoré doit avoir sa raison écrite dans MIRI_IGNORES
# (`paquet<TAB>cible<TAB>nom<TAB>raison`), et chaque ligne de ce fichier doit
# désigner un test réellement ignoré.
miri_all() {
    export MIRIFLAGS="${MIRIFLAGS:-}"
    local cargo=(cargo "+${MIRI_TOOLCHAIN}" miri test --locked --quiet --all-features)
    local jobs="${MIRI_JOBS:-2}" limit="${MIRI_TEST_SECONDS:-600}"
    local work="${MIRI_WORK:-target/miri-check}"
    local ignores="${MIRI_IGNORES:-scripts/miri-ignores.txt}"
    local dir pkg t name target expected passed skipped f reason
    rm -rf "$work"
    mkdir -p "$work"
    : >"$work/list"
    : >"$work/times"
    : >"$work/ignored"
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
                done >>"$work/list" || {
                echo "Miri : liste des tests de $pkg $target illisible ou non écrite" >&2
                return 1
            }
        done
    done
    run_one() {
        local start=$SECONDS log
        log="$work/$(printf '%s' "$1$2$3" | tr -c 'A-Za-z0-9_' '_').log"
        timeout "$limit" "${cargo[@]}" -p "$1" "$2" -- --exact "$3" >"$log" 2>&1 || {
            echo "$1 $2 $3" >>"$work/failed"
            return
        }
        if grep -q '^test result: ok\. 1 passed; 0 failed; 0 ignored;' "$log"; then
            echo "$((SECONDS - start)) s  $1 $2 $3" >>"$work/times"
        elif grep -q '^test result: ok\. 0 passed; 0 failed; 1 ignored;' "$log"; then
            printf '%s\t%s\t%s\n' "$1" "$2" "$3" >>"$work/ignored"
        else
            # Code 0 sans qu'un test ait tourné (nom introuvable, sortie
            # tronquée) : ce n'est pas un test vert.
            echo "$1 $2 $3" >>"$work/failed"
        fi
    }
    work_file "$work/list" || return 1
    expected="$(wc -l <"$work/list")"
    if ((expected == 0)); then
        echo "Miri : aucun test listé" >&2
        return 1
    fi
    echo "$expected tests sous Miri, $jobs à la fois, $limit s au plus chacun"
    while IFS=$'\t' read -r pkg target name; do
        while (($(jobs -rp | wc -l) >= jobs)); do
            wait -n || true
        done
        run_one "$pkg" "$target" "$name" &
    done <"$work/list"
    wait
    work_file "$work/times" || return 1
    work_file "$work/ignored" || return 1
    if [[ -e "$work/failed" || -L "$work/failed" ]]; then
        work_file "$work/failed" || return 1
        echo "Échecs sous Miri (ou plafond de durée dépassé, ou aucun test exécuté) :" >&2
        while IFS= read -r f; do
            echo "--- $f" >&2
            local log
            log="$work/$(printf '%s' "${f// /}" | tr -c 'A-Za-z0-9_' '_').log"
            if work_file "$log" 2>/dev/null; then
                tail -n 40 "$log" >&2
            fi
        done <"$work/failed"
        return 1
    fi
    echo "Les plus lents :"
    # sed lit toute l'entrée : avec head, sort pourrait mourir de SIGPIPE et
    # pipefail ferait échouer le script alors que tout est vert. L'entrée est
    # un fichier ordinaire borné (work_file ci-dessus).
    sort -rn "$work/times" | sed -n 1,8p
    passed="$(wc -l <"$work/times")"
    skipped="$(wc -l <"$work/ignored")"
    if ((passed + skipped != expected)); then
        echo "Miri : $passed tests exécutés et $skipped ignorés sur $expected listés (résultats manquants : disque plein, écriture refusée ou test perdu)" >&2
        return 1
    fi
    # Chaque test ignoré a sa raison écrite, et chaque raison a son test.
    if ((skipped > 0)) || [[ -e "$ignores" || -L "$ignores" ]]; then
        work_file "$ignores" || {
            echo "Miri : $skipped tests ignorés, et pas de fichier de justifications lisible ($ignores)" >&2
            return 1
        }
        local status=0
        while IFS=$'\t' read -r pkg target name; do
            reason="$(awk -F '\t' -v p="$pkg" -v c="$target" -v n="$name" \
                '$1 == p && $2 == c && $3 == n {print $4}' "$ignores")"
            if [[ -z "$reason" ]]; then
                echo "Miri : test ignoré sans justification écrite : $pkg $target $name" >&2
                status=1
            else
                echo "ignoré sous Miri : $pkg $target $name — $reason"
            fi
        done <"$work/ignored"
        while IFS=$'\t' read -r pkg target name reason; do
            [[ -z "$pkg" || "$pkg" == \#* ]] && continue
            if ! grep -qxF -- "$pkg"$'\t'"$target"$'\t'"$name" "$work/ignored"; then
                echo "Miri : justification sans objet (test exécuté ou disparu) : $pkg $target $name" >&2
                status=1
            fi
        done <"$ignores"
        ((status == 0)) || return 1
    fi
    echo "Miri : $passed tests exécutés et verts, $skipped ignorés et justifiés, sur $expected listés"
}
