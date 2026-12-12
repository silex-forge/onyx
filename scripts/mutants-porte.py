#!/usr/bin/env python3
"""Mutants de la porte elle-même (relecture N-C) : chaque mutant retire un
contrôle de `scripts/porte.sh`, de `scripts/mutants.py` ou de
`scripts/aucun-c.py`, et `scripts/essai-porte.sh` doit alors **échouer** en
le disant (« ÉCHEC de l'essai »). Un essai qui resterait vert ne prouverait
rien : sur les onze mutants de `porte.sh` du relecteur, quatre lui
échappaient en 0.7.1 (P5, P10, P12, P13), et le défaut d'origine de
`mutants.py` (un échec de construction compté comme mutant tué) aussi.

Le fichier muté est toujours restauré, par remplacement atomique. Un échec
qui n'est pas celui de l'essai (délai, code inattendu) arrête le script sans
rien conclure.

Usage : scripts/mutants-porte.py            (depuis la racine du dépôt)
MUTANTS_FILTER=expression régulière : ne joue que les mutants nommés.
"""
import os
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
TIMEOUT_SECONDS = 600
PORTE, MUTANTS, AUCUN_C = "scripts/porte.sh", "scripts/mutants.py", "scripts/aucun-c.py"


def m(name, file, part, old, new):
    return {"name": name, "file": file, "part": part, "old": old, "new": new}


LIST = [
    # --- scripts/porte.sh : P1 à P13 sont les mutants du relecteur.
    m("P1 Miri : liste vide admise", PORTE, "miri",
      "if ((expected == 0)); then", "if ((expected < 0)); then"),
    m("P2 Miri : compte court admis", PORTE, "miri",
      "if ((passed + skipped != expected)); then", "if ((passed + skipped > expected)); then"),
    m("P3 Miri : times relu sans work_file", PORTE, "miri",
      '    work_file "$work/times" || return 1\n', "    :\n"),
    m("P4 Miri : fichier failed ignoré", PORTE, "miri",
      'if [[ -e "$work/failed" || -L "$work/failed" ]]; then', "if false; then"),
    m("P5 Miri : liste illisible admise", PORTE, "miri",
      'illisible ou non écrite" >&2\n                return 1', 'illisible ou non écrite" >&2\n                :'),
    m("P7 fuzzing : liste vide admise", PORTE, "fuzz",
      'echo "fuzzing : aucune cible listée" >&2\n        return 1',
      'echo "fuzzing : aucune cible listée" >&2\n        :'),
    m("P8 fuzzing : code de sortie perdu", PORTE, "fuzz",
      "wait -n -p pid || rc=$?", "wait -n -p pid || true"),
    m("P10 work_file : lien symbolique admis", PORTE, "fichiers",
      'if [[ -L "$f" || ! -f "$f" ]]; then', 'if [[ ! -f "$f" ]]; then'),
    m("P11 work_file : taille non bornée", PORTE, "fichiers",
      "if ((size > WORK_FILE_MAX)); then", "if false; then"),
    m("P12 Miri : work_file de la liste retiré", PORTE, "miri",
      '    work_file "$work/list" || return 1\n', "    :\n"),
    m("P13 Miri : work_file de failed retiré", PORTE, "miri",
      '        work_file "$work/failed" || return 1\n', "        :\n"),
    m("Miri : test ignoré compté comme exécuté", PORTE, "miri",
      """            printf '%s\\t%s\\t%s\\n' "$1" "$2" "$3" >>"$work/ignored\"""",
      """            echo "0 s  $1 $2 $3" >>"$work/times\""""),
    m("Miri : code 0 sans test exécuté compté comme vert", PORTE, "miri",
      """            # tronquée) : ce n'est pas un test vert.\n            echo "$1 $2 $3" >>"$work/failed\"""",
      """            # tronquée) : ce n'est pas un test vert.\n            echo "0 s  $1 $2 $3" >>"$work/times\""""),
    m("Miri : test ignoré admis sans justification", PORTE, "miri",
      'sans justification écrite : $pkg $target $name" >&2\n                status=1',
      'sans justification écrite : $pkg $target $name" >&2'),
    m("Miri : justification sans objet admise", PORTE, "miri",
      'justification sans objet (test exécuté ou disparu) : $pkg $target $name" >&2\n                status=1',
      'justification sans objet (test exécuté ou disparu) : $pkg $target $name" >&2'),
    m("Miri : tests ignorés admis sans fichier de justifications", PORTE, "miri",
      'pas de fichier de justifications lisible ($ignores)" >&2\n            return 1',
      'pas de fichier de justifications lisible ($ignores)" >&2\n            return 0'),
    # --- scripts/mutants.py
    m("mutants : échec de construction compté comme mutant tué", MUTANTS, "mutants",
      "    if done.returncode != 0 and failed:\n", "    if done.returncode != 0:\n"),
    m("mutants : survivant admis", MUTANTS, "mutants",
      '            failures.append(f"{name} : survit")', "            pass"),
    m("mutants : nombre de résultats non vérifié", MUTANTS, "mutants",
      "                if not failed and count != expected[(profile, mutant[\"tests\"])]:",
      "                if False:"),
    m("mutants : source jamais mutée", MUTANTS, "mutants",
      'write_atomically(path, original.replace(mutant["old"], mutant["new"]))',
      "write_atomically(path, original)"),
    # --- scripts/aucun-c.py
    m("aucun C : crates locales écartées de l'examen (défaut N-B)", AUCUN_C, "aucun-c",
      "        bad.extend(examine(package))",
      '        bad.extend([] if package["source"] is None else examine(package))'),
    m("aucun C : script de construction admis dans une crate locale", AUCUN_C, "aucun-c",
      'if "custom-build" in kinds and (local or key not in ALLOWED_BUILD):',
      'if "custom-build" in kinds and not local and key not in ALLOWED_BUILD:'),
    m("aucun C : links ignoré", AUCUN_C, "aucun-c",
      '    if package.get("links"):', "    if False:"),
    m("aucun C : bloc extern ignoré", AUCUN_C, "aucun-c",
      "            if FOREIGN_BLOCK.search(text):", "            if False:"),
    m("aucun C : attribut #[link] ignoré", AUCUN_C, "aucun-c",
      "            if LINK_ATTRIBUTE.search(text):", "            if False:"),
    m("aucun C : fichiers de C ignorés", AUCUN_C, "aucun-c",
      "        if path.suffix in FORBIDDEN_SUFFIX:", "        if False:"),
    m("aucun C : macro procédurale locale admise", AUCUN_C, "aucun-c",
      '    if "proc-macro" in kinds and local:', "    if False:"),
    m("aucun C : arbre vide admis et échec de cargo avalé", AUCUN_C, "aucun-c",
      "    if done.returncode != 0:", "    if False:"),
]


class Infrastructure(Exception):
    """Échec qui n'est pas celui de l'essai : rien n'est conclu."""


def essai(part):
    """Lance la partie `part` de l'essai ; rend True s'il échoue en le disant."""
    env = dict(os.environ, ESSAI_PARTS=part)
    try:
        done = subprocess.run(["bash", "scripts/essai-porte.sh"], cwd=ROOT, env=env,
                              capture_output=True, text=True, timeout=TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired as error:
        raise Infrastructure(f"essai [{part}] : plus de {TIMEOUT_SECONDS} s") from error
    said = "ÉCHEC de l'essai" in done.stderr
    if done.returncode == 0 and not said and "tout se comporte comme attendu" in done.stdout:
        return False
    if done.returncode == 1 and said:
        return True
    tail = "\n".join((done.stdout + done.stderr).splitlines()[-12:])
    raise Infrastructure(f"essai [{part}] : code {done.returncode}\n{tail}")


def write_atomically(path, text):
    tmp = path.with_name(path.name + ".mutant-tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(text)
        f.flush()
        os.fsync(f.fileno())
    os.chmod(tmp, path.stat().st_mode)
    os.replace(tmp, path)


def main():
    pattern = os.environ.get("MUTANTS_FILTER", "")
    chosen = [x for x in LIST if re.search(pattern, x["name"])]
    if not chosen or len({x["name"] for x in LIST}) != len(LIST):
        sys.exit("aucun mutant choisi, ou deux mutants du même nom")
    for part in sorted({x["part"] for x in chosen}):
        if essai(part):
            sys.exit(f"l'essai [{part}] échoue déjà sur la porte non mutée")
    survivors = []
    for mutant in chosen:
        path = ROOT / mutant["file"]
        original = path.read_text(encoding="utf-8")
        if original.count(mutant["old"]) != 1:
            survivors.append(f"{mutant['name']} : motif introuvable ou ambigu dans {mutant['file']}")
            continue
        try:
            write_atomically(path, original.replace(mutant["old"], mutant["new"]))
            killed = essai(mutant["part"])
        finally:
            write_atomically(path, original)
        print(f"{mutant['name']} : {'vu par l\'essai' if killed else 'NON VU'}", flush=True)
        if not killed:
            survivors.append(f"{mutant['name']} : l'essai reste vert")
    if survivors:
        print("\n".join(survivors), file=sys.stderr)
        sys.exit(1)
    print(f"mutants de la porte : {len(chosen)} vus par l'essai sur {len(chosen)}")


if __name__ == "__main__":
    try:
        main()
    except (Infrastructure, OSError) as error:
        sys.exit(f"mutants de la porte interrompus, rien n'est conclu : {error}")
