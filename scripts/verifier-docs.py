#!/usr/bin/env python3
"""Vérification des documents d'Onyx (appelée par check.sh).

- Liens relatifs des fichiers Markdown : le fichier visé existe, et l'ancre
  visée (#…) existe dans ce fichier, calculée comme le fait GitHub.
- VERSION : X.Y.Z ; égale à la tête de CHANGELOG.md et à la ligne d'état du
  README ; chaque entrée du journal au format
  « ## X.Y.Z — AAAA-MM-JJ · « titre » », versions strictement décroissantes.
- Aucun chemin de machine ni adresse électronique dans les fichiers suivis.

Sans dépendance : bibliothèque standard de Python seule.
"""

import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Motifs refusés, assemblés pour que ce fichier ne se refuse pas lui-même.
FORBIDDEN = [
    ("chemin de machine", re.compile("/" + "home" + "/")),
    ("chemin de machine", re.compile("/" + "Users" + "/")),
    ("chemin de machine", re.compile(r"[A-Za-z]:\\" + "Users")),
    ("dossier de travail local", re.compile(r"\." + "superpowers")),
    ("adresse électronique", re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")),
]

LINK = re.compile(r"(?<!!)\[[^\]]*\]\(([^)\s]+)\)")
HEADING = re.compile(r"^(#{1,6})\s+(.*?)\s*#*\s*$")
CHANGELOG_ENTRY = re.compile(r"^## (\d+)\.(\d+)\.(\d+) — (\d{4})-(\d{2})-(\d{2}) · « [^«»]+ »$")


def tracked_files():
    """Fichiers suivis et fichiers nouveaux non ignorés (avant le premier commit)."""
    out = subprocess.run(
        ["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z"],
        cwd=ROOT, check=True, capture_output=True,
    ).stdout.decode("utf-8")
    return sorted(f for f in out.split("\0") if f and os.path.isfile(os.path.join(ROOT, f)))


def strip_code(lines):
    """Rend les lignes hors des blocs de code, sans le code en ligne."""
    in_fence = False
    for number, line in enumerate(lines, 1):
        if line.lstrip().startswith("```"):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        yield number, re.sub(r"`[^`]*`", "", line)


def slug(text):
    """Ancre d'un titre telle que GitHub la calcule."""
    text = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", text)  # liens : leur texte
    text = text.replace("`", "").replace("*", "")
    text = text.lower()
    text = re.sub(r"[^\w\- ]", "", text)
    return text.replace(" ", "-")


def anchors(path, cache={}):
    if path not in cache:
        seen = {}
        result = set()
        with open(path, encoding="utf-8") as f:
            lines = f.read().split("\n")
        in_fence = False
        for line in lines:
            if line.lstrip().startswith("```"):
                in_fence = not in_fence
                continue
            if in_fence:
                continue
            m = HEADING.match(line)
            if m:
                base = slug(m.group(2))
                n = seen.get(base, 0)
                seen[base] = n + 1
                result.add(base if n == 0 else f"{base}-{n}")
        cache[path] = result
    return cache[path]


def check_links(files, errors):
    for rel in files:
        if not rel.endswith(".md"):
            continue
        path = os.path.join(ROOT, rel)
        with open(path, encoding="utf-8") as f:
            lines = f.read().split("\n")
        for number, line in strip_code(lines):
            for target in LINK.findall(line):
                if re.match(r"^[a-z]+:", target):
                    continue  # https:, mailto: : hors du dépôt
                file_part, _, anchor = target.partition("#")
                dest = os.path.normpath(os.path.join(os.path.dirname(path), file_part)) if file_part else path
                if not os.path.exists(dest):
                    errors.append(f"{rel}:{number} : lien vers « {target} » : fichier absent")
                    continue
                if anchor:
                    if not dest.endswith(".md"):
                        errors.append(f"{rel}:{number} : ancre « #{anchor} » vers un fichier qui n'est pas du Markdown")
                    elif anchor not in anchors(dest):
                        errors.append(f"{rel}:{number} : ancre « #{anchor} » absente de {os.path.relpath(dest, ROOT)}")


def check_versions(errors):
    try:
        with open(os.path.join(ROOT, "VERSION"), encoding="utf-8") as f:
            version = f.read()
    except FileNotFoundError:
        errors.append("VERSION absent")
        return
    if not re.fullmatch(r"\d+\.\d+\.\d+\n", version):
        errors.append("VERSION doit contenir X.Y.Z suivi d'un saut de ligne")
        return
    version = version.strip()

    with open(os.path.join(ROOT, "CHANGELOG.md"), encoding="utf-8") as f:
        entries = [line for line in f.read().split("\n") if line.startswith("## ")]
    if not entries:
        errors.append("CHANGELOG.md : aucune entrée")
        return
    previous = None
    for line in entries:
        m = CHANGELOG_ENTRY.match(line)
        if not m:
            errors.append(f"CHANGELOG.md : entrée mal formée : {line}")
            continue
        current = tuple(int(x) for x in m.group(1, 2, 3))
        if previous is not None and not current < previous:
            errors.append(f"CHANGELOG.md : versions non strictement décroissantes à {line}")
        previous = current
    head = CHANGELOG_ENTRY.match(entries[0])
    if head and ".".join(head.group(1, 2, 3)) != version:
        errors.append(f"CHANGELOG.md : la tête n'est pas {version}")

    with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as f:
        readme = f.read()
    if f"**État : {version} — " not in readme:
        errors.append(f"README.md : ligne « **État : {version} — … » absente")


def check_forbidden(files, errors):
    for rel in files:
        try:
            with open(os.path.join(ROOT, rel), encoding="utf-8") as f:
                content = f.read()
        except UnicodeDecodeError:
            continue  # binaire : rien à lire ici
        for number, line in enumerate(content.split("\n"), 1):
            for what, pattern in FORBIDDEN:
                if pattern.search(line):
                    errors.append(f"{rel}:{number} : {what} interdit dans un fichier suivi")


def main():
    errors = []
    files = tracked_files()
    check_links(files, errors)
    check_versions(errors)
    check_forbidden(files, errors)
    for error in errors:
        print(error, file=sys.stderr)
    if errors:
        print(f"{len(errors)} défaut(s)", file=sys.stderr)
        return 1
    md = sum(1 for f in files if f.endswith(".md"))
    print(f"{len(files)} fichiers, dont {md} documents : liens, ancres, versions et contenus conformes")
    return 0


if __name__ == "__main__":
    sys.exit(main())
