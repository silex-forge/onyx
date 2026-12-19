#!/usr/bin/env python3
"""Contrôle « aucun code C » (décision du 2026-12-11, relectures M-7 et N-B).

Pour l'hôte et pour la cible sans `std`, toute crate de l'arbre de
dépendances (`cargo tree -e normal,build,dev` : dépendances normales, de
développement et de construction), **locale ou non**, est examinée :

- son nom n'est pas celui d'une liaison ou d'un outil de construction de C
  (`*-sys`, `cc`, `cmake`, `bindgen`, `pkg-config`, `libc`…) ;
- elle ne déclare pas `links` ;
- elle n'a pas de script de construction, sauf les crates du registre de la
  liste blanche, à leur version épinglée, dont le script a été lu (il
  n'exécute que `rustc`) ; une crate locale n'en a **jamais**, et n'est
  jamais une macro procédurale (l'un et l'autre exécutent du code quelconque
  à la construction, `gcc` compris) ;
- ses sources ne contiennent ni bloc `extern` de fonctions étrangères, ni
  attribut `#[link]`, ni fichier de C, d'assembleur ou d'objet.

Jusqu'à 0.12.0, les crates locales (membres de l'espace de travail,
dépendances par chemin) étaient écartées de l'examen par un filtre sur leur
chemin : une crate locale dont le `build.rs` lançait `gcc` passait au vert.

Tout échec de `cargo` arrête le contrôle en erreur : rien n'est conclu d'un
arbre qui n'a pas pu être lu.

Usage : scripts/aucun-c.py [RACINE]   (racine du dépôt par défaut)
"""
import json
import os
import pathlib
import re
import subprocess
import sys

# Scripts de construction lus (ils n'exécutent que `rustc`, pour connaître sa
# version ou les fonctions de la cible). Une version nouvelle doit être
# relue avant d'entrer ici.
ALLOWED_BUILD = {
    "cpufeatures 0.3.2",
    "curve25519-dalek 5.1.0",
    # Relu en 0.15.0 (`tls`, tiré par `crypto-bigint`, sous `rsa`, `p256` et
    # `p384`) : autocfg 1.5.2 compile une expression par `rustc`
    # (`has_total_cmp`), rien d'autre.
    "num-traits 0.2.19",
    "proc-macro2 1.0.107",
    "quote 1.0.47",
    # Relu en 0.16.0 (`onyx-rustls`) : sans la fonctionnalité `read_buf`,
    # que rien n'active ici, `main` est vide ; avec elle, il n'écrirait
    # qu'un `cfg` sous un compilateur nightly.
    "rustls 0.23.49",
}
FORBIDDEN_NAME = re.compile(r"-sys$|^(cc|cmake|bindgen|pkg-config|libc|vcpkg|openssl|autocfg-c)$")
FORBIDDEN_SUFFIX = {".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".s", ".S", ".asm",
                    ".o", ".a", ".so", ".dylib", ".dll", ".lib"}
# Bloc de fonctions étrangères (`extern "C" {`, `unsafe extern "system" {`,
# `extern {`) ; `extern "C" fn` définit une fonction en Rust et ne lie rien.
FOREIGN_BLOCK = re.compile(r'\bextern\s*(?:"[^"\n]*"\s*)?\{')
LINK_ATTRIBUTE = re.compile(r"#\s*!?\s*\[\s*link\s*\(")
COMMENT = re.compile(r"//[^\n]*")
TARGETS_BARE = ("x86_64-unknown-none",)
SOURCE_MAX = 8 * 1024 * 1024
TIMEOUT_SECONDS = 600


def fail(message):
    sys.exit(f"aucun C : {message}")


def run(root, command):
    """Sortie de `command` ; tout échec arrête le contrôle."""
    try:
        done = subprocess.run(command, cwd=root, capture_output=True, text=True,
                              timeout=TIMEOUT_SECONDS)
    except (OSError, subprocess.TimeoutExpired) as error:
        fail(f"`{' '.join(command)}` n'a pas abouti ({error}) : rien n'est conclu")
    if done.returncode != 0:
        tail = "\n".join(done.stderr.splitlines()[-8:])
        fail(f"`{' '.join(command)}` a échoué (code {done.returncode}) : rien n'est conclu\n{tail}")
    return done.stdout


def tree(root, target):
    """Crates (nom, version) de l'arbre complet pour `target`."""
    out = run(root, ["cargo", "tree", "--locked", "--workspace", "--all-features",
                     "-e", "normal,build,dev",
                     "--target", target, "--prefix", "none", "--format", "{p}"])
    found = set()
    for line in out.splitlines():
        parts = line.split()
        if not parts:
            continue
        if len(parts) < 2 or not re.fullmatch(r"v\d+\.\d+\.\d+\S*", parts[1]):
            fail(f"ligne de `cargo tree` illisible : {line!r}")
        found.add((parts[0], parts[1][1:]))
    if not found:
        fail(f"`cargo tree` ne donne aucune crate pour {target} : rien n'est conclu")
    return found


def sources(directory):
    """Fichiers d'une crate, sans ses produits de construction."""
    for base, dirs, files in os.walk(directory):
        dirs[:] = [d for d in dirs if d not in ("target", ".git")]
        for name in files:
            yield pathlib.Path(base) / name


def examine(package):
    """Raisons de refuser `package` (liste vide : rien à dire)."""
    name, version = package["name"], package["version"]
    key, local = f"{name} {version}", package["source"] is None
    where = "crate locale" if local else "crate du registre"
    bad = []
    if FORBIDDEN_NAME.search(name):
        bad.append(f"{key} : liaison ou outil de construction de C")
    if package.get("links"):
        bad.append(f"{key} : links = {package['links']}")
    kinds = {kind for target in package["targets"] for kind in target["kind"]}
    if "custom-build" in kinds and (local or key not in ALLOWED_BUILD):
        bad.append(f"{key} ({where}) : script de construction "
                   + ("(aucun n'est admis dans une crate locale)" if local else "hors liste blanche"))
    if "proc-macro" in kinds and local:
        bad.append(f"{key} (crate locale) : macro procédurale (code exécuté à la construction)")
    directory = pathlib.Path(package["manifest_path"]).parent
    for path in sources(directory):
        shown = f"{key} : {path.relative_to(directory)}"
        if path.suffix in FORBIDDEN_SUFFIX:
            bad.append(f"{shown} : fichier de C, d'assembleur ou d'objet")
        elif path.suffix == ".rs":
            if path.is_symlink() or not path.is_file() or path.stat().st_size > SOURCE_MAX:
                bad.append(f"{shown} : source non ordinaire ou trop grande, non lue")
                continue
            text = COMMENT.sub("", path.read_text(encoding="utf-8", errors="replace"))
            if FOREIGN_BLOCK.search(text):
                bad.append(f"{shown} : bloc `extern` de fonctions étrangères")
            if LINK_ATTRIBUTE.search(text):
                bad.append(f"{shown} : attribut #[link]")
    return bad


def main():
    root = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else pathlib.Path(__file__).parent.parent)
    root = root.resolve()
    host = re.search(r"^host: (\S+)$", run(root, ["rustc", "-vV"]), re.MULTILINE)
    if not host:
        fail("hôte de rustc illisible")
    metadata = json.loads(run(root, ["cargo", "metadata", "--locked", "--format-version", "1",
                                     "--all-features"]))
    packages = {(p["name"], p["version"]): p for p in metadata["packages"]}
    wanted = set()
    for target in (host.group(1), *TARGETS_BARE):
        wanted |= tree(root, target)
    bad, local = [], 0
    for key in sorted(wanted):
        package = packages.get(key)
        if package is None:
            bad.append(f"{key[0]} {key[1]} : absente de `cargo metadata`, non examinée")
            continue
        local += package["source"] is None
        bad.extend(examine(package))
    if bad:
        fail("code C, liaison native ou code exécuté à la construction :\n  " + "\n  ".join(bad))
    print(f"aucun C : {len(wanted)} crates examinées, dont {local} locales ; aucun script de "
          f"construction hors liste blanche, aucun lien natif, aucun bloc `extern`")


if __name__ == "__main__":
    main()
