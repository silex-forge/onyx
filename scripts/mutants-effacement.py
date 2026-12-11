#!/usr/bin/env python3
"""Mutants d'effacement (relecture M-9) : `cargo mutants` remplace des corps
de fonction et des opérateurs, il ne retire ni un balayage de pile ni un
effacement. Chaque mutant ci-dessous retire l'un d'eux ; les tests
d'effacement (`effacement`, `argon_memoire`) doivent le tuer dans l'un au
moins des deux profils (`test`, `release`). Deux mutants sont équivalents,
et dits tels : leur effet est masqué par un autre effacement (voir
EQUIVALENTS). Le fichier muté est toujours restauré, par remplacement
atomique (un disque plein ne laisse pas une source tronquée).

Un mutant n'est « tué » que si un test **échoue** (ligne `test result:
FAILED`) ; tout autre échec (construction, disque plein, écriture refusée)
arrête le script en erreur au lieu de compter un mutant tué. La version non
mutée doit d'abord passer dans les deux profils, avec ses deux binaires de
test.

Usage : scripts/mutants-effacement.py  (depuis la racine du dépôt)
"""
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = ROOT / "crates/onyx-crypto/src"

MUTANTS = [
    ("M12 balayage retiré de seal", "aead.rs", "    let tag = seal_in_place(key, &nonce.0, aad, &mut out);\n    scrub_stack();", "    let tag = seal_in_place(key, &nonce.0, aad, &mut out);"),
    ("balayage retiré de open", "aead.rs", "    let result = open_in_place(key, nonce, aad, plain.expose_mut(), &tag);\n    scrub_stack();", "    let result = open_in_place(key, nonce, aad, plain.expose_mut(), &tag);"),
    ("M19 balayage retiré d'argon2id", "argon.rs", "        key.bytes_mut(),\n    );\n    scrub_stack();", "        key.bytes_mut(),\n    );"),
    ("M28 balayage retiré de sign", "sign.rs", "        let signature = Signature::from_ed25519(self.signature_bytes(message));\n        scrub_stack();", "        let signature = Signature::from_ed25519(self.signature_bytes(message));"),
    ("balayage retiré de from_seed", "sign.rs", "        let key = Self::boxed(seed);\n        scrub_stack();", "        let key = Self::boxed(seed);"),
    ("balayage retiré de hkdf_sha512", "kdf.rs", "    let result = framed(domain.label(), salt, ikm, context, key.bytes_mut());\n    scrub_stack();", "    let result = framed(domain.label(), salt, ikm, context, key.bytes_mut());"),
    ("M22 PRK non effacé", "kdf.rs", "    prk.as_mut_slice().zeroize();\n", ""),
    ("balayage retiré de fill_checked", "rng.rs", "    let result = checked(rng, out);\n    crate::scrub_stack();", "    let result = checked(rng, out);"),
    ("M27 SecretBytes : longueur effacée, capacité non", "secret.rs", "        // Efface toute la capacité, pas seulement la longueur.\n        self.0.zeroize();", "        self.0.as_mut_slice().zeroize();"),
    ("Key32 non effacée", "secret.rs", "        let bytes: &mut [u8; 32] = &mut self.0;\n        bytes.zeroize();", "        let bytes: &mut [u8; 32] = &mut self.0;\n        let _ = bytes;"),
    ("mémoire d'Argon2id non effacée", "argon.rs", "        self.0.zeroize();\n    }\n}\n\n#[inline(never)]", "    }\n}\n\n#[inline(never)]"),
]

# Équivalents : le PRK vit dans le cadre de `raw`, que le balayage de
# `hkdf_sha512` réécrit (mesuré : sans les deux, le PRK reste ; sans
# l'effacement seul, il n'en reste rien) ; les tests de santé de
# `fill_checked` n'écrivent la clé que dans le tampon de l'appelant et
# effacent leurs tampons eux-mêmes, si bien que le balayage qui les suit ne
# trouve rien à réécrire.
EQUIVALENTS = {"M22 PRK non effacé", "balayage retiré de fill_checked"}


TEST_BINARIES = 2


class Infrastructure(Exception):
    """Échec qui n'est pas celui d'un test : rien n'est conclu."""


def run(profile):
    """Vrai si un test échoue, faux si tous passent ; sinon `Infrastructure`."""
    done = subprocess.run(
        ["cargo", "test", "--locked", "-q", *profile, "-p", "onyx-crypto", "--all-features",
         "--test", "effacement", "--test", "argon_memoire", "--", "--test-threads=1"],
        cwd=ROOT, capture_output=True, text=True,
    )
    results = [l for l in done.stdout.splitlines() if l.startswith("test result: ")]
    if done.returncode != 0 and any(l.startswith("test result: FAILED") for l in results):
        return True
    if done.returncode == 0 and len(results) == TEST_BINARIES and all(
        l.startswith("test result: ok") for l in results
    ):
        return False
    tail = "\n".join((done.stdout + done.stderr).splitlines()[-15:])
    raise Infrastructure(f"cargo test {' '.join(profile)} : code {done.returncode}, "
                         f"{len(results)} résultats sur {TEST_BINARIES}\n{tail}")


def write_atomically(path, text):
    tmp = path.with_name(path.name + ".mutant-tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(text)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def main():
    failures = []
    if run([]) or run(["--release"]):
        sys.exit("version non mutée : un test d'effacement échoue déjà")
    for name, file, old, new in MUTANTS:
        path = SRC / file
        original = path.read_text(encoding="utf-8")
        if original.count(old) != 1:
            failures.append(f"{name} : motif introuvable dans {file}")
            continue
        try:
            write_atomically(path, original.replace(old, new))
            killed = [run([]), run(["--release"])]
        finally:
            write_atomically(path, original)
            if path.read_text(encoding="utf-8") != original:
                sys.exit(f"{file} non restauré : `git checkout -- {path}`")
        verdict = ", ".join(f"{p} {'tué' if k else 'survit'}" for p, k in zip(("test", "release"), killed))
        tag = " (équivalent)" if name in EQUIVALENTS else ""
        print(f"{name}{tag} : {verdict}", flush=True)
        if not any(killed) and name not in EQUIVALENTS:
            failures.append(f"{name} : survit dans les deux profils")
    if failures:
        print("\n".join(failures), file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    try:
        main()
    except (Infrastructure, OSError) as error:
        sys.exit(f"mutants d'effacement interrompus, rien n'est conclu : {error}")
