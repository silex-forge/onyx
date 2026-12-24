#!/usr/bin/env python3
"""Mutants écrits à la main (relectures M-9 et onyx-review-2). Chaque mutant
retire une correction ou un contrôle : un balayage de pile, un effacement, un
plafond, un cadrage, une vérification stricte. `cargo mutants` n'engendre pas
ces mutants-là (il remplace des corps de fonction et des opérateurs). Les
tests nommés doivent tuer chaque mutant, dans l'un au moins de ses profils.

Règles :

- un mutant n'est « tué » que si un test **échoue** (ligne `test result:
  FAILED`) ; tout autre échec (construction, disque plein, écriture refusée,
  délai, nombre de résultats inattendu) arrête le script en erreur, sans rien
  conclure ;
- la version non mutée doit d'abord passer, pour chaque couple (profil,
  tests) employé, et son nombre de résultats sert de référence ;
- le fichier muté est toujours restauré, par remplacement atomique (un
  disque plein ne laisse pas une source tronquée) ;
- un mutant qui survit fait échouer le script, sauf s'il est dans
  EQUIVALENTS, avec sa raison ;
- chaque `cargo` tourne sous un plafond de mémoire virtuelle et un délai : un
  mutant qui retire une borne doit échouer vite, pas épuiser la machine.

Usage : scripts/mutants.py            (depuis la racine du dépôt)
        scripts/mutants.py --list     (noms des mutants)
MUTANTS_FILTER=expression régulière : ne joue que les mutants dont le nom la
contient (pour itérer ; `check.sh` les joue tous).
"""
import os
import pathlib
import re
import resource
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = "crates/onyx-crypto/src/"

DEV, RELEASE = (), ("--release",)
BOTH = (DEV, RELEASE)
# Délai et plafond de mémoire virtuelle d'un `cargo test` (rustc compris).
TIMEOUT_SECONDS = int(os.environ.get("MUTANTS_TIMEOUT", "1200"))
MEMORY_BYTES = int(os.environ.get("MUTANTS_MEMORY_KIB", str(8 * 1024 * 1024))) * 1024

# Tests qui jugent chaque famille de mutants.
T_STACK = ("--test", "effacement", "--test", "argon_memoire")
T_RNG = ("--lib", "--test", "alea")
T_DOC = ("--doc",)
T_IFACE = ("--test", "interface")
T_PARAMS = ("--test", "vecteurs")
T_KDF = ("--test", "vecteurs", "--test", "croisement")
T_SIGN = ("--test", "signature")
T_LEGACY = ("--test", "ancien")
T_TLS = ("--lib", "--test", "tls")
T_RUSTLS = ("--test", "fournisseur", "--test", "poignee")
# Une cible de fuzzing seule, dans le banc `onyx-fuzz` (nom de test en filtre).
T_FUZZ_VERIFY = ("--lib", "ed25519_verify_alone")
T_FUZZ_KEY = ("--lib", "ed25519_key_alone")


# Le même travail qu'avec `scrubbed(|| …)`, sans cadre à part ni balayage :
# remplace l'ouverture `scrubbed(|| ` d'un appel, la fermeture reste valide.
UNSCRUBBED = "Some(()).map_or_else(|| unreachable!(), |()| "


def r(name, file, old, new, tests=T_RUSTLS):
    """Un mutant du fournisseur `onyx-rustls`, jugé par ses essais."""
    return {"name": name, "file": "crates/onyx-rustls/src/" + file, "old": old, "new": new,
            "tests": ("-p", "onyx-rustls") + tests, "profiles": (DEV,)}


def m(name, file, old, new, tests, profiles=(DEV,), package="onyx-crypto"):
    """Un mutant de `SRC/file`, jugé par les tests `tests` de `package`."""
    return {"name": name, "file": SRC + file, "old": old, "new": new,
            "tests": ("-p", package) + tests, "profiles": profiles}


MUTANTS = [
    # --- balayages de pile et effacements (relectures I-3, M-8, M-9, N-5,
    # N-10). Chaque opération passe par `scrubbed` : le mécanisme est muté
    # d'abord, puis son emploi, opération par opération (`UNSCRUBBED` lance
    # le même travail sans cadre à part ni balayage).
    m("mécanisme : balayage retiré de scrubbed", "secret.rs",
      "    let out = isolated(work);\n    scrub_stack();", "    let out = isolated(work);",
      T_STACK, BOTH),
    m("mécanisme : cadre à part fondu dans l'appelant (inline(always))", "secret.rs",
      "#[inline(never)]\n#[cfg_attr(", "#[inline(always)]\n#[cfg_attr(", T_STACK, BOTH),
    m("mécanisme : inline(never) retiré du cadre à part", "secret.rs",
      "#[inline(never)]\n#[cfg_attr(", "#[cfg_attr(", T_STACK, (RELEASE,)),
    m("I-3h zone réécrite ramenée à 16 Kio", "secret.rs",
      "pub const SCRUB_BYTES: usize = 48 * 1024;", "pub const SCRUB_BYTES: usize = 16 * 1024;",
      T_STACK, BOTH),
    m("I-3j zone réécrite ramenée à 32 Kio", "secret.rs",
      "pub const SCRUB_BYTES: usize = 48 * 1024;", "pub const SCRUB_BYTES: usize = 32 * 1024;",
      T_STACK),
    # `seal` et `open` passent par leurs formes détachées (0.17.0) : un
    # mutant de la forme détachée juge les deux.
    m("M12 balayage retiré de seal_detached (et de seal)", "aead.rs",
      "    scrubbed(|| {\n        cipher(key)\n            .encrypt_inout_detached(",
      "    " + UNSCRUBBED + "{\n        cipher(key)\n            .encrypt_inout_detached(",
      T_STACK, BOTH),
    m("balayage retiré d'open_detached (et d'open)", "aead.rs",
      "    let opened = scrubbed(|| {", "    let opened = " + UNSCRUBBED + "{", T_STACK, BOTH),
    m("tampon non effacé si l'ouverture détachée échoue", "aead.rs",
      "    if opened.is_err() {\n        buf.zeroize();\n    }\n", "", T_IFACE),
    m("I-3f clair non effacé si le scellement échoue (N-10)", "aead.rs",
      "            out.as_mut_slice().zeroize();\n", "", ("--lib",)),
    m("M19 balayage retiré d'argon2id", "argon.rs",
      "    let result = scrubbed(|| {", "    let result = " + UNSCRUBBED + "{", T_STACK, BOTH),
    m("M28 balayage retiré de sign", "sign.rs",
      "scrubbed(|| self.0.sign(message).to_bytes())",
      UNSCRUBBED + "self.0.sign(message).to_bytes())", T_STACK, BOTH),
    m("balayage retiré de from_seed", "sign.rs",
      "        scrubbed(|| {\n            Self(Box::new(",
      "        " + UNSCRUBBED + "{\n            Self(Box::new(", T_STACK, BOTH),
    m("balayage retiré de hkdf_sha512", "kdf.rs",
      "    let result = scrubbed(|| framed(", "    let result = " + UNSCRUBBED + "framed(",
      T_STACK, BOTH),
    m("M22 PRK non effacé", "kdf.rs", "    prk.as_mut_slice().zeroize();\n", "", T_STACK, BOTH),
    m("balayage retiré de Generator::new", "rng.rs",
      "        let result = scrubbed(|| reseed(", "        let result = " + UNSCRUBBED + "reseed(",
      T_STACK, BOTH),
    m("balayage retiré de Generator::fill", "rng.rs",
      "        scrubbed(|| draw(", "        " + UNSCRUBBED + "draw(", T_STACK, BOTH),
    m("état du générateur non effacé", "rng.rs", "        self.secrets.zeroize();\n", "", T_STACK, BOTH),
    m("M27 SecretBytes : longueur effacée, capacité non", "secret.rs",
      "        // Efface toute la capacité, pas seulement la longueur.\n        self.0.zeroize();",
      "        self.0.as_mut_slice().zeroize();", T_STACK, BOTH),
    m("Key32 non effacée", "secret.rs",
      "        let bytes: &mut [u8; 32] = &mut self.0;\n        bytes.zeroize();",
      "        let bytes: &mut [u8; 32] = &mut self.0;\n        let _ = bytes;", T_STACK, BOTH),
    m("mémoire d'Argon2id non effacée", "argon.rs",
      "impl Drop for Memory {\n    fn drop(&mut self) {\n        self.0.zeroize();\n",
      "impl Drop for Memory {\n    fn drop(&mut self) {\n", T_STACK, BOTH),

    m("I-1b argon2 alloue et rend sa propre mémoire (N-8)", "argon.rs",
      ".hash_password_into_with_memory(password, salt, out, memory.0.as_mut_slice())",
      ".hash_password_into(password, salt, out)", T_STACK, BOTH),

    # --- Argon2id : paramètres bornés par construction (relectures I-5, N-4)
    m("I-5 plafond de mémoire non vérifié", "argon.rs",
      "        if m_kib > M_KIB_MAX || t > T_MAX || p > P_MAX {",
      "        if t > T_MAX || p > P_MAX {", T_PARAMS),
    m("I-5 plafond de passes non vérifié", "argon.rs",
      "        if m_kib > M_KIB_MAX || t > T_MAX || p > P_MAX {",
      "        if m_kib > M_KIB_MAX || p > P_MAX {", T_PARAMS),
    m("I-5 plafond de voies non vérifié", "argon.rs",
      "        if m_kib > M_KIB_MAX || t > T_MAX || p > P_MAX {",
      "        if m_kib > M_KIB_MAX || t > T_MAX {", T_PARAMS),
    m("I-5 plafond de mémoire relevé à 1 Gio", "argon.rs",
      "pub const M_KIB_MAX: u32 = 262_144;", "pub const M_KIB_MAX: u32 = 1_048_576;", T_PARAMS),
    m("I-5 plafond de passes relevé à 64", "argon.rs",
      "pub const T_MAX: u32 = 4;", "pub const T_MAX: u32 = 64;", T_PARAMS),
    m("I-5 plafond de voies relevé à 16", "argon.rs",
      "pub const P_MAX: u32 = 4;", "pub const P_MAX: u32 = 16;", T_PARAMS),
    m("I-5 champs de KdfParams publics", "argon.rs",
      "pub struct KdfParams {\n    m_kib: u32,\n    t: u32,\n    p: u32,\n}",
      "pub struct KdfParams {\n    /// Mémoire.\n    pub m_kib: u32,\n    /// Passes.\n    pub t: u32,\n    /// Voies.\n    pub p: u32,\n}", T_DOC),
    m("M-3 phrase vide acceptée", "argon.rs",
      "    if passphrase.is_empty() {\n        return Err(CryptoError::EmptyPassphrase);\n    }\n", "", T_PARAMS),

    # --- HKDF : sel encadré, IKM vide, domaine (relectures N-1, N-2, N-11)
    m("N-1 sel absent de info", "kdf.rs",
      "    for ((part, len), slots) in [&label, &salt]", "    for ((part, len), slots) in [&label]",
      T_KDF),
    m("N-2 matière d'entrée vide acceptée", "kdf.rs",
      "    if ikm.iter().all(|part| part.is_empty()) {\n        return Err(CryptoError::EmptyKeyMaterial);\n    }\n",
      "", T_KDF),
    m("N-11 étiquette littérale vide admise", "domain.rs",
      '        const { assert!(N != 0, "domaine vide") };\n', "", T_DOC),

    # --- signatures strictes (relectures N-9, M-6 et soupçons) : chaque
    # relâchement est jugé par les tests, puis par chaque cible de fuzzing seule.
    m("ED-1 clé de petit ordre ou à torsion admise (tests)", "sign.rs",
      "    if point.is_small_order() || !point.is_torsion_free() {\n        return Err(CryptoError::InvalidKey);\n    }\n", "    let _ = point;\n", T_SIGN),
    m("ED-3 torsion admise, petit ordre seul refusé (tests)", "sign.rs",
      "point.is_small_order() || !point.is_torsion_free()", "point.is_small_order()", T_SIGN),
    m("ED-2 verify au lieu de verify_strict (tests)", "sign.rs",
      "    let classical = key\n        .ed25519\n        .verify_strict(",
      "    use ed25519_dalek::Verifier as _;\n    let classical = key\n        .ed25519\n        .verify(", T_SIGN),
    m("ED-1 clé de petit ordre ou à torsion admise (cible ed25519_verify)", "sign.rs",
      "    if point.is_small_order() || !point.is_torsion_free() {\n        return Err(CryptoError::InvalidKey);\n    }\n", "    let _ = point;\n", T_FUZZ_VERIFY, package="onyx-fuzz"),
    m("ED-3 torsion admise, petit ordre seul refusé (cible ed25519_verify)", "sign.rs",
      "point.is_small_order() || !point.is_torsion_free()", "point.is_small_order()", T_FUZZ_VERIFY, package="onyx-fuzz"),
    m("ED-2 verify au lieu de verify_strict (cible ed25519_verify)", "sign.rs",
      "    let classical = key\n        .ed25519\n        .verify_strict(",
      "    use ed25519_dalek::Verifier as _;\n    let classical = key\n        .ed25519\n        .verify(", T_FUZZ_VERIFY, package="onyx-fuzz"),
    m("ED-1 clé de petit ordre ou à torsion admise (cible ed25519_key)", "sign.rs",
      "    if point.is_small_order() || !point.is_torsion_free() {\n        return Err(CryptoError::InvalidKey);\n    }\n", "    let _ = point;\n", T_FUZZ_KEY, package="onyx-fuzz"),
    m("ED-3 torsion admise, petit ordre seul refusé (cible ed25519_key)", "sign.rs",
      "point.is_small_order() || !point.is_torsion_free()", "point.is_small_order()", T_FUZZ_KEY, package="onyx-fuzz"),

    # --- aléa (relectures I-6 et N-A) : le générateur et ses contrôles
    m("N-A réensemencement qui remplace la clé au lieu de la mêler", "rng.rs",
      "            *k = b ^ s;", "            *k = s;", T_RNG),
    m("N-A la clé n'avance pas après une sortie", "rng.rs",
      "            let [key, _] = &mut state.secrets;\n            *key = next;",
      "            let _ = &next;", T_RNG),
    m("N-A numéro du générateur ignoré", "rng.rs",
      "    for (n, i) in nonce.iter_mut().zip(state.id.to_le_bytes()) {\n        *n = i;\n    }\n",
      "    nonce.fill(0);\n", T_RNG),
    m("N-A tirage sans redemander la source", "rng.rs",
      "        reseed(state, source).and_then(|()| {",
      "        Ok::<(), CryptoError>(()).and_then(|()| {", T_RNG),
    m("N-A tirage trop long accepté", "rng.rs",
      "    let result = if out.len() > MAX_DRAW {", "    let result = if false {", T_RNG),
    m("N-A sortie non remise à zéro sur refus", "rng.rs",
      "        Err(_) => out.zeroize(),", "        Err(_) => {}", T_RNG),
    m("I-6 graine non contrôlée", "rng.rs",
      "        .and_then(|()| healthy(&seed, state.last_seed()))\n", "", T_RNG),
    m("I-6 seuil de répétition décalé", "rng.rs",
      "        weak |= run >= REPETITION_CUTOFF;", "        weak |= run > REPETITION_CUTOFF;", T_RNG),
    m("I-6 seuil de proportion décalé", "rng.rs",
      "count() >= PROPORTION_CUTOFF;", "count() > PROPORTION_CUTOFF;", T_RNG),
    m("I-6 continuité non contrôlée", "rng.rs",
      "    weak |= seed.iter().zip(last).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0;\n", "", T_RNG),
    m("I-6 graine refusée retenue comme précédente", "rng.rs",
      "    if result.is_ok() {\n        let [key, last_seed] = &mut state.secrets;",
      "    {\n        let [key, last_seed] = &mut state.secrets;", T_RNG),
    m("I-4 générateur à numéro choisi offert aux clients", "rng.rs",
      "    #[cfg(test)]\n    pub(crate) fn numbered_for_vectors(", "    pub fn numbered_for_vectors(", T_DOC),
    m("I-4 scellement à nonce choisi offert aux clients", "aead.rs",
      "#[cfg(test)]\npub(crate) fn seal_for_vectors(", "pub fn seal_for_vectors(", T_DOC),
    # --- primitives anciennes (`legacy`, 0.14.0).
    m("legacy : étiquette tronquée de toute longueur", "legacy.rs",
      "    if !(MIN_TRUNCATED_TAG..=SHA1_LEN).contains(&tag.len()) {", "    if false {", T_LEGACY),
    m("legacy : clé de 8 octets enveloppée", "legacy.rs",
      "    if len < MIN_WRAPPED_KEY || !len.is_multiple_of(8) {",
      "    if !len.is_multiple_of(8) {", T_LEGACY),
    m("legacy : PBKDF2 à zéro tour", "legacy.rs", "    if rounds == 0 {", "    if false {",
      T_LEGACY),
    m("legacy : PBKDF2 sans phrase secrète", "legacy.rs", "    if password.is_empty() {",
      "    if false {", T_LEGACY),
    m("legacy : intégrité confondue avec la taille", "legacy.rs",
      "        aes_kw::Error::IntegrityCheckFailed => CryptoError::Authentication,",
      "        aes_kw::Error::IntegrityCheckFailed => CryptoError::Length,", T_LEGACY),
    m("legacy : PBKDF2 sans balayage", "legacy.rs",
      "    scrubbed(|| pbkdf2_raw(password, salt, rounds, key.bytes_mut()));",
      "    pbkdf2_raw(password, salt, rounds, key.bytes_mut());", T_STACK, BOTH),
    m("legacy : désenveloppement sans balayage", "legacy.rs",
      "    scrubbed(|| unwrap(wrapped, plain.expose_mut())).map_err(",
      "    " + UNSCRUBBED + "unwrap(wrapped, plain.expose_mut())).map_err(", T_STACK, BOTH),
    m("legacy : PBKDF2 nu offert aux clients", "legacy.rs",
      "#[cfg(test)]\npub(crate) fn pbkdf2_hmac_sha1_for_vectors(",
      "pub fn pbkdf2_hmac_sha1_for_vectors(", T_DOC),
    # --- primitives de TLS 1.3 (`tls`, 0.15.0).
    m("tls : secret X25519 nul accepté", "tls/kx.rs", "        if nonzero {", "        if true {",
      T_TLS),
    m("tls : accord X25519 sans balayage", "tls/kx.rs", "        let nonzero = scrubbed(|| {",
      "        let nonzero = " + UNSCRUBBED + "{", T_STACK, BOTH),
    m("tls : numéro petit-boutiste dans le nonce", "tls/record.rs",
      "zip(seq.to_be_bytes())", "zip(seq.to_le_bytes())", T_TLS),
    m("tls : le numéro du scelleur revient à zéro", "tls/record.rs",
      "        self.next = seq.checked_add(1).ok_or(CryptoError::Sequence)?;",
      "        self.next = seq.wrapping_add(1);", T_TLS),
    m("tls : nonce d'un numéro choisi", "tls/record.rs",
      "        if seq != self.next {\n            return Err(CryptoError::Sequence);\n        }\n        self.next_nonce()",
      "        self.next = seq;\n        self.next_nonce()", T_TLS),
    m("tls : nonce d'un autre scelleur accepté", "tls/record.rs",
      "        if nonce.sealer != self.id {", "        if false {", T_TLS),
    m("tls : l'ouvreur prend tout numéro", "tls/record.rs",
      "        if seq != self.next {\n            return Err(CryptoError::Sequence);\n        }\n        let after",
      "        let after", T_TLS),
    m("tls : l'ouvreur avance sur un refus", "tls/record.rs",
      "        self.cipher\n            .open(&derive(&self.iv.0, seq), aad, in_out, tag)?;\n        self.next = after;",
      "        self.next = after;\n        self.cipher\n            .open(&derive(&self.iv.0, seq), aad, in_out, tag)?;",
      T_TLS),
    m("tls : clé d'enregistrement étendue sans balayage", "tls/record.rs",
      "        scrubbed(|| {\n            Ok(match algorithm {",
      "        " + UNSCRUBBED + "{\n            Ok(match algorithm {", T_STACK, BOTH),
    m("tls : enregistrement scellé sans balayage", "tls/record.rs",
      "        let buffer = in_out.into();\n        scrubbed(|| match self {\n            Self::Aes128Gcm(c) => c\n                .encrypt",
      "        let buffer = in_out.into();\n        " + UNSCRUBBED + "match self {\n            Self::Aes128Gcm(c) => c\n                .encrypt",
      T_STACK, BOTH),
    m("tls : étiquette HMAC tronquée acceptée", "tls/hash.rs",
      "mac::<Hmac<Sha256>>(key, parts).verify_slice(tag)",
      "mac::<Hmac<Sha256>>(key, parts).verify_truncated_left(tag)", T_TLS),
    m("tls : HKDF sans matière d'entrée", "tls/hash.rs", "        if ikm.is_empty() {",
      "        if false {", T_TLS),
    m("tls : sortie de HKDF laissée sur un refus", "tls/hash.rs", "        if result.is_err() {",
      "        if false {", T_TLS),
    m("tls : extraction HKDF sans balayage", "tls/hash.rs", "        scrubbed(|| {\n            let mut prk",
      "        " + UNSCRUBBED + "{\n            let mut prk", T_STACK, BOTH),
    m("tls : clé RSA de 1 024 bits acceptée", "tls/verify.rs",
      "(RSA_MIN_BITS..=RSA_MAX_BITS).contains(&bits)", "(1024..=RSA_MAX_BITS).contains(&bits)",
      T_TLS),
    # --- audit du 2026-12-24 (0.17.1).
    m("tls : clé ECDSA compressée acceptée", "tls/verify.rs",
      "    if public_key.first() != Some(&SEC1_UNCOMPRESSED) {", "    if false {", T_TLS),
    m("tls : étiquette HMAC comparable par ==", "tls/hash.rs",
      "pub struct MacTag {", "#[derive(PartialEq)]\npub struct MacTag {", T_DOC),
    m("tls : scellement à nonce choisi offert aux clients", "tls/record.rs",
      "    #[cfg(test)]\n    pub(crate) fn seal_for_vectors(", "    pub fn seal_for_vectors(", T_DOC),
    m("tls : clé X25519 posée offerte aux clients", "tls/kx.rs",
      "    #[cfg(test)]\n    pub(crate) fn from_bytes_for_vectors(",
      "    pub fn from_bytes_for_vectors(", T_DOC),
    # --- le fournisseur de `rustls` (0.16.0).
    r("rustls : numéro de rustls ignoré au chiffrement", "aead.rs",
      "sealer.nonce_for(seq)", "sealer.next_nonce()"),
    r("rustls : clé refusée remplacée par un chiffrement vide", "aead.rs",
      "let sealer = self.0.as_mut().ok_or(Error::EncryptError)?;",
      "let Some(sealer) = self.0.as_mut() else {\n"
      "            return Ok(OutboundOpaqueMessage::new(ContentType::ApplicationData, "
      "ProtocolVersion::TLSv1_2, PrefixedPayload::with_capacity(0)));\n        };"),
    r("rustls : enregistrement trop court accepté", "aead.rs",
      ".checked_sub(TAG_LEN)\n            .ok_or(Error::DecryptError)?;",
      ".saturating_sub(TAG_LEN);"),
    r("rustls : expansion depuis une clé refusée", "hkdf.rs",
      "Prk::from_okm(self.0, okm.as_ref()).ok()",
      "Prk::from_okm(self.0, okm.as_ref()).ok().or_else(|| "
      "Some(Prk::extract_from_zero_ikm(self.0, okm.as_ref())))"),
    r("rustls : bloc vide rendu par un expandeur sans clé", "hkdf.rs",
      '_ => stop("HKDF sans clé : aucun bloc à rendre"),', "_ => OkmBlock::new(&[]),"),
    r("rustls : HMAC signé sous une clé de mauvaise longueur", "hkdf.rs",
      "        if key.len() != self.0.output_len() {", "        if false {"),
    r("rustls : secret X25519 nul accepté", "kx.rs",
      ".map_err(|_| Error::from(PeerMisbehaved::InvalidKeyShare))?;",
      ".unwrap_or_else(|_| onyx_crypto::Key32::from_bytes([0u8; 32]));"),
    r("rustls : signature vérifiée sous un autre schéma", "verify.rs",
      "static RSA_PSS_SHA256: Algorithm = Algorithm {\n    scheme: Scheme::RsaPssSha256,",
      "static RSA_PSS_SHA256: Algorithm = Algorithm {\n    scheme: Scheme::RsaPkcs1Sha256,"),
    r("rustls : courbe de la clé ECDSA ignorée", "verify.rs",
      "static ECDSA_P256_SHA256: Algorithm = Algorithm {\n    scheme: Scheme::EcdsaP256Sha256,",
      "static ECDSA_P256_SHA256: Algorithm = Algorithm {\n    scheme: Scheme::EcdsaP384Sha256,"),
    r("rustls : aléa du générateur remplacé par la source", "rand.rs",
      "generator.fill(chunk).map_err(|_| GetRandomFailed)?;",
      "self.0.fill(chunk).map_err(|_| GetRandomFailed)?;"),
]

# Mutants équivalents, avec leur raison. Le balayage du tirage, dit
# équivalent jusqu'en 0.7.1, ne l'était pas (relecture N-5) : une source qui
# laisse sa réponse dans sa propre pile le montre, et le test le voit.
EQUIVALENTS = {
    "M22 PRK non effacé": "le PRK vit dans le cadre de `raw`, que le balayage de `hkdf_sha512` "
                          "réécrit (mesuré : sans les deux, le PRK reste ; sans l'effacement "
                          "seul, il n'en reste rien)",
    "tls : accord X25519 sans balayage": "le secret partagé passe dans la `Key32` et sa copie de "
                                         "pile est effacée à la main ; mesuré sans le balayage, "
                                         "rien n'en reste dans les deux profils. La clé secrète "
                                         "et l'échelle de Montgomery, que le balayage couvre "
                                         "aussi, ne sont pas nommables par le test (clé tirée "
                                         "du générateur)",
    "rustls : enregistrement trop court accepté": "sans `checked_sub`, un enregistrement de moins "
                                                 "de 16 octets laisse une étiquette trop courte, "
                                                 "que la conversion en `[u8; TAG_LEN]` refuse "
                                                 "par la même `DecryptError` ; le contrôle "
                                                 "reste, explicite",
}


class Infrastructure(Exception):
    """Échec qui n'est pas celui d'un test : rien n'est conclu."""


def limit_memory():
    # Jamais au-dessus du plafond déjà posé par l'appelant (`ulimit -v`).
    _, hard = resource.getrlimit(resource.RLIMIT_AS)
    limit = MEMORY_BYTES if hard == resource.RLIM_INFINITY else min(MEMORY_BYTES, hard)
    resource.setrlimit(resource.RLIMIT_AS, (limit, hard))


def run(profile, tests):
    """Lance les tests ; rend (un test échoue ?, nombre de résultats).

    `Infrastructure` si la commande échoue sans qu'un test ait échoué, ou
    réussit sans que tous ses résultats soient verts.
    """
    command = ["cargo", "test", "--locked", "-q", *profile, "--all-features", *tests,
               "--", "--test-threads=1"]
    try:
        done = subprocess.run(command, cwd=ROOT, capture_output=True, text=True,
                              timeout=TIMEOUT_SECONDS, preexec_fn=limit_memory)
    except subprocess.TimeoutExpired as error:
        raise Infrastructure(f"{' '.join(command)} : plus de {TIMEOUT_SECONDS} s") from error
    results = [l for l in done.stdout.splitlines() if l.startswith("test result: ")]
    failed = [l for l in results if l.startswith("test result: FAILED")]
    if done.returncode != 0 and failed:
        return True, len(results)
    if done.returncode == 0 and results and not failed and all(
            l.startswith("test result: ok") for l in results):
        return False, len(results)
    tail = "\n".join((done.stdout + done.stderr).splitlines()[-15:])
    raise Infrastructure(f"cargo test {' '.join(profile + tests)} : code {done.returncode}, "
                         f"{len(results)} résultats\n{tail}")


def write_atomically(path, text):
    tmp = path.with_name(path.name + ".mutant-tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(text)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def selected():
    names = [x["name"] for x in MUTANTS]
    if len(set(names)) != len(names):
        sys.exit("deux mutants portent le même nom")
    unknown = set(EQUIVALENTS) - set(names)
    if unknown:
        sys.exit(f"équivalents sans mutant : {sorted(unknown)}")
    pattern = os.environ.get("MUTANTS_FILTER", "")
    chosen = [x for x in MUTANTS if re.search(pattern, x["name"])]
    if not chosen:
        sys.exit(f"aucun mutant ne correspond à « {pattern} »")
    return chosen


def main():
    mutants = selected()
    if sys.argv[1:] == ["--list"]:
        print("\n".join(x["name"] for x in mutants))
        return
    # Référence : la version non mutée, pour chaque couple employé.
    expected = {}
    for mutant in mutants:
        for profile in mutant["profiles"]:
            key = (profile, mutant["tests"])
            if key not in expected:
                failed, count = run(profile, mutant["tests"])
                if failed:
                    sys.exit(f"version non mutée : un test échoue déjà ({' '.join(profile + mutant['tests'])})")
                expected[key] = count
    failures, killed_count, equivalent_count = [], 0, 0
    for mutant in mutants:
        name, path = mutant["name"], ROOT / mutant["file"]
        original = path.read_text(encoding="utf-8")
        if original.count(mutant["old"]) != 1:
            failures.append(f"{name} : motif introuvable ou ambigu dans {mutant['file']}")
            continue
        verdicts = []
        try:
            write_atomically(path, original.replace(mutant["old"], mutant["new"]))
            for profile in mutant["profiles"]:
                failed, count = run(profile, mutant["tests"])
                if not failed and count != expected[(profile, mutant["tests"])]:
                    raise Infrastructure(f"{name} : {count} résultats, "
                                         f"{expected[(profile, mutant['tests'])]} attendus")
                verdicts.append((("release" if profile else "test"), failed))
        finally:
            write_atomically(path, original)
            if path.read_text(encoding="utf-8") != original:
                sys.exit(f"{mutant['file']} non restauré : `git checkout -- {path}`")
        killed = any(failed for _, failed in verdicts)
        text = ", ".join(f"{p} {'tué' if k else 'survit'}" for p, k in verdicts)
        tag = " (équivalent)" if name in EQUIVALENTS else ""
        print(f"{name}{tag} : {text}", flush=True)
        if name in EQUIVALENTS:
            equivalent_count += 1
            if killed:
                failures.append(f"{name} : dit équivalent, mais un test le tue")
        elif killed:
            killed_count += 1
        else:
            failures.append(f"{name} : survit")
    if failures:
        print("\n".join(failures), file=sys.stderr)
        sys.exit(1)
    print(f"mutants : {killed_count} tués, {equivalent_count} équivalents dits tels, "
          f"0 survivant, sur {len(mutants)}")


if __name__ == "__main__":
    try:
        main()
    except (Infrastructure, OSError) as error:
        sys.exit(f"mutants interrompus, rien n'est conclu : {error}")
