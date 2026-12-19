//! Cibles du fuzzing. Chacune fabrique une valeur valide, la mute ou la
//! remplace par des octets hostiles, puis vérifie une propriété forte :
//! - un chiffré n'est ouvert que si clé, nonce, données associées et
//!   chiffré sont restés identiques, et il rend alors le clair exact ;
//! - la dérivation d'Onyx égale la crate nue appelée sur la concaténation ;
//! - la validation des paramètres d'Argon2id égale un prédicat écrit
//!   autrement ;
//! - la comparaison à temps constant égale l'égalité ;
//! - une signature n'est acceptée que si clé, domaine, message et signature
//!   sont restés identiques ;
//! - une clé publique n'est acceptée que si elle est canonique, d'ordre
//!   premier, selon un prédicat écrit autrement ;
//! - SHA-256 en flux ne dépend pas du découpage ;
//! - une clé enveloppée (AES key wrap) n'est rendue que si l'enveloppe et
//!   la clé de chiffrement de clé sont restées identiques, et elle est
//!   alors exacte ;
//! - un enregistrement TLS n'est ouvert qu'à son numéro, sous sa clé, son
//!   `iv` et ses données associées, intact, et il rend alors le clair
//!   exact ; un refus ne fait pas avancer l'ouvreur ;
//! - une signature de TLS n'est acceptée qu'intacte, et des octets
//!   quelconques donnés comme clé ou signature ECDSA ou RSA sont refusés
//!   sans panique ;
//! - aucun cas ne panique.

use curve25519_dalek::constants::{ED25519_BASEPOINT_POINT, EIGHT_TORSION};
use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::IsIdentity;
use hkdf::Hkdf;
use onyx_crypto::legacy::{self, Protocol};
use onyx_crypto::sign::{self, PublicKey, Signature, SigningKey};
use onyx_crypto::tls::record::{AeadAlgorithm, RecordOpener, RecordSealer, TAG_LEN};
use onyx_crypto::tls::verify::{SignatureScheme, verify_signature};
use onyx_crypto::{
    CryptoError, Domain, EntropySource, Generator, KdfParams, Key16, Key32, RandomError, aead,
    digest, hkdf_sha512,
    kdf::{MAX_CONTEXT_PARTS, MAX_IKM_PARTS},
};
use sha2::{Digest as _, Sha512};

use crate::mutate::mutate;
use crate::rng::Rng;

/// Issue d'un cas.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Verdict {
    /// Accepté (et la propriété tient).
    Accepted,
    /// Refusé, avec la variante du refus.
    Refused(String),
}

/// Une cible : un cas par graine ; `Err` décrit une propriété violée.
pub type Target = fn(&mut Rng) -> Result<Verdict, String>;

/// Cibles connues.
pub const TARGETS: &[(&str, Target)] = &[
    ("aead_open", aead_open),
    ("hkdf_parts", hkdf_parts),
    ("kdf_params", kdf_params),
    ("ct_eq", ct_eq),
    ("ed25519_verify", ed25519_verify),
    ("ed25519_key", ed25519_key),
    ("sha256_stream", sha256_stream),
    ("legacy_keywrap", legacy_keywrap),
    ("tls_record", tls_record),
    ("tls_signature", tls_signature),
];

/// Source d'entropie du banc : des octets de la graine du cas (vecteurs de
/// test).
struct Seeded<'a>(&'a mut Rng);

impl EntropySource for Seeded<'_> {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
        self.0.fill(out);
        Ok(())
    }
}

/// Nonce frais : un client ne peut pas le choisir, le banc non plus. Le
/// numéro du générateur dépend de l'ordre des cas dans le processus : un cas
/// rejoué seul a les mêmes entrées, pas le même nonce.
fn fresh_nonce(rng: &mut Rng) -> Result<aead::Nonce, CryptoError> {
    let mut generator = Generator::new(Seeded(rng))?;
    aead::Nonce::random(&mut generator)
}

fn fixed<const N: usize>(bytes: &[u8]) -> [u8; N] {
    let mut out = [0u8; N];
    for (o, b) in out.iter_mut().zip(bytes) {
        *o = *b;
    }
    out
}

/// Chiffre un clair quelconque, change l'une des entrées (ou rien, ou
/// remplace le chiffré par des octets quelconques), puis ouvre.
fn aead_open(rng: &mut Rng) -> Result<Verdict, String> {
    let key: [u8; 32] = fixed(&rng.bytes(32));
    let aad_len = rng.index(64);
    let aad = rng.bytes(aad_len);
    let plain_len = if rng.one_in(8) { 0 } else { rng.index(512) };
    let plain = rng.bytes(plain_len);
    let n = match fresh_nonce(rng) {
        Ok(n) => n,
        // Graine refusée par les contrôles de santé (moins de 2⁻³⁴ par cas).
        Err(CryptoError::Random) => return Ok(Verdict::Refused("Random".into())),
        Err(e) => return Err(format!("nonce : {e:?}")),
    };
    let nonce = *n.bytes();
    let sealed = aead::seal(&Key32::from_bytes(key), n, &aad, &plain)
        .map_err(|e| format!("seal : {e:?}"))?;
    if sealed.len() != plain.len().saturating_add(aead::TAG_LEN) {
        return Err(format!(
            "longueur scellée {} pour {}",
            sealed.len(),
            plain.len()
        ));
    }
    let (mut k2, mut n2, mut a2, mut s2) =
        (key.to_vec(), nonce.to_vec(), aad.clone(), sealed.clone());
    match rng.below(8) {
        0 => mutate(rng, &mut s2),
        1 => mutate(rng, &mut n2),
        2 => mutate(rng, &mut a2),
        3 => mutate(rng, &mut k2),
        4 => {}
        5 => {
            let len = rng.index(64);
            s2 = rng.bytes(len);
        }
        6 => {
            // Frontière déplacée (relecture M-6) : un octet passe des
            // données associées au chiffré, ou l'inverse.
            if rng.one_in(2) {
                if let Some(b) = a2.pop() {
                    s2.insert(0, b);
                }
            } else if !s2.is_empty() {
                a2.push(s2.remove(0));
            }
        }
        _ => {
            // Greffe : le chiffré d'un autre clair, sous la même clé (et un
            // autre nonce : on ne peut plus le choisir), avec l'étiquette de
            // celui-ci.
            let other_len = rng.index(512);
            let other = rng.bytes(other_len);
            if let Ok(n) = fresh_nonce(rng)
                && let Ok(grafted) = aead::seal(&Key32::from_bytes(key), n, &aad, &other)
            {
                let cut = grafted.len().saturating_sub(aead::TAG_LEN);
                let tag_at = s2.len().saturating_sub(aead::TAG_LEN);
                let mut spliced = grafted.get(..cut).unwrap_or(&[]).to_vec();
                spliced.extend_from_slice(s2.get(tag_at..).unwrap_or(&[]));
                s2 = spliced;
            }
        }
    }
    let k2: [u8; 32] = fixed(&k2);
    let n2: [u8; aead::NONCE_LEN] = fixed(&n2);
    let unchanged = k2 == key && n2 == nonce && a2 == aad && s2 == sealed;
    match (aead::open(&Key32::from_bytes(k2), &n2, &a2, &s2), unchanged) {
        (Ok(opened), true) if opened.expose() == plain.as_slice() => Ok(Verdict::Accepted),
        (Ok(_), true) => Err("clair rendu différent".into()),
        (Ok(_), false) => Err("entrée modifiée acceptée".into()),
        (Err(CryptoError::Authentication), false) => Ok(Verdict::Refused("Authentication".into())),
        (Err(e), _) => Err(format!(
            "refus inattendu : {e:?} (entrées intactes : {unchanged})"
        )),
    }
}

/// Étiquettes de domaine des cas (un `Domain` exige une étiquette
/// statique ; la variété vient du contexte et des morceaux).
const LABELS: &[&[u8]] = &[b"onyx.fuzz.v1", b"o", b"onyx.fuzz.autre.v1\x00\xff"];

/// Domaine d'une étiquette de [`LABELS`] (aucune n'est vide).
fn domain(label: &'static [u8]) -> Result<Domain, String> {
    Domain::try_new(label).map_err(|e| format!("étiquette refusée : {e:?}"))
}

/// Coupe `bytes` en morceaux de longueurs quelconques (vides compris).
fn split(rng: &mut Rng, bytes: &[u8]) -> Vec<Vec<u8>> {
    let mut parts = Vec::new();
    let mut rest = bytes;
    while !rest.is_empty() || (parts.is_empty() && rng.one_in(2)) {
        let take = rng.index(rest.len().saturating_add(1));
        let (head, tail) = rest.split_at(take.min(rest.len()));
        parts.push(head.to_vec());
        rest = tail;
        if parts.len() > 12 {
            parts.push(rest.to_vec());
            break;
        }
    }
    parts
}

/// La dérivation à morceaux égale la crate nue sur les entrées encadrées,
/// sel répété dans `info` compris ; une IKM sans octet est refusée.
fn hkdf_parts(rng: &mut Rng) -> Result<Verdict, String> {
    let label = rng.pick(LABELS, b"onyx.fuzz.v1");
    let salt_len = rng.index(160);
    let salt = rng.bytes(salt_len);
    let ikm_len = rng.index(200);
    let ikm = rng.bytes(ikm_len);
    let ikm_parts = split(rng, &ikm);
    let count = rng.index(MAX_CONTEXT_PARTS.saturating_add(3));
    let context: Vec<Vec<u8>> = (0..count)
        .map(|_| {
            let len = rng.index(24);
            rng.bytes(len)
        })
        .collect();
    let ikm_refs: Vec<&[u8]> = ikm_parts.iter().map(Vec::as_slice).collect();
    let ctx_refs: Vec<&[u8]> = context.iter().map(Vec::as_slice).collect();
    let ours = hkdf_sha512(&domain(label)?, &salt, &ikm_refs, &ctx_refs);
    if count > MAX_CONTEXT_PARTS || ikm_refs.len() > MAX_IKM_PARTS {
        return match ours {
            Err(CryptoError::Length) => Ok(Verdict::Refused("Length".into())),
            other => Err(format!(
                "{count} morceaux de contexte, {} d'IKM : {:?}",
                ikm_refs.len(),
                other.err()
            )),
        };
    }
    if ikm.is_empty() {
        return match ours {
            Err(CryptoError::EmptyKeyMaterial) => Ok(Verdict::Refused("EmptyKeyMaterial".into())),
            other => Err(format!("IKM vide : {:?}", other.err())),
        };
    }
    // Référence écrite autrement : chaque morceau précédé de sa longueur.
    let frame = |parts: &mut dyn Iterator<Item = &[u8]>| -> Vec<u8> {
        let mut out = Vec::new();
        for p in parts {
            out.extend_from_slice(&u64::try_from(p.len()).unwrap_or(u64::MAX).to_le_bytes());
            out.extend_from_slice(p);
        }
        out
    };
    let framed_ikm = frame(&mut ikm_refs.iter().copied());
    let info = frame(
        &mut [label, salt.as_slice()]
            .into_iter()
            .chain(ctx_refs.iter().copied()),
    );
    let mut expected = [0u8; 32];
    Hkdf::<Sha512>::new(Some(&salt), &framed_ikm)
        .expand(&info, &mut expected)
        .map_err(|e| format!("référence : {e:?}"))?;
    match ours {
        Ok(key) if key.expose() == &expected => Ok(Verdict::Accepted),
        Ok(_) => Err("dérivation différente de la référence".into()),
        Err(e) => Err(format!("refus inattendu : {e:?}")),
    }
}

/// Valeurs de bord des paramètres d'Argon2id.
const KDF_EDGES: &[u32] = &[
    0,
    1,
    2,
    3,
    4,
    15,
    16,
    17,
    63,
    64,
    65,
    65_535,
    65_536,
    65_537,
    262_143,
    262_144,
    262_145,
    1_048_575,
    1_048_576,
    1_048_577,
    u32::MAX,
];

fn kdf_value(rng: &mut Rng) -> u32 {
    if rng.one_in(3) {
        u32::try_from(rng.next_u64() >> 32).unwrap_or(0)
    } else {
        rng.pick(KDF_EDGES, 0)
    }
}

/// `KdfParams::new` accepte exactement les paramètres des bornes d'Onyx
/// (64 à 256 Mio, 3 ou 4 passes, 1 à 4 voies) et refuse tout le reste.
fn kdf_params(rng: &mut Rng) -> Result<Verdict, String> {
    let (m, t, p) = (kdf_value(rng), kdf_value(rng), kdf_value(rng));
    // Prédicat écrit autrement : par refus, sans les constantes d'Onyx.
    #[allow(clippy::manual_range_contains)]
    let refused = m < 64 * 1024 || m > 256 * 1024 || t < 3 || t > 4 || p == 0 || p > 4;
    match (KdfParams::new(m, t, p), refused) {
        (Ok(params), false) if (params.m_kib(), params.t(), params.p()) == (m, t, p) => {
            Ok(Verdict::Accepted)
        }
        (Err(CryptoError::KdfParams), true) => Ok(Verdict::Refused("KdfParams".into())),
        (result, _) => Err(format!(
            "({m}, {t}, {p}) : {result:?}, refus attendu : {refused}"
        )),
    }
}

/// La comparaison à temps constant égale l'égalité, longueurs différentes
/// comprises.
fn ct_eq(rng: &mut Rng) -> Result<Verdict, String> {
    let len = rng.index(64);
    let a = rng.bytes(len);
    let mut b = a.clone();
    if !rng.one_in(3) {
        mutate(rng, &mut b);
    }
    let expected = a == b;
    if digest::ct_eq(&a, &b) != expected {
        return Err(format!("ct_eq({a:02x?}, {b:02x?}) ≠ {expected}"));
    }
    Ok(if expected {
        Verdict::Accepted
    } else {
        Verdict::Refused("différents".into())
    })
}

/// Signature que **le détenteur de la clé** fabrique avec `R` = l'identité
/// (point de petit ordre) : `S = k·a`, où `k = SHA-512(R ‖ A ‖ M)` et `a` est
/// le scalaire secret. Elle satisfait l'équation `[S]B = R + [k]A` ; une
/// vérification qui recalcule `R` et compare les octets l'accepte, la
/// vérification stricte la refuse parce que `R` est de petit ordre. C'est
/// le seul écart entre les deux pour une clé d'ordre premier (relecture
/// N-9) : sans ce cas, remplacer `verify_strict` par `verify` ne se voyait
/// pas.
// Opérations du corps des scalaires (`*`) : pas d'entiers qui débordent.
#[allow(clippy::arithmetic_side_effects)]
fn identity_r_signature(seed: &[u8; 32], public: &[u8; 32], signed: &[u8]) -> [u8; 64] {
    let hashed: [u8; 64] = Sha512::digest(seed).into();
    let mut a: [u8; 32] = fixed(hashed.get(..32).unwrap_or(&[]));
    a[0] &= 248;
    a[31] &= 127;
    a[31] |= 64;
    let a = Scalar::from_bytes_mod_order(a);
    let identity = EIGHT_TORSION[0].compress().to_bytes();
    let k: [u8; 64] = Sha512::new()
        .chain_update(identity)
        .chain_update(public)
        .chain_update(signed)
        .finalize()
        .into();
    let s = Scalar::from_bytes_mod_order_wide(&k) * a;
    let mut out = [0u8; 64];
    for (o, b) in out.iter_mut().zip(identity.iter().chain(s.as_bytes())) {
        *o = *b;
    }
    out
}

/// Signe un message quelconque, change l'une des entrées (ou rien), puis
/// vérifie. L'oracle sépare le refus **à la clé** du refus à la signature
/// (soupçon de la relecture 2) : une clé n'est admise que si le prédicat
/// écrit autrement ([`reference_key`]) l'admet, et une clé admise ne vérifie
/// que les entrées intactes.
fn ed25519_verify(rng: &mut Rng) -> Result<Verdict, String> {
    let seed: [u8; 32] = fixed(&rng.bytes(32));
    let signer = SigningKey::from_seed(&Key32::from_bytes(seed));
    let public = signer.public_key().ed25519();
    let label = rng.pick(LABELS, b"onyx.fuzz.v1");
    let len = rng.index(200);
    let message = rng.bytes(len);
    let signature = *signer.sign(&domain(label)?, &message).ed25519();
    let (mut k2, mut m2, mut s2, mut l2) =
        (public.to_vec(), message.clone(), signature.to_vec(), label);
    match rng.below(8) {
        0 => mutate(rng, &mut s2),
        1 => mutate(rng, &mut m2),
        2 => mutate(rng, &mut k2),
        3 => l2 = rng.pick(LABELS, b"o"),
        4 | 5 => {
            // Déformations de structure (relecture M-6) : ce qu'un
            // vérificateur laxiste accepterait.
            let (k, sig) = deform(rng, &public, &signature);
            k2 = k.to_vec();
            s2 = sig.to_vec();
        }
        6 => {
            let signed = sign::signed_message(&domain(label)?, &message);
            s2 = identity_r_signature(&seed, &public, &signed).to_vec();
        }
        _ => {}
    }
    let k2: [u8; 32] = fixed(&k2);
    let s2: [u8; 64] = fixed(&s2);
    let unchanged = k2 == public && m2 == message && s2 == signature && l2 == label;
    let key = match (PublicKey::from_ed25519(&k2), reference_key(&k2)) {
        (Ok(key), true) => key,
        (Err(CryptoError::InvalidKey), false) => {
            return Ok(Verdict::Refused("InvalidKey".into()));
        }
        (result, expected) => {
            return Err(format!(
                "clé {k2:02x?} : {result:?}, admise par la référence : {expected}"
            ));
        }
    };
    match (
        sign::verify(&key, &domain(l2)?, &m2, &Signature::from_ed25519(s2)),
        unchanged,
    ) {
        (Ok(()), true) => Ok(Verdict::Accepted),
        (Err(CryptoError::Signature), false) => Ok(Verdict::Refused("Signature".into())),
        (result, _) => Err(format!("{result:?}, entrées intactes : {unchanged}")),
    }
}

/// Ordre ℓ du sous-groupe premier, petit-boutiste.
const ELL: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
];

/// `a + k·ℓ` sur 32 octets petit-boutistes, s'il tient.
fn add_ell(a: &[u8], k: u16) -> Option<[u8; 32]> {
    let mut out = [0u8; 32];
    let mut carry = 0u32;
    for ((o, x), l) in out.iter_mut().zip(a).zip(ELL) {
        let sum = u32::from(*x)
            .checked_add(u32::from(l).checked_mul(u32::from(k))?)?
            .checked_add(carry)?;
        *o = sum.to_le_bytes()[0];
        carry = sum >> 8;
    }
    (carry == 0).then_some(out)
}

/// Une déformation de structure d'une signature honnête, ou de sa clé :
/// `S + kℓ`, `R + T` (T de torsion), `A + T`, `A + T` et `R + T` ensemble,
/// `R` de petit ordre avec `S = 0`, `R` encodé `y + p` (non canonique).
// Opérations du groupe de la courbe (`+`) : pas d'entiers qui débordent.
#[allow(clippy::arithmetic_side_effects)]
fn deform(rng: &mut Rng, public: &[u8; 32], signature: &[u8; 64]) -> ([u8; 32], [u8; 64]) {
    let torsion = rng.pick(EIGHT_TORSION.get(1..).unwrap_or(&[]), EIGHT_TORSION[1]);
    let r_bytes: [u8; 32] = fixed(signature.get(..32).unwrap_or(&[]));
    let s_bytes = signature.get(32..).unwrap_or(&[]);
    let (Some(r), Some(a)) = (
        CompressedEdwardsY(r_bytes).decompress(),
        CompressedEdwardsY(*public).decompress(),
    ) else {
        return (*public, *signature);
    };
    let with_r = |r: [u8; 32], s: &[u8]| -> [u8; 64] {
        let mut out = [0u8; 64];
        for (o, b) in out.iter_mut().zip(r.iter().chain(s)) {
            *o = *b;
        }
        out
    };
    let r_twisted = (r + torsion).compress().to_bytes();
    let a_twisted = (a + torsion).compress().to_bytes();
    match rng.below(6) {
        0 => {
            let k = u16::try_from(rng.below(15)).unwrap_or(0).saturating_add(1);
            match add_ell(s_bytes, k) {
                Some(s) => (*public, with_r(r_bytes, &s)),
                None => (*public, with_r(r_twisted, s_bytes)),
            }
        }
        1 => (*public, with_r(r_twisted, s_bytes)),
        2 => (a_twisted, *signature),
        3 => (a_twisted, with_r(r_twisted, s_bytes)),
        4 => (*public, with_r(torsion.compress().to_bytes(), &[0; 32])),
        _ => {
            // R encodé `y + p` (non canonique) pour y = 0 ou 1, points de
            // petit ordre : un décodeur laxiste le lirait.
            let mut y_plus_p = [0xffu8; 32];
            y_plus_p[0] = 0xedu8.wrapping_add(u8::from(rng.one_in(2)));
            y_plus_p[31] = if rng.one_in(2) { 0x7f } else { 0xff };
            (*public, with_r(y_plus_p, s_bytes))
        }
    }
}

/// Une clé quelconque, honnête, de petit ordre, à torsion, ou encodée
/// autrement.
// Opérations du groupe de la courbe (`+`, `*`) : pas d'entiers qui débordent.
#[allow(clippy::arithmetic_side_effects)]
fn key_candidate(rng: &mut Rng) -> [u8; 32] {
    let scalar = Scalar::from(rng.next_u64());
    let torsion = rng.pick(&EIGHT_TORSION, EIGHT_TORSION[0]);
    match rng.below(5) {
        0 => fixed(&rng.bytes(32)),
        1 => (ED25519_BASEPOINT_POINT * scalar).compress().to_bytes(),
        2 => (ED25519_BASEPOINT_POINT * scalar + torsion)
            .compress()
            .to_bytes(),
        3 => torsion.compress().to_bytes(),
        _ => {
            // y + p pour un petit y : encodage non canonique s'il décode.
            let mut alias = [0xffu8; 32];
            alias[0] = 0xedu8.wrapping_add(u8::try_from(rng.below(19)).unwrap_or(0));
            alias[31] = if rng.one_in(2) { 0x7f } else { 0xff };
            alias
        }
    }
}

/// Validité selon un prédicat écrit autrement : réencodage identique, et
/// `[8⁻¹]([8]P) = P` (aucune composante de torsion), hors identité.
// Opérations du groupe de la courbe (`+`, `*`) : pas d'entiers qui débordent.
#[allow(clippy::arithmetic_side_effects)]
fn reference_key(bytes: &[u8; 32]) -> bool {
    let Some(point) = CompressedEdwardsY(*bytes).decompress() else {
        return false;
    };
    let inverse_8 = Scalar::from(8u8).invert();
    let torsion_free: EdwardsPoint = point.mul_by_cofactor() * inverse_8;
    point.compress().to_bytes() == *bytes && torsion_free == point && !point.is_identity()
}

fn ed25519_key(rng: &mut Rng) -> Result<Verdict, String> {
    let bytes = key_candidate(rng);
    let expected = reference_key(&bytes);
    match (PublicKey::from_ed25519(&bytes), expected) {
        (Ok(key), true) if key.ed25519() == bytes => Ok(Verdict::Accepted),
        (Err(CryptoError::InvalidKey), false) => Ok(Verdict::Refused("InvalidKey".into())),
        (result, _) => Err(format!(
            "{bytes:02x?} : {result:?}, attendu valide : {expected}"
        )),
    }
}

/// L'empreinte en flux ne dépend pas du découpage.
fn sha256_stream(rng: &mut Rng) -> Result<Verdict, String> {
    let len = rng.index(2048);
    let data = rng.bytes(len);
    let mut stream = digest::Sha256Stream::new();
    for part in split(rng, &data) {
        stream.update(&part);
    }
    if stream.finalize() == digest::sha256(&data) {
        Ok(Verdict::Accepted)
    } else {
        Err(format!("empreinte en flux différente ({len} octets)"))
    }
}

/// AES key wrap (RFC 3394) : `unwrap(wrap(k)) = k` ; une enveloppe mutée,
/// ou ouverte sous une autre clé, est refusée — par sa taille (`Length`)
/// si elle n'est plus un multiple de 8 octets d'au moins 24, sinon par le
/// contrôle d'intégrité (`Authentication`).
fn legacy_keywrap(rng: &mut Rng) -> Result<Verdict, String> {
    let mut kek_bytes = [0u8; 16];
    rng.fill(&mut kek_bytes);
    let kek = Key16::from_bytes(kek_bytes);
    let len = if rng.one_in(8) {
        rng.index(40)
    } else {
        8usize.saturating_mul(rng.index(6).saturating_add(2))
    };
    let key = rng.bytes(len);
    let wrapped = match legacy::aes128_wrap(Protocol::Wpa2, &kek, &key) {
        Ok(w) => w,
        Err(CryptoError::Length) if len < 16 || len % 8 != 0 => {
            return Ok(Verdict::Refused("Length".into()));
        }
        Err(e) => return Err(format!("wrap de {len} octets refusé : {e:?}")),
    };
    let mut hostile = wrapped.clone();
    let mut other = kek_bytes;
    match rng.index(3) {
        0 => {}
        1 => mutate(rng, &mut hostile),
        _ => {
            if let Some(byte) = other.get_mut(rng.index(16)) {
                *byte ^= 1u8.rotate_left(u32::from(rng.byte()));
            }
        }
    }
    let changed = hostile != wrapped || other != kek_bytes;
    let opened = legacy::aes128_unwrap(Protocol::Wpa2, &Key16::from_bytes(other), &hostile);
    match (changed, opened) {
        (false, Ok(plain)) if plain.expose() == key.as_slice() => Ok(Verdict::Accepted),
        (false, other) => Err(format!("enveloppe intacte mal rendue : {other:?}")),
        (true, Ok(_)) => Err("enveloppe ou clé modifiée, et pourtant ouverte".into()),
        (true, Err(e)) => {
            let sized = hostile.len() >= 24 && hostile.len() % 8 == 0;
            let expected = if sized {
                CryptoError::Authentication
            } else {
                CryptoError::Length
            };
            if e == expected {
                Ok(Verdict::Refused(format!("{e:?}")))
            } else {
                Err(format!("refus {e:?}, attendu {expected:?}"))
            }
        }
    }
}

/// Suites d'enregistrement de TLS 1.3.
const SUITES: &[AeadAlgorithm] = &[
    AeadAlgorithm::Aes128Gcm,
    AeadAlgorithm::Aes256Gcm,
    AeadAlgorithm::ChaCha20Poly1305,
];

/// Scelle de un à trois enregistrements à la suite, ouvre les premiers
/// intacts, puis le dernier, après avoir changé (ou non) le chiffré,
/// l'étiquette, les données associées, le numéro, la clé ou l'`iv`.
fn tls_record(rng: &mut Rng) -> Result<Verdict, String> {
    let suite = rng.pick(SUITES, AeadAlgorithm::ChaCha20Poly1305);
    let key = rng.bytes(suite.key_len());
    let iv: [u8; 12] = fixed(&rng.bytes(12));
    let mut sealer = RecordSealer::new(suite, &key, &iv).map_err(|e| format!("{e:?}"))?;
    let count = rng.index(3).saturating_add(1);
    let mut records = Vec::new();
    for _ in 0..count {
        let aad_len = rng.index(16);
        let aad = rng.bytes(aad_len);
        let plain_len = if rng.one_in(8) { 0 } else { rng.index(300) };
        let plain = rng.bytes(plain_len);
        let mut body = plain.clone();
        let nonce = sealer.next_nonce().map_err(|e| format!("{e:?}"))?;
        let tag = sealer
            .seal(nonce, &aad, &mut body)
            .map_err(|e| format!("scellement : {e:?}"))?;
        records.push((aad, plain, body, tag));
    }
    let (mut key2, mut iv2) = (key.clone(), iv);
    let mut last = records.pop().ok_or("aucun enregistrement")?;
    let original = last.clone();
    let mut seq = u64::try_from(records.len()).map_err(|e| e.to_string())?;
    match rng.below(8) {
        0 => mutate(rng, &mut last.2),
        1 => {
            let mut tag = last.3.to_vec();
            mutate(rng, &mut tag);
            last.3 = fixed(&tag);
        }
        2 => mutate(rng, &mut last.0),
        3 => {
            seq = if rng.one_in(2) {
                seq.wrapping_add(1)
            } else {
                seq.wrapping_sub(1)
            }
        }
        4 => mutate(rng, &mut key2),
        5 => {
            if let Some(byte) = iv2.get_mut(rng.index(12)) {
                *byte ^= 1u8.rotate_left(u32::from(rng.byte()));
            }
        }
        _ => {}
    }
    let key2: Vec<u8> = if key2.len() == key.len() {
        key2
    } else {
        key.clone()
    };
    let mut opener = RecordOpener::new(suite, &key2, &iv2).map_err(|e| format!("{e:?}"))?;
    let intact_key = key2 == key && iv2 == iv;
    for (n, (aad, plain, body, tag)) in records.iter().enumerate() {
        let mut buffer = body.clone();
        let opened = opener.open(
            u64::try_from(n).map_err(|e| e.to_string())?,
            aad,
            &mut buffer,
            tag,
        );
        match (opened, intact_key) {
            (Ok(()), true) if buffer == *plain => {}
            (Err(CryptoError::Authentication), false) => {
                return Ok(Verdict::Refused("Authentication".into()));
            }
            (other, _) => return Err(format!("enregistrement {n} : {other:?}")),
        }
    }
    let before = opener.next_seq();
    let (aad, plain, body, tag) = &last;
    let mut buffer = body.clone();
    let unchanged = intact_key && last == original && seq == before;
    let opened = opener.open(seq, aad, &mut buffer, tag);
    match (opened, unchanged) {
        (Ok(()), true) if buffer == *plain && opener.next_seq() == before.wrapping_add(1) => {
            Ok(Verdict::Accepted)
        }
        (Ok(()), _) => Err(format!(
            "enregistrement changé ouvert ou mal rendu ({unchanged})"
        )),
        (Err(e @ (CryptoError::Authentication | CryptoError::Sequence)), false) => {
            if opener.next_seq() != before {
                return Err("l'ouvreur a avancé sur un refus".into());
            }
            if buffer != *body {
                return Err("chiffré touché par un refus".into());
            }
            let expected = if seq == before {
                CryptoError::Authentication
            } else {
                CryptoError::Sequence
            };
            if e == expected {
                Ok(Verdict::Refused(format!("{e:?}")))
            } else {
                Err(format!("refus {e:?}, attendu {expected:?}"))
            }
        }
        (Err(e), _) => Err(format!("refus inattendu : {e:?} (intact : {unchanged})")),
    }
}

/// Schémas ECDSA et RSA de TLS.
const OTHER_SCHEMES: &[SignatureScheme] = &[
    SignatureScheme::EcdsaP256Sha256,
    SignatureScheme::EcdsaP256Sha384,
    SignatureScheme::EcdsaP384Sha256,
    SignatureScheme::EcdsaP384Sha384,
    SignatureScheme::RsaPkcs1Sha256,
    SignatureScheme::RsaPkcs1Sha384,
    SignatureScheme::RsaPkcs1Sha512,
    SignatureScheme::RsaPssSha256,
    SignatureScheme::RsaPssSha384,
    SignatureScheme::RsaPssSha512,
];

/// Ed25519 par `verify_signature` : une signature (du message encadré de
/// `sign`, que TLS verrait tel quel) n'est acceptée qu'intacte. ECDSA et
/// RSA : des octets quelconques, ou une clé de la bonne forme et une
/// signature quelconque, sont refusés sans panique.
fn tls_signature(rng: &mut Rng) -> Result<Verdict, String> {
    if rng.one_in(3) {
        let scheme = rng.pick(OTHER_SCHEMES, SignatureScheme::EcdsaP256Sha256);
        let mut key = match rng.below(3) {
            // Point P-256 valide (la base), à muter.
            0 => {
                let mut k = vec![0x04];
                k.extend_from_slice(&P256_BASE_X);
                k.extend_from_slice(&P256_BASE_Y);
                k
            }
            _ => {
                let len = rng.index(600);
                rng.bytes(len)
            }
        };
        if rng.one_in(2) {
            mutate(rng, &mut key);
        }
        let sig_len = rng.index(600);
        let signature = rng.bytes(sig_len);
        let len = rng.index(64);
        let message = rng.bytes(len);
        return match verify_signature(scheme, &key, &message, &signature) {
            Ok(()) => Err(format!("{scheme:?} : signature quelconque acceptée")),
            Err(e @ (CryptoError::InvalidKey | CryptoError::Signature)) => {
                Ok(Verdict::Refused(format!("{e:?}")))
            }
            Err(e) => Err(format!("{scheme:?} : refus {e:?}")),
        };
    }
    let seed: [u8; 32] = fixed(&rng.bytes(32));
    let signer = SigningKey::from_seed(&Key32::from_bytes(seed));
    let public = signer.public_key().ed25519();
    let len = rng.index(200);
    let message = rng.bytes(len);
    let label = rng.pick(LABELS, b"onyx.fuzz.v1");
    let signed = sign::signed_message(&domain(label)?, &message);
    let signature = *signer.sign(&domain(label)?, &message).ed25519();
    let (mut k2, mut m2, mut s2) = (public.to_vec(), signed.clone(), signature.to_vec());
    match rng.below(4) {
        0 => mutate(rng, &mut s2),
        1 => mutate(rng, &mut m2),
        2 => mutate(rng, &mut k2),
        _ => {}
    }
    let unchanged = k2 == public && m2 == signed && s2 == signature;
    match (
        verify_signature(SignatureScheme::Ed25519, &k2, &m2, &s2),
        unchanged,
    ) {
        (Ok(()), true) => Ok(Verdict::Accepted),
        (Ok(()), false) => Err("signature Ed25519 changée acceptée".into()),
        (Err(e @ (CryptoError::InvalidKey | CryptoError::Signature)), false) => {
            Ok(Verdict::Refused(format!("{e:?}")))
        }
        (Err(e), _) => Err(format!("Ed25519 : refus {e:?} (intacte : {unchanged})")),
    }
}

/// Point de base de P-256 (SEC 2, § 2.4.2), coordonnées publiques.
const P256_BASE_X: [u8; 32] = [
    0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40, 0xf2,
    0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2, 0x96,
];
const P256_BASE_Y: [u8; 32] = [
    0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a, 0x7c, 0x0f, 0x9e, 0x16,
    0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf, 0x51, 0xf5,
];

/// Pour les tests : `TAG_LEN` est celui que les enregistrements portent.
const _: () = assert!(TAG_LEN == 16);

#[cfg(test)]
mod tests {
    use super::*;

    /// Quelques graines par cible : aucune propriété violée.
    #[test]
    fn targets_hold_on_first_seeds() {
        for (name, target) in TARGETS {
            for seed in 0..200u64 {
                if let Err(e) = target(&mut Rng::new(seed)) {
                    panic!("{name}, graine {seed} : {e}");
                }
            }
        }
    }

    /// La cible `ed25519_verify` seule, sur assez de graines pour jouer
    /// chaque déformation : `scripts/mutants.py` lance ce test contre les
    /// trois relâchements de la relecture 2 (clé à torsion admise, petit
    /// ordre seul refusé, `verify` au lieu de `verify_strict`).
    #[test]
    fn ed25519_verify_alone_holds_on_many_seeds() {
        for seed in 0..600u64 {
            if let Err(e) = ed25519_verify(&mut Rng::new(seed)) {
                panic!("graine {seed} : {e}");
            }
        }
    }

    /// De même pour `ed25519_key` seule.
    #[test]
    fn ed25519_key_alone_holds_on_many_seeds() {
        for seed in 0..600u64 {
            if let Err(e) = ed25519_key(&mut Rng::new(seed)) {
                panic!("graine {seed} : {e}");
            }
        }
    }

    /// Chaque cible qui peut refuser atteint ses deux issues : acceptation
    /// et refus (`sha256_stream` n'a rien à refuser).
    #[test]
    fn targets_reach_both_outcomes() {
        for (name, target) in TARGETS.iter().filter(|(name, _)| *name != "sha256_stream") {
            let verdicts: Vec<Verdict> = (0..400u64)
                .filter_map(|seed| target(&mut Rng::new(seed)).ok())
                .collect();
            assert!(
                verdicts.contains(&Verdict::Accepted),
                "{name} : jamais accepté"
            );
            assert!(
                verdicts.iter().any(|v| matches!(v, Verdict::Refused(_))),
                "{name} : jamais refusé"
            );
        }
    }
}
