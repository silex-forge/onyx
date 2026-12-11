//! Cibles du fuzzing. Chacune fabrique une valeur valide, la mute ou la
//! remplace par des octets hostiles, puis vérifie une propriété forte :
//! - un chiffré n'est ouvert que si clé, nonce, données associées et
//!   chiffré sont restés identiques, et il rend alors le clair exact ;
//! - la dérivation d'Onyx égale la crate nue appelée sur la concaténation ;
//! - la validation des paramètres d'Argon2id égale un prédicat écrit
//!   autrement ;
//! - la comparaison à temps constant égale l'égalité ;
//! - aucun cas ne panique.

use hkdf::Hkdf;
use onyx_crypto::{
    CryptoError, Domain, KdfParams, Key32, RandomError, RandomSource, aead, digest, hkdf_sha512,
    kdf::MAX_CONTEXT_PARTS,
};
use sha2::Sha512;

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
];

/// Source d'aléa qui rend exactement ces octets (vecteurs de test).
struct Exact<'a>(&'a [u8]);

impl RandomSource for Exact<'_> {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
        if self.0.len() != out.len() {
            return Err(RandomError);
        }
        out.copy_from_slice(self.0);
        Ok(())
    }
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
    let nonce: [u8; aead::NONCE_LEN] = fixed(&rng.bytes(aead::NONCE_LEN));
    let aad_len = rng.index(64);
    let aad = rng.bytes(aad_len);
    let plain_len = if rng.one_in(8) { 0 } else { rng.index(512) };
    let plain = rng.bytes(plain_len);
    let n = aead::Nonce::random(&mut Exact(&nonce)).map_err(|e| format!("nonce : {e:?}"))?;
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
    match rng.below(6) {
        0 => mutate(rng, &mut s2),
        1 => mutate(rng, &mut n2),
        2 => mutate(rng, &mut a2),
        3 => mutate(rng, &mut k2),
        4 => {}
        _ => {
            let len = rng.index(64);
            s2 = rng.bytes(len);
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

/// La dérivation à morceaux égale la crate nue sur les concaténations.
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
    let ours = hkdf_sha512(&Domain::new(label), &salt, &ikm_refs, &ctx_refs);
    if count > MAX_CONTEXT_PARTS {
        return match ours {
            Err(CryptoError::Length) => Ok(Verdict::Refused("Length".into())),
            other => Err(format!("{count} morceaux de contexte : {:?}", other.err())),
        };
    }
    let mut info = label.to_vec();
    info.extend(context.concat());
    let mut expected = [0u8; 32];
    Hkdf::<Sha512>::new(Some(&salt), &ikm)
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
    262_144,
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

/// `KdfParams::new` accepte exactement les paramètres des bornes d'Onyx.
fn kdf_params(rng: &mut Rng) -> Result<Verdict, String> {
    let (m, t, p) = (kdf_value(rng), kdf_value(rng), kdf_value(rng));
    // Prédicat écrit autrement : par refus, sans `contains`.
    #[allow(clippy::manual_range_contains)]
    let refused = m < 64 * 1024 || m > 1024 * 1024 || t < 3 || t > 64 || p == 0 || p > 16;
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

    /// Chaque cible atteint ses deux issues : acceptation et refus.
    #[test]
    fn targets_reach_both_outcomes() {
        for (name, target) in TARGETS {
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
