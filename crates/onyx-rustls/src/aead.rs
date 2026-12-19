//! Les enregistrements de TLS 1.3 par `tls::record` d'Onyx : le nonce est
//! `iv ⊕ numéro`, calculé par Onyx, et Onyx n'accepte que le numéro
//! attendu (ni retour en arrière, ni saut, ni retour à zéro). Un numéro
//! que `rustls` donnerait hors de cet ordre ferait échouer l'enregistrement
//! au lieu de réemployer un nonce.

use alloc::boxed::Box;

use onyx_crypto::tls::record::{AeadAlgorithm, NONCE_LEN, RecordOpener, RecordSealer, TAG_LEN};
use rustls::crypto::cipher::{
    AeadKey, InboundOpaqueMessage, InboundPlainMessage, Iv, MessageDecrypter, MessageEncrypter,
    OutboundOpaqueMessage, OutboundPlainMessage, PrefixedPayload, Tls13AeadAlgorithm,
    UnsupportedOperationError, make_tls13_aad,
};
use rustls::{ConnectionTrafficSecrets, ContentType, Error, ProtocolVersion};

/// Type de contenu (1 octet) et étiquette ajoutés à chaque enregistrement.
const OVERHEAD: usize = 1 + TAG_LEN;

pub(crate) struct Aead(AeadAlgorithm);

pub(crate) static AES_128_GCM: Aead = Aead(AeadAlgorithm::Aes128Gcm);
pub(crate) static AES_256_GCM: Aead = Aead(AeadAlgorithm::Aes256Gcm);
pub(crate) static CHACHA20_POLY1305: Aead = Aead(AeadAlgorithm::ChaCha20Poly1305);

/// L'`iv` de `rustls` en tableau ; il a toujours `NONCE_LEN` octets.
fn iv_bytes(iv: &Iv) -> Option<[u8; NONCE_LEN]> {
    iv.as_ref().try_into().ok()
}

impl Tls13AeadAlgorithm for Aead {
    fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageEncrypter> {
        let sealer = iv_bytes(&iv).and_then(|iv| RecordSealer::new(self.0, key.as_ref(), &iv).ok());
        Box::new(Encrypter(sealer))
    }

    fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageDecrypter> {
        let opener = iv_bytes(&iv).and_then(|iv| RecordOpener::new(self.0, key.as_ref(), &iv).ok());
        Box::new(Decrypter(opener))
    }

    fn key_len(&self) -> usize {
        self.0.key_len()
    }

    /// Les secrets de trafic ne sortent pas d'Onyx (ni kTLS, ni export).
    fn extract_keys(
        &self,
        _key: AeadKey,
        _iv: Iv,
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        Err(UnsupportedOperationError)
    }
}

/// Scelleur d'Onyx ; absent si la clé était refusée : alors tout
/// chiffrement échoue (échec fermé).
struct Encrypter(Option<RecordSealer>);

impl MessageEncrypter for Encrypter {
    fn encrypt(
        &mut self,
        msg: OutboundPlainMessage<'_>,
        seq: u64,
    ) -> Result<OutboundOpaqueMessage, Error> {
        let sealer = self.0.as_mut().ok_or(Error::EncryptError)?;
        let total_len = msg.payload.len().saturating_add(OVERHEAD);
        let mut payload = PrefixedPayload::with_capacity(total_len);
        payload.extend_from_chunks(&msg.payload);
        payload.extend_from_slice(&msg.typ.to_array());

        let nonce = sealer.nonce_for(seq).map_err(|_| Error::EncryptError)?;
        let tag = sealer
            .seal(nonce, &make_tls13_aad(total_len), payload.as_mut())
            .map_err(|_| Error::EncryptError)?;
        payload.extend_from_slice(&tag);

        Ok(OutboundOpaqueMessage::new(
            ContentType::ApplicationData,
            // RFC 8446, § 5.1 : version d'héritage des enregistrements.
            ProtocolVersion::TLSv1_2,
            payload,
        ))
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        // Rien ne dépasse 2^14 + 256 octets en TLS ; saturer suffit.
        payload_len.saturating_add(OVERHEAD)
    }
}

/// Ouvreur d'Onyx ; absent si la clé était refusée : alors tout
/// déchiffrement échoue.
struct Decrypter(Option<RecordOpener>);

impl MessageDecrypter for Decrypter {
    fn decrypt<'a>(
        &mut self,
        mut msg: InboundOpaqueMessage<'a>,
        seq: u64,
    ) -> Result<InboundPlainMessage<'a>, Error> {
        let opener = self.0.as_mut().ok_or(Error::DecryptError)?;
        let payload = &mut msg.payload;
        let aad = make_tls13_aad(payload.len());
        let body_len = payload
            .len()
            .checked_sub(TAG_LEN)
            .ok_or(Error::DecryptError)?;
        let (body, tag) = payload.split_at_mut(body_len);
        let tag: &[u8; TAG_LEN] = (&*tag).try_into().map_err(|_| Error::DecryptError)?;
        opener
            .open(seq, &aad, body, tag)
            .map_err(|_| Error::DecryptError)?;
        payload.truncate(body_len);
        msg.into_tls13_unpadded_message()
    }
}
