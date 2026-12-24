# Conception d'Onyx

Onyx est la couche cryptographique commune de Silex (décision D29). Ce
document décrit son interface, ce qu'elle garantit, contre quoi, et ce
qu'elle laisse à ses clients. La suite, client par client, est dans la
[feuille de route](feuille-de-route.md).

## 1. Rôle

Un seul endroit où les primitives sont choisies, enveloppées, testées et un
jour auditées, pour tout le système : le coffre Obsidienne (premier client),
les comptes (`accountd`), Géode (signatures et hachage des paquets), Ardoise
(chiffrement par utilisateur), puis TLS et SSH.

Onyx **n'écrit aucune primitive**. Il enveloppe des crates du projet
RustCrypto derrière une interface qui rend les erreurs d'usage connues
impossibles à écrire, ou au moins impossibles à compiler sans le voir.

Onyx ne connaît aucun client : ni hiérarchie de clés, ni étiquette de
domaine d'un client, ni format de fichier. Ces choses vivent chez le client
(par exemple `obsidienne-format` pour le coffre).

## 2. Règles

- **Rust seulement, aucun code C** (D28) : ni crate `-sys`, ni liaison FFI,
  ni `cc`, `cmake`, `bindgen`, `pkg-config` dans l'arbre, dépendances de
  développement et de construction comprises. `check.sh` le vérifie par
  `scripts/aucun-c.py` (`cargo metadata` et `cargo tree`), pour l'hôte et
  pour `x86_64-unknown-none`, sur toute crate de l'arbre, locale ou non ;
  aucune crate ne déclare `links`, et seules `cpufeatures`, `curve25519-dalek`, `proc-macro2`
  et `quote`, à leur version épinglée et relues, ont un script de
  construction (qui n'exécute que `rustc`).
- `#![no_std]` + `alloc` ; `#![forbid(unsafe_code)]`. Seuls des fichiers de
  test lèvent `unsafe`, pour un allocateur de mesure et la lecture de la
  pile morte (`tests/effacement.rs`).
- **Jamais de cryptographie maison** : Onyx compose des primitives
  normalisées, il n'en invente pas.
- Versions figées exactement ; changer une version est une décision écrite
  (nouvelle entrée du journal, vecteurs repassés, état d'audit relu).
- Lints refusés dans la bibliothèque : arithmétique qui déborde, indexation,
  `unwrap`, `expect`, `panic`, conversions qui tronquent.

## 3. Interface (0.3.0)

Chaque famille est une fonctionnalité Cargo, **aucune n'est active par
défaut** (N6) : un client ne compile que ce qu'il emploie.

| Fonctionnalité | Modules | Crates tirées |
|---|---|---|
| (socle, toujours) | `Key32`, `Key16`, `SecretBytes`, `Domain`, `scrub_stack`, `CryptoError` | `zeroize` |
| `hash` | `digest` | `sha2`, `subtle` |
| `kdf` | `kdf` | `hkdf`, `sha2` |
| `password` | `argon` | `argon2` |
| `random` | `rng` (`EntropySource`, `Generator`), `Key32::random`, `SigningKey::random` (avec `sign`) | `chacha20` |
| `aead` | `aead` ; active `random`, seul moyen de faire naître un nonce | `chacha20poly1305` |
| `sign` | `sign` | `ed25519-dalek`, `curve25519-dalek` |
| `legacy` (0.14.0) | `legacy` : SHA-1, HMAC-SHA1, PBKDF2-HMAC-SHA1, AES key wrap, pour les protocoles anciens qui les imposent seulement (N11) | `sha1`, `hmac`, `pbkdf2`, `aes`, `aes-kw` |
| `tls` (0.15.0) | `tls::kx`, `tls::record`, `tls::hash`, `tls::verify` : les primitives de TLS 1.3 (N12) ; active `random` (clé X25519 tirée) et `sign` (Ed25519 strict) | `curve25519-dalek`, `aes-gcm`, `chacha20poly1305`, `sha2`, `hmac`, `hkdf`, `p256`, `p384`, `ecdsa`, `rsa` |

Les variantes de `CryptoError` existent quelles que soient les
fonctionnalités : un `match` d'un client ne dépend pas de ce qu'un autre
client active dans le même arbre (Cargo unifie les fonctionnalités).

| Élément | Rôle |
|---|---|
| `EntropySource`, `RandomError` | source d'entropie fournie par l'appelant (le service `entropy` sur Silex, le système dans les outils de l'hôte) ; `fill` remplit tout ou refuse ; qui l'implémente répond de sa qualité |
| `rng::Generator<S>` | générateur déterministe (N9) : seul chemin d'un tirage ; `new(source)`, `fill(out)` (65 536 octets au plus), ni `Clone` ni `Copy` |
| `Key32` | clé de 32 octets, effacée, ni `Clone` ni `Copy`, `Debug` muet |
| `SecretBytes` | octets secrets de longueur quelconque, effacés sur toute leur capacité |
| `aead::Nonce` | nonce XChaCha20 de 24 octets, tiré d'un `Generator`, ni `Clone` ni `Copy`, octets lisibles avant le chiffrement |
| `aead::seal(key, nonce, aad, plain)` | consomme le nonce ; rend `chiffré ‖ étiquette` |
| `aead::open(key, nonce, aad, sealed)` | vérifie l'étiquette avant de rendre le clair, en `SecretBytes` |
| `Domain` | étiquette de séparation de domaine, non vide, `'static` |
| `hkdf_sha512(domain, salt, ikm, context)` | 32 octets ; IKM = `Σ LE64(\|mᵢ\|) ‖ mᵢ`, `info` = `LE64(\|étiquette\|) ‖ étiquette ‖ LE64(\|sel\|) ‖ sel ‖ Σ LE64(\|cᵢ\|) ‖ cᵢ` (N8, N10) ; sept morceaux d'IKM et sept de contexte au plus ; une IKM sans aucun octet est refusée (`EmptyKeyMaterial`) |
| `KdfParams` | paramètres d'Argon2id, seul type et seul constructeur (`new`), toujours dans les bornes : 64 à 256 Mio, 3 ou 4 passes, 1 à 4 voies, que les paramètres soient choisis ou lus (relectures I-5 et N-4) ; `DEFAULT` = 256 Mio, 3 passes, 4 voies |
| `argon::argon2id(params, phrase, sel)` | 32 octets ; phrase vide refusée ; mémoire de travail allouée par Onyx et effacée avant d'être rendue |
| `digest::sha256`, `digest::Sha256Stream` | empreinte d'un tenant, ou en flux (`update` puis `finalize`), indépendante du découpage |
| `digest::ct_eq` | égalité à temps constant |
| `sign::PublicKey` | clé publique de signature, validée à la construction (`from_ed25519`) : encodage canonique, point d'ordre premier ; moitié post-quantique réservée ; `Copy` |
| `sign::SigningKey` | clé secrète Ed25519 (`from_seed`, `random`), effacée, ni `Clone` ni `Copy`, `Debug` muet |
| `sign::Signature` | moitié Ed25519 de 64 octets ; moitié post-quantique réservée |
| `SigningKey::sign(domain, message)`, `sign::verify(key, domain, message, signature)` | signature déterministe et vérification stricte du message encadré par `sign::signed_message` |
| `legacy::Protocol` | protocole ancien qui impose ces primitives ; une seule variante, `Wpa2` ; chaque fonction de `legacy` l'exige (N11) |
| `legacy::sha1`, `legacy::hmac_sha1` | empreinte et étiquette de 20 octets ; l'étiquette est rendue dans un tableau : si elle sert de clé (PRF de WPA2), à l'appelant de l'effacer |
| `legacy::hmac_sha1_verify(protocole, clé, morceaux, étiquette)` | étiquette entière ou tronquée à gauche (10 à 20 octets), comparée à temps constant ; `Authentication` sinon |
| `legacy::pbkdf2_hmac_sha1(protocole, phrase, sel, tours)` | 32 octets en `Key32` (PSK de WPA2) ; phrase vide (`EmptyPassphrase`) et zéro tour (`KdfParams`) refusés |
| `legacy::aes128_wrap`, `aes256_wrap`, `aes128_unwrap`, `aes256_unwrap` | RFC 3394 sous une `Key16` ou une `Key32` ; clé à envelopper : multiple de 8 octets, au moins 16 ; la clé désenveloppée sort en `SecretBytes` ; contrôle d'intégrité faux : `Authentication` |
| `tls::kx::X25519Secret` | clé X25519 éphémère : `random(&mut Generator)` seulement, sur le tas, effacée, ni `Clone` ni `Copy` ; `public_key()` ; `agree(self, pair)` la consomme et rend une `Key32`, refuse un pair de mauvaise longueur et un secret nul (`InvalidKey`) |
| `tls::record::AeadAlgorithm` | `Aes128Gcm`, `Aes256Gcm`, `ChaCha20Poly1305` ; `key_len()` |
| `tls::record::RecordSealer` | sens émis : clé, `iv`, prochain numéro ; `next_nonce()`, `nonce_for(numéro)` (le numéro attendu seulement), `seal(nonce, aad, en_place)` → étiquette ; ni `Clone` ni `Copy` |
| `tls::record::RecordNonce` | `iv ⊕ numéro` ; naît du scelleur seulement, lié à lui, ni `Clone` ni `Copy`, consommé par `seal` |
| `tls::record::RecordOpener` | sens reçu : `open(numéro, aad, en_place, étiquette)`, le numéro attendu seulement, avance après une étiquette juste seulement ; `Sequence` ou `Authentication` sinon |
| `tls::hash::{hash, Transcript, Digest}` | SHA-256 et SHA-384 d'un tenant ou en flux, instantanés (`current`) ; `Digest` de 32 ou 48 octets, publique, comparable |
| `tls::hash::HmacKey` | clé de HMAC (tas, effacée) ; `sign(morceaux)` → `MacTag`, `verify(morceaux, étiquette)` entière, à temps constant |
| `tls::hash::MacTag` (0.18.0) | étiquette HMAC de 32 ou 48 octets : ni `PartialEq`, ni `Clone`, ni `Copy`, `Debug` muet ; `as_bytes()` pour l'émettre, `HmacKey::verify` pour la comparer |
| `tls::hash::Prk` | HKDF de RFC 5869 : `extract` (IKM vide refusée), `extract_from_zero_ikm` (le zéro du calendrier de TLS, nommé), `from_okm`, `expand(info, sortie)` (remise à zéro sur refus), `expand_to_secret`, `hmac` |
| `tls::verify::verify_signature(schéma, clé, message, signature)` | vérification seulement : ECDSA P-256/P-384 (point SEC1 non compressé seulement depuis 0.18.0, DER strict, `s` haut accepté), Ed25519 strict, RSA PKCS#1 v1.5 et PSS (`RSAPublicKey` DER, 2 048 à 8 192 bits, exposant impair ≥ 3) ; `InvalidKey` ou `Signature` |
| `aead::seal_detached`, `aead::open_detached` (0.17.0) | sur place, sans allouer : le tampon de l'appelant devient le chiffré, l'étiquette est rendue à part ; un refus d'ouverture remet le tampon à zéro |
| `scrub_stack`, `SCRUB_BYTES` | réécrit 48 Kio de pile morte (par mots de 64 bits depuis 0.17.0), après chaque opération qui touche un secret |
| `CryptoError` | refus sans donnée : la nature, jamais le détail |

Treize primitives nues (`*_for_vectors`) rejouent les vecteurs publics
(ChaCha20-Poly1305 à nonce de 12 octets, XChaCha20-Poly1305 à nonce choisi,
générateur à numéro choisi, HKDF-SHA-256, HKDF-SHA-512 brute, Argon2id
complet, Ed25519 sans domaine en signature et en vérification, depuis
0.14.0 PBKDF2-HMAC-SHA1 de longueur quelconque et sans refus, et depuis
0.15.0 le scellement et l'ouverture d'un enregistrement à nonce choisi, la
clé X25519 posée et HKDF de TLS de longueur quelconque).
Depuis 0.4.0 (relecture I-4), elles sont **privées et n'existent qu'en
construction de test** (`#[cfg(test)]`, module `src/vecteurs/`) : un client
ne peut ni choisir un nonce, ni signer hors domaine, ni descendre sous les
planchers d'Argon2id, ni poser un nonce d'enregistrement ou une clé X25519,
ce que treize tests `compile_fail` de `lib.rs` prouvent.
Toutes rendent une erreur plutôt qu'une sortie mise à zéro (M-2).
`Domain::new` prend un littéral dont la longueur est dans le type et refuse
l'étiquette vide **à la compilation** ; `Domain::try_new` prend une tranche
et rend une erreur ; aucun des deux ne panique à l'exécution (M-1, N-11).
Une étiquette est fixe, et ce qui varie va dans le contexte, encadré
(S-5).
Elles disparaîtront quand de vrais usages, TLS en tête, les remplaceront.

## 4. Invariants garantis par construction

| # | Invariant | Comment | Preuve |
|---|---|---|---|
| I1 | Un nonce aléatoire ne sert qu'une fois | `Nonce` sans `Clone` ni `Copy`, consommé par `seal` | test de documentation `compile_fail` (E0382) dans `aead` |
| I2 | Un nonce ne naît que d'un tirage du générateur | seul constructeur : `Nonce::random(&mut Generator)` | interface ; aucun constructeur depuis des octets ; `compile_fail` de `seal_for_vectors` |
| I3 | Toute dérivation a un domaine | `hkdf_sha512` exige un `Domain`, non vide | `empty_domain_is_refused` ; dans une constante, une étiquette vide ne compile pas |
| I4 | Deux appels qui diffèrent par le domaine, le sel, un morceau de contexte ou d'IKM, ou le découpage, donnent deux entrées HKDF différentes | chaque morceau précédé de sa longueur (N8), sel répété dans `info` (N10) | `regression_i2_*`, `regression_n1_two_salts_two_keys`, `hkdf_sha512_is_framed_hkdf`, `domain_and_context_are_framed_apart`, `croisement`, cible `hkdf_parts` (référence encadrée écrite autrement) |
| I5 | Sans entropie, pas de valeur | chaque tirage redemande une graine à la source et propage son refus ; aucun repli (5.6) | `no_source_no_generator`, `every_draw_asks_the_source_and_refuses_without_it`, `nonce_refused_without_entropy` |
| I5 bis | Deux tirages d'un même processus ne sont jamais identiques, même si la source se répète ; aucune sortie n'est la réponse de la source | `rng::Generator` (N9) : état qui avance à chaque sortie, numéro unique par générateur | `tests/alea.rs` (`regression_na_*`, `two_generators_fed_the_same_answers_differ_within_a_process`), vecteur calculé par OpenSSL (`construction_like_openssl`), mutants `N-A` de `scripts/mutants.py` |
| I6 | Une clé ne se copie pas et ne s'imprime pas | ni `Clone`, ni `Copy`, `Debug` réduit à la forme | `compile_fail` (E0599) dans `secret`, `debug_shows_only_the_shape` |
| I7 | Une clé libérée est effacée, sur toute sa capacité | `Drop` par `zeroize` ; `Key32` et `SigningKey` sur le tas dès leur création | `secret_efface_a_la_liberation`, `secret_efface_sur_toute_sa_capacite` (allocateur qui lit les blocs libérés), `argon_memoire` |
| I8 | La pile morte ne garde aucun secret d'une opération d'Onyx, en profil de test comme optimisé, sur la machine de mesure | tout ce qui touche un secret dans le cadre à part de `secret::scrubbed`, puis `scrub_stack` sur 48 Kio ; secrets rangés sur le tas | `effacement::pile::*` et `scrub_zone_is_twice_the_deepest_bare_crate` dans les deux profils (`check.sh`), `scripts/mutants.py` | `pile_morte_apres_hkdf` (témoin : la crate nue en laisse) |
| I9 | Un chiffré modifié n'est jamais ouvert | étiquette vérifiée avant de rendre le clair | `xchacha_refuses_any_changed_byte`, cible `aead_open` |
| I10 | Argon2id ne tourne jamais sous ses planchers | `KdfParams` validé à la construction | `kdf_params_bounds`, cible `kdf_params` |
| I11 | Comparaison de secrets à temps constant | `subtle` | `ct_eq_is_equality`, cible `ct_eq` |
| I12 | Une clé publique acceptée est canonique et d'ordre premier | `decompress_rfc8032`, refus du petit ordre et de la torsion | `small_order_keys_are_refused`, `mixed_order_keys_are_refused`, `non_canonical_key_encodings_are_refused`, cible `ed25519_key` (prédicat écrit autrement) |
| I13 | Une signature est non malléable | `verify_strict` : `S < ℓ`, `R` canonique et d'ordre non petit | `non_canonical_s_is_refused`, `any_flipped_bit_is_refused`, `regression_n9_identity_r_made_by_the_key_holder_is_refused` (signature à `R` neutre que `verify` accepte), cible de fuzzing `ed25519_verify` |
| I14 | Une signature ne vaut que pour son domaine et son message | message encadré : `"onyx.sign.v1\0"` ‖ longueur de l'étiquette ‖ étiquette ‖ message ; aucune signature nue offerte | `domain_separated_sign_and_verify`, `domain_and_message_cannot_be_shifted`, cible `ed25519_verify` |
| I15 | Toutes les moitiés d'une signature sont exigées | moitié post-quantique de type vide : toujours absente, et tout futur algorithme devra être traité partout | `match` exhaustif dans `verify_raw` ; `signing_is_deterministic_and_keys_round_trip` |
| I16 | La clé secrète de signature est effacée | `zeroize` d'`ed25519-dalek`, `scrub_stack` après chaque usage | `cle_de_signature_effacee_a_la_liberation` |
| I17 | Un nonce d'enregistrement TLS ne sert qu'une fois sous sa clé (0.15.0) | `iv ⊕ numéro` ; `RecordNonce` ne naît que de son `RecordSealer`, au numéro qui suit, sans retour en arrière ni retour à zéro ; consommé par `seal`, refusé par un autre scelleur | `compile_fail` (E0382, E0599) dans `tls::record`, `sequence_misuse_refused`, `sequence_never_wraps`, `rfc8448_client_finished_record`, mutants `tls` |
| I18 | Un enregistrement n'est ouvert qu'à son numéro, et un refus ne fait pas avancer | `RecordOpener::open` : numéro attendu, avance après l'étiquette | `sequence_misuse_refused`, Wycheproof AES-GCM et ChaCha20-Poly1305 (chiffré intact sur refus) |
| I19 | La clé X25519 ne sert qu'à un accord, et un pair ne peut pas imposer le secret (0.15.0) | `agree(self)` ; secret nul refusé | `compile_fail` (E0382) dans `tls::kx`, `x25519_low_order_points_refused`, Wycheproof X25519 (les 31 secrets nuls refusés, et eux seuls) |
| I20 | Une clé RSA trop courte ou d'exposant pair n'est jamais employée (0.15.0) | `rsa_key` : 2 048 à 8 192 bits, avant toute vérification ; exposant impair ≥ 3 contrôlé par `rsa` à la lecture (le test le garde) | `rsa_key_policy`, mutants `tls` |

## 5. Modèle de menace d'une bibliothèque cryptographique

L'adversaire d'Onyx n'est pas seulement celui du client : c'est aussi
**l'appelant qui se trompe**. Chaque menace a sa défense, et sa limite.

### 5.1 Mauvais usage par l'appelant

*Menace* : clé passée là où l'on attend un nonce, clair confondu avec un
chiffré, paramètres faibles, oubli de vérifier un résultat.
*Défense* : des types distincts (`Key32`, `Nonce`, `Domain`, `KdfParams`)
plutôt que des tableaux d'octets ; `#[must_use]` ; tout refus est une
`Result` que l'on ne peut pas ignorer sans le voir.
*Limite* : `Key32::from_bytes` et `SecretBytes::copy_of` acceptent tout
octet ; la provenance d'une clé reste à l'appelant. Une même `Key32` sert de
clé d'AEAD, de graine Ed25519 et de sortie de dérivation (relecture M-4) :
le type ne distingue pas les usages, la séparation de domaine à la
dérivation les distingue.

### 5.2 Réutilisation de nonce

*Menace* : avec ChaCha20-Poly1305, deux messages sous la même clé et le même
nonce révèlent le XOR des clairs et la clé de Poly1305, donc permettent de
forger. C'est la faute la plus grave d'un AEAD.
*Défense* : I1, I2 et I5 bis. Le nonce de 192 bits sort du générateur
d'Onyx : une collision est négligeable même après 2^64 messages si la
source d'entropie est bonne, et deux nonces d'un même processus diffèrent
même si elle ne l'est pas (N9).
*Limite* : un client qui doit dériver ses nonces (Ardoise, réécriture en
place) sort de ce cadre ; la [feuille de route](feuille-de-route.md#3-ardoise--chiffrement-par-étendue)
en discute, avec un type distinct pour que le cas aléatoire reste sûr.

### 5.3 Confusion de clés

*Menace* : une même clé employée pour deux usages (chiffrer et dériver,
deux formats), ou deux usages qui obtiennent la même clé dérivée.
*Défense* : I3 et I4 ; les clients dérivent chaque clé d'usage sous son
propre domaine (`projet.usage.v1`).
*Limite* : rien n'empêche un client d'employer une `Key32` pour deux
algorithmes ; la règle est écrite, pas typée (piste : une clé typée par
usage, à décider avec Ardoise). `SigningKey::from_seed` prend une `Key32` :
la graine d'une clé de signature doit être dérivée sous son propre domaine,
ou tirée de l'aléa.

### 5.3 bis Signatures

*Menace* : clé publique piégée (point de petit ordre : une signature
« universelle » `R` = point de petit ordre, `S` = 0, passe une vérification
laxiste pour tout message), clé à composante de torsion (deux vérificateurs
qui ne s'accordent pas), signature malléable (`S + ℓ`), encodages non
canoniques, signature d'un usage rejouée dans un autre, signature partielle
d'un schéma hybride.
*Défense* : I12 à I15. Le choix est le plus strict des choix courants :
plus strict que ZIP-215 (qui accepte les encodages non canoniques et la
torsion, pour l'accord entre vérificateurs par lot) et que la RFC 8032 seule
(qui accepte une clé à torsion). Une clé honnête, `[s]B`, passe toujours.
*Limite* : une signature Ed25519 seule n'est pas post-quantique ; la place de
la seconde moitié est réservée, vide tant qu'aucune implantation Rust de
SLH-DSA n'a d'audit publié. Pas de vérification par lot.

### 5.4 Données hostiles

*Menace* : chiffré tronqué, étiquette fausse, nonce ou données associées
modifiés, longueurs extrêmes, paramètres lus d'un fichier hostile.
*Défense* : aucun chemin ne panique (lints) ; `open` refuse un chiffré plus
court que l'étiquette ; Argon2id ne tourne que sur des `KdfParams`, type à
champs privés et à constructeur unique, plafonné à 256 Mio, 4 passes et
4 voies : des paramètres ruineux ne peuvent pas être construits, par aucun
chemin (relectures I-5 et N-4 ; jusqu'à 0.8.0 le plafond était un second
constructeur, facultatif) ; fuzzing à propriétés fortes (`aead_open` : un
chiffré n'est ouvert que si les quatre entrées sont intactes).
*Limite* : un en-tête hostile peut encore coûter le plafond par essai
d'ouverture, 256 Mio et quatre passes, soit 2,13 s mesurées sur la machine
de développement (README) ; un client qui veut moins compare lui-même les
paramètres lus aux siens avant d'appeler `KdfParams::new`.

### 5.5 Effacement

*Menace* : une clé lue après sa libération (bloc rendu à l'allocateur, pile
morte, vidage mémoire).
*Défense* : I7 et I8, depuis 0.7.0 (relectures I-3, M-5, M-8, M-9) :

- **Secrets sur le tas dès leur création** : `Key32` est une `Box<[u8; 32]>`
  et `SigningKey` une `Box` de la clé d'`ed25519-dalek` ; un déplacement ne
  copie qu'un pointeur. En 0.6.0, rendre une `Key32` par valeur laissait une
  copie de la clé dans le cadre d'Onyx ou de l'appelant immédiat, hors de
  portée du balayage (une en profil optimisé après `hkdf_sha512`,
  `argon2id`, `SigningKey::random` ; une en profil de test après `seal`).
- **Un cadre pour le secret, un balayage après** : chaque opération publique
  (`hkdf_sha512`, `seal`, `open`, `seal_detached`, `open_detached`, `argon2id`, `Generator::new`,
  `Generator::fill`, `SigningKey::from_seed`, `sign`) passe par un seul
  mécanisme, `secret::scrubbed` (0.12.0) : le travail dans un cadre à part
  (`#[inline(never)]`, écrit une fois et non plus dans chaque module), puis
  `scrub_stack`, qui réécrit `SCRUB_BYTES` = 48 Kio sous son appelant, donc
  ce cadre et tous ceux qu'il a appelés. La relecture 2 avait trouvé que le
  retrait de l'`inline(never)` d'`aead.rs`, `argon.rs` et `rng.rs`
  survivait : il n'y en a plus qu'un, et son retrait comme son remplacement
  par `inline(always)` sont des mutants tués. `seal` efface en outre le
  clair copié si le chiffrement échoue : ce chemin, qui demande un clair de
  plus de 256 Gio, ne se joue pas de bout en bout ; il est isolé dans
  `aead::finish` et prouvé par un test unitaire
  (`failed_seal_erases_the_copied_plaintext`, relecture N-10).
- **Taille de la zone** : jusqu'à 0.11.0 la zone faisait 16 Kio, fixée à
  l'essai (4 Kio échouaient, 8 Kio passaient). La profondeur de pile écrite
  par chaque crate nue est maintenant mesurée, dans les deux profils, par
  `scrub_zone_is_twice_the_deepest_bare_crate` : 20 160 octets pour
  `chacha20poly1305`, 11 848 pour `argon2`, 7 624 pour `hkdf`, 3 400 pour
  `ed25519-dalek` en profil de test ; 3 896, 11 864, 2 856 et 2 768 en
  profil optimisé (rustc 1.96.0, x86_64). 16 Kio étaient donc **moins** que
  ce que `chacha20poly1305` écrit en profil de test ; aucun secret n'avait
  été trouvé plus bas, rien ne le garantissait. Le test exige que la zone
  fasse au moins le double de la plus grande profondeur. *Coût* : 48 Kio de
  pile par opération, en plus de la primitive ; à compter par les clients à
  petite pile (Galet, services de Basalte). *Limite* : une autre chaîne, une
  autre cible ou une source d'entropie plus gourmande que la zone ne sont
  pas couvertes ; le test le dira pour les deux premières.
- **Mesure** : `tests/effacement.rs` lit 64 Kio de pile morte après chaque
  opération seule (une opération suivante balaierait les restes de la
  précédente) et y cherche 16 octets de chaque secret : sortie, IKM et PRK
  de HKDF ; clé et clair de l'AEAD ; sortie et phrase d'Argon2id ; graines
  du générateur (que la source de test laisse exprès dans sa propre pile,
  relecture N-5) et clé tirée ; graine, préfixe, scalaire et nonce `r` de la
  signature. Zéro copie dans
  les deux profils. Témoins : la crate `hkdf` nue laisse 5 copies de sa
  sortie (4 en optimisé ; RustCrypto/KDFs#215, [S3]), `ed25519-dalek` nue
  laisse 2 copies du nonce `r`, `chacha20poly1305` nue laisse la clé et le
  clair en profil de test (rien en optimisé).
- **Mutants** : `scripts/mutants.py`, dans `check.sh`, mute le mécanisme
  (balayage retiré, cadre fondu dans l'appelant, `inline(never)` retiré,
  zone ramenée à 16 puis à 32 Kio), retire chaque appel au mécanisme et les
  effacements de sa liste (la liste est dans le script, elle n'est pas
  « tous ») : tous sont tués dans un profil au moins, sauf un, équivalent. L'effacement du PRK (mutant M22 du
  relecteur) est masqué par le balayage de `hkdf_sha512` (mesuré : sans les
  deux, 2 à 3 copies du PRK ; sans l'effacement seul, aucune). Le balayage
  du tirage, dit équivalent en 0.7.0, ne l'était pas (relecture N-5) : une
  source qui fabrique ses octets dans sa propre pile y laisse sa réponse,
  et seul ce balayage l'efface ; `generator_leaves_neither_seed_nor_key`
  le mesure.

La mémoire de travail d'Argon2id (jusqu'à 256 Mio) est allouée par Onyx
(`Vec<Block>`), passée à `argon2` par `hash_password_into_with_memory` et
remise à zéro par `zeroize` avant d'être rendue, y compris sur erreur ;
`argon2` 0.6.0 la rendait telle quelle, et son dernier bloc suffisait à
recalculer la clé (relecture I-1, preuve reprise dans
`tests/argon_memoire.rs`, hors Miri : allocateur espion du système réel, qui
juge **chaque** grande zone rendue et non la dernière seulement, relecture
N-8).
*Limite* : la mesure vaut pour une machine (x86_64), une chaîne et des
options ; registres, zones de sauvegarde du processeur, pages déjà copiées
par le système, vidages sur panne : c'est au système (Basalte, services marqués secrets) de les tenir.
Sous Miri, la zone balayée n'est que de 256 octets (même code, pile
interprétée).

### 5.6 Aléa défaillant

*Menace* : une source sans entropie qui rend des zéros ou rien, qui ne
remplit qu'une partie du tampon et dit `Ok`, qui rend une constante, le
même tampon à chaque appel ou deux réponses en alternance ; une source
prévisible d'apparence aléatoire ; un générateur dupliqué (état cloné,
`fork`, instantané de machine virtuelle restauré).
*Ce qu'aucune défense locale ne peut faire* : reconnaître une mauvaise
source. Les tests de santé de 0.6.0 le laissaient croire ; la seconde
relecture (N-A) a montré six sources faibles acceptées et **rendues telles
quelles** comme clés et comme nonces, dont une qui donnait deux fois de
suite la même clé et le même nonce. La qualité de l'entropie est la
responsabilité de la source, sur Silex le service `entropy` ; le trait
`EntropySource` le dit.
*Défense* (N9, depuis 0.8.0) : Onyx ne tire jamais d'entropie lui-même (pas
de `getrandom`), et **aucun tirage ne rend la réponse de la source** : tout
passe par `rng::Generator`.

- *Sans source, refus* (I5) : chaque tirage redemande 32 octets à la source
  et propage son refus ; l'état du générateur ne sert jamais de repli.
- *Jamais deux fois la même sortie dans un processus* (I5 bis) : l'état
  avance à chaque sortie et chaque générateur a son numéro, tiré d'un
  compteur atomique du processus.
- *Contrôles de santé*, garde minimale à la manière de SP 800-90B (§4.4),
  sur chaque graine lue dans un tampon mis à zéro : six octets consécutifs
  égaux (répétition, `C = 1 + ⌈40/8⌉`), une même valeur dix fois ou plus
  parmi les trente-deux (proportion, fenêtre réduite à la graine), graine
  égale à la précédente acceptée (continuité). Refus à tort d'une source
  parfaite : moins de 2⁻³⁴ par graine. Sur refus, la sortie est remise à
  zéro et l'état ne change pas.

*Limite* : les contrôles ne voient qu'une panne franche. Un compteur, un
motif de cinq octets répété, cinq octets oubliés, une alternance de deux
réponses, un générateur ordinaire les passent
(`what_the_health_checks_let_through`). Les sorties sont alors toutes
différentes mais **prévisibles** pour qui connaît les réponses de la source
et le numéro du générateur. Deux processus clonés dont la source rejoue
rendent la même suite (`same_number_and_seeds_same_output…`). *Coût* : 32
octets demandés à la source et trois blocs de ChaCha20 par tirage ; un
tirage est borné à 65 536 octets.

### 5.7 Temps et canaux auxiliaires

*Menace* : comparaison d'étiquettes ou de secrets dont la durée trahit le
contenu ; accès mémoire dépendant des secrets.
*Défense* : comparaisons par `subtle` ; ChaCha20, Poly1305, SHA-2 et
BLAKE2 sont sans table indexée par secret. Une étiquette HMAC de TLS
(`tls::hash::MacTag`, 0.18.0) n'offre pas `==` : seule `HmacKey::verify`
la compare. Exception lue et acceptée : le contrôle d'intégrité d'`aes-kw`
0.3.1 (`kw.rs`, `unwrap_key_trusted`) n'emploie pas `subtle` ; il compare
les huit octets d'un seul tenant, comme deux entiers de 64 bits
(`calc_iv == expected_iv`), donc sans s'arrêter au premier octet
différent, et le code produit pour l'hôte (rustc 1.96.0, profil optimisé)
a été désassemblé : une seule comparaison d'un mot avec
`0xA6A6A6A6A6A6A6A6`. Seul le résultat (accepté ou refusé) se voit.
*Limite* : **aucune mesure** de temps constant n'est faite (relecture
S-4) : les moteurs portables imposés sur la cible nue ont été **lus**, pas
mesurés ni désassemblés — `poly1305` (`soft.rs`) réduit par masques,
`chacha20` portable n'est qu'additions, rotations et ou exclusifs,
`curve25519-dalek` `serial` est le moteur 64 bits de référence ; un masque
peut redevenir branche à la compilation, et seul l'examen du code machine
ou une mesure le dirait. Le mutant qui remplace `ct_eq` par `==` (M29) est
indécelable par un test fonctionnel pour la même raison. Consommation,
rayonnement et fautes provoquées sont hors du modèle.

### 5.8 Chaîne d'approvisionnement

*Menace* : une version piégée, une crate qui tire du C, une mise à jour
silencieuse.
*Défense* : versions `=X.Y.Z`, `Cargo.lock` versionné, `--locked` partout,
contrôle « aucun C », vecteurs indépendants à chaque changement de version.
*Limite* : aucun audit ; la confiance va aux mainteneurs de RustCrypto.

## 6. Clients et révisions

Un client prend Onyx par révision git exacte, notée dans un fichier de
révision (`onyx.rev`) que sa porte de qualité recoupe avec `Cargo.toml` et
`Cargo.lock`. Une version d'Onyx qui change l'interface est une version
mineure ; chaque client passe à la sienne quand il le décide.

## 7. Cible sans `std` : le plantage de rustc 1.96.0

Sur `x86_64-unknown-none` (sans virgule flottante matérielle) et sur
`x86_64-unknown-uefi` (vérifié en 0.7.1, relecture S-3 : même SIGILL sur
`poly1305`, en profil de test comme optimisé), rustc 1.96.0 plante, SIGILL dans LLVM, en compilant le moteur AVX2 de `poly1305` (constaté
le 2026-12-11 en construisant Obsidienne) et le dorsal vectoriel de
`curve25519-dalek` (constaté le même jour par Géode). Contournement : les
moteurs portables, par `--cfg poly1305_backend="soft"`,
`--cfg chacha20_backend="soft"` et `--cfg curve25519_dalek_backend="serial"`.
L'hôte garde les moteurs SIMD, choisis à l'exécution.

Ces options vivent dans `.cargo/config.toml`, que Cargo **ne transmet pas**
aux clients. D'où la garde de `lib.rs`, **par famille** depuis 0.3.0, et pour
toute cible x86_64 sans SSE2 depuis 0.7.1 (`not(target_feature = "sse2")`,
ce qui couvre les deux cibles) : sur ces cibles, `aead` sans `poly1305_backend="soft"` et
`chacha20_backend="soft"`, ou `sign` sans `curve25519_dalek_backend="serial"`,
arrêtent `onyx-crypto` par `compile_error!` avec la marche à suivre ;
`random` exige `chacha20_backend="soft"` depuis 0.8.0 (son générateur
emploie ChaCha20, et un moteur vectoriel choisi à l'exécution n'a rien à
faire sur une cible qui ne sauve pas ces registres) ; les autres familles
n'exigent rien ; `legacy` exige les moteurs logiciels d'`aes` et de `sha1`
(0.14.0), et `tls` ceux d'`aes`, de `polyval` (GHASH ; multiplication
« ctmul » à temps constant, sans table), de `poly1305` et de `chacha20`
(0.15.0), `curve25519-dalek` étant déjà exigé par `sign`, que `tls`
active. *Limite* : `sha2` choisit lui aussi à l'exécution les instructions
SHA du processeur ; aucune famille n'exige encore `sha2_backend="soft"`
(écart antérieur à 0.15.0, à corriger). Remarque de Tourmaline : cette
option est nécessaire sur la cible nue, et elle supprime la détection de
SHA-NI à l'exécution (SHA-2 en logiciel seulement, plus lent, partout où
elle est posée). `check.sh` vérifie chaque face : `random`, `aead` et `sign`
refusées sans leurs options (et avec les seules options d'une autre), par
`cargo check`, qui n'appelle pas LLVM et ne déclenche donc pas le
plantage ; `random`, `aead` et `sign` construites (`cargo build`, par LLVM)
avec leurs seules options ; `hash`, `kdf` et `password` construites sans
aucune option, sur les deux cibles. Coût : AEAD, tirages et Ed25519 plus
lents sur ces cibles. Silex aura
le même besoin tant que le défaut existe ; à revoir à chaque changement de
chaîne.

## 8. Vecteurs et leur provenance

| Fichier ou test | Contenu | Provenance |
|---|---|---|
| `tests/vecteurs.rs` | ChaCha20-Poly1305, XChaCha20-Poly1305, HKDF-SHA-256, Argon2id, SHA-256 d'un tenant et en flux (dont le million de « a ») | publications : RFC 8439 §2.8.2, draft-irtf-cfrg-xchacha-03 §A.3.1, RFC 5869 annexe A, RFC 9106 §5.3, FIPS 180-4 (exemples du NIST) |
| `tests/signature.rs` | Ed25519 : TEST 1 à 3 ; cas limites (huit points de petit ordre, clé à torsion, encodages `y + p`, point hors courbe, `S + ℓ`, chaque bit retourné) | RFC 8032 §7.1 ; cas limites construits dans le test à partir des constantes publiques de `curve25519-dalek` (`EIGHT_TORSION`) et de `p` et `ℓ`, d'après Chalkias, Garillot et Nikolaenko, *Taming the many EdDSAs* (2020) |
| `tests/vecteurs/hkdf.txt` | 12 cas HKDF-SHA-512 encadrés (N8, N10), L = 32 : plusieurs morceaux d'IKM et de contexte, sel vide, sel suivi d'un octet nul, seize octets nuls, sel de 200 octets et son SHA-512, IKM d'un octet, frontière déplacée, sept et sept | réengendré le 2026-12-12 pour 0.11.0, hors du dépôt, l'encadrement écrit en Python indépendamment du code Rust, HKDF par OpenSSL, au moyen de Python 3.14.10 et `cryptography` 50.0.2 (OpenSSL 4.1.0 du 23 octobre 2026) |
| `tests/vecteurs/argon2id.txt` | 4 cas Argon2id v0x13, L = 32, 64 et 256 Mio | engendré une fois hors du dépôt par la référence C d'Argon2 (paquet Arch `argon2` 20190702-7), recoupée par OpenSSL (mêmes versions que ci-dessus) |
| `tests/vecteurs/wycheproof/ed25519_test.json` | 210 vecteurs Ed25519 de vérification (111 clés) | Wycheproof (C2SP), révision `c0cfeee0654850a5f407628a00381e6e685227cd` du 2026-11-29, `testvectors_v1/`, Apache-2.0, copié tel quel |
| `tests/vecteurs/wycheproof/xchacha20_poly1305_test.json` | 315 vecteurs XChaCha20-Poly1305 | idem |
| `tests/vecteurs/wycheproof/hkdf_sha256_test.json`, `hkdf_sha512_test.json` | 86 et 83 vecteurs HKDF | idem |
| `tests/ancien.rs` (0.14.0) | SHA-1 (dont le million de « a »), HMAC-SHA1, PBKDF2-HMAC-SHA1, AES-128 et AES-256 key wrap ; refus (étiquette tronquée, chaque bit, tailles) | FIPS 180-4, RFC 2202 (cas 1, 2, 3, 6, 7), RFC 6070, IEEE 802.11-2020 annexe J.4.2 (deux PSK, recoupées par OpenSSL), RFC 3394 § 4.1 et § 4.6 |
| `tests/vecteurs/wycheproof/hmac_sha1_test.json`, `pbkdf2_hmacsha1_test.json`, `aes_wrap_test.json` (0.14.0) | 170, 64 et 165 vecteurs | Wycheproof, même révision |
| `tests/tls.rs` (0.15.0) | SHA-256 et SHA-384, transcription, HMAC, calendrier de clés de TLS 1.3 (secret de départ, `derived`, secrets de poignée de main, clés et `iv` des deux sens, clé de `Finished`, secret maître), enregistrement `Finished` du client scellé et ouvert au bit près, refus (numéros, longueurs, étiquettes, clés RSA, Ed25519) | FIPS 180-4, RFC 4231 (cas 2), RFC 8448 § 3, RFC 8032 § 7.1 (TEST 2) |
| `src/vecteurs/rfc.rs`, module `tls` (0.15.0) | X25519 : deux multiplications, Alice et Bob, ECDHE des deux côtés de RFC 8448 | RFC 7748 § 5.2 et § 6.1, RFC 8448 § 3 |
| `tests/vecteurs/wycheproof/` : `aes_gcm`, `chacha20_poly1305`, `x25519`, `hmac_sha256`, `hmac_sha384`, `hkdf_sha384`, `ecdsa_secp256r1_sha256`, `ecdsa_secp384r1_sha384`, `ecdsa_secp384r1_sha256`, `rsa_signature_2048_sha256`, `_2048_sha384`, `_2048_sha512`, `_3072_sha384`, `_4096_sha512`, `rsa_pss_2048_sha256_mgf1_32`, `rsa_pss_2048_sha384_mgf1_48`, `rsa_pss_4096_sha512_mgf1_64` (0.15.0) | 4 772 vecteurs | Wycheproof, même révision |

Le générateur appelle OpenSSL et la référence C : il n'est pas versé au
dépôt (D28). Ses sorties le sont, avec les outils et leurs versions en tête
de chaque fichier ; un test vérifie que cette tête est présente. Toutes ces valeurs sont des **vecteurs de test**.

**Wycheproof** (`src/vecteurs/wycheproof.rs`, construction de test de la
crate depuis 0.4.0 ; `tests/wycheproof.rs` en 0.3.0). Les fichiers JSON sont
copiés sans changement, avec la licence du projet
(`tests/vecteurs/wycheproof/LICENSE`) et leur révision dans NOTICE ; un
lecteur JSON de test d'une centaine de lignes les lit (plutôt que six crates
de plus dans l'arbre des tests). Chaque vecteur est jugé, aucun n'est sauté
en silence, et le nombre lu égale le nombre annoncé par le fichier :

| Fichier | Accepté | Refusé | Inexprimable (refusé par le type) |
|---|---|---|---|
| Ed25519 | 117 (tous les valides) | 81 : 64 invalides moins 12 inexprimables, plus les 29 « acceptables » | 12 : signatures de 63 octets ou moins, ou suivies d'octets de trop (`TruncatedSignature`, `SignatureWithGarbage`, `CompressedSignature`) ; `Signature` ne porte que 64 octets |
| XChaCha20-Poly1305 | 246 (tous les valides) : `open` rend le clair, `seal` sous le même nonce rend le même chiffré | 60 (étiquette ou chiffré modifiés) : `Authentication` | 9 : nonces de 0 à 32 octets autres que 24 (`InvalidNonceSize`) ; `open` ne prend que `[u8; 24]` |
| HKDF-SHA-256 (par la même crate) | 83 | 3 (sortie au-delà de 255 blocs) : `Length` | 0 |
| HKDF-SHA-512 brute (extraction et expansion de `hkdf_sha512`, sans son encadrement) | 80 | 3 : `Length` | 0 |
| HMAC-SHA1 (étiquettes de 10 et 20 octets) | 66 | 104 (étiquette modifiée) : `Authentication` | 0 |
| PBKDF2-HMAC-SHA1 (primitive nue : sorties de 16 à 65 octets, phrase vide, 16 777 216 tours) | 64 | 0 | 0 |
| AES key wrap (clés de 128 et 256 bits) | 24 | 86 : 84 invalides (`Authentication` ou `Length`), plus les 2 « acceptables » | 55 : groupes à clé de 192 bits (Onyx n'offre que 128 et 256) |
| AES-GCM (enregistrements, 0.15.0) | 79 : ouverture et scellement à nonce posé | 54 : `Authentication`, chiffré intact | 183 : nonces d'autre longueur que 12 octets ou clés de 192 bits, **valides compris** : TLS 1.3 n'en emploie pas, `RecordSealer` ne les porte pas |
| ChaCha20-Poly1305 (enregistrements) | 256 | 60 | 9 : nonces d'autre longueur que 12 octets |
| X25519 | 487 : le secret attendu, clés publiques non canoniques et sur la tordue comprises (« acceptables ») | 31 : les secrets nuls (`ZeroSharedSecret`, « acceptables ») refusés, `InvalidKey` | 0 |
| HMAC-SHA-256, HMAC-SHA-384 (étiquettes de 16 octets et entières) | 66 et 66 | 108 et 108 | 0 ; une étiquette tronquée n'est jugée que par `sign` (`verify` exige l'étiquette entière, et la refuse) |
| HKDF-SHA-256, HKDF-SHA-384 (de TLS) | 83 et 80 | 3 et 3 : `Length` | 0 |
| ECDSA P-256/SHA-256, P-384/SHA-384, P-384/SHA-256 | 174, 194, 162 | 310, 310, 310 : `Signature` ou `InvalidKey` | 0 |
| RSA PKCS#1 v1.5 (2 048 bits SHA-256/384/512, 3 072 SHA-384, 4 096 SHA-512) | 9, 7, 8, 7, 7 | 249, 250, 250, 251, 251 | 0 ; un « acceptable » par fichier (`MissingNull`), jugé l'un ou l'autre |
| RSA-PSS (2 048 SHA-256 sel 32, 2 048 SHA-384 sel 48, 4 096 SHA-512 sel 64) | 63, 95, 132 | 45, 46, 47 | 0 |

**Écart avec Wycheproof, voulu** : les 29 vecteurs Ed25519 « acceptables »
(21 à clé `MixedOrderPublicKey`, 8 à clé `SmallOrderPublicKey`, signature
juste pour l'équation avec cofacteur) sont **refusés**, et c'est la clé
elle-même qui l'est (`InvalidKey`, N3) : une clé honnête, `[s]B`, n'a jamais
de composante de torsion. Wycheproof admet ce choix (« implementations may
reject them under a stricter subgroup policy »). Un test vérifie, groupe par
groupe, que les clés refusées par Onyx sont exactement celles de ces
vecteurs. **Second écart, voulu (0.14.0)** : les 2 vecteurs AES key wrap
« acceptables » (`ShortKey` : envelopper 8 octets) sont refusés (`Length`)
dans les deux sens : la RFC 3394 exige au moins deux blocs de 64 bits
(n ≥ 2), et Wycheproof note que certaines bibliothèques les refusent. Aucun
**Troisième écart, voulu (0.15.0)** : les 31 vecteurs X25519
« acceptables » dont le secret est nul sont refusés (`InvalidKey`) : RFC
8446 § 7.4.2 l'exige (« MUST check »), et Wycheproof le permet ; les
autres « acceptables » (clés publiques non canoniques ou sur la tordue)
donnent le secret attendu, comme RFC 7748 § 5 le demande. Les nonces
AES-GCM et ChaCha20-Poly1305 d'une autre longueur que 12 octets et AES-192
sont hors du type, valides compris : ce n'est pas un refus d'une entrée
juste de TLS, qui n'en a pas. Aucun autre écart.

Sous Miri, un vecteur Wycheproof sur 25 seulement (l'interprète est des
milliers de fois plus lent) ; les en-têtes et le décompte sont vérifiés en
entier.

## 9. Audit

| Crate | Version | Audit publié |
|---|---|---|
| `chacha20poly1305` | 0.11.0 | NCC Group, 2020, sur la série 0.3 seulement [S1] |
| `curve25519-dalek` | 5.1.0 | Quarkslab, 2019, sur la série 1.x seulement [S4] |
| `ed25519-dalek` | 3.0.0 | aucun que nous ayons pu sourcer à cette version |
| `argon2` | 0.6.0 | aucun [S2] |
| `hkdf`, `sha2`, `subtle`, `zeroize` | voir [dépendances](../dependencies.md) | aucun connu |
| `sha1`, `hmac`, `pbkdf2`, `aes`, `aes-kw` (0.14.0) | voir [dépendances](../dependencies.md) | aucun connu à ces versions |
| `aes-gcm`, `ghash`, `polyval` (0.15.0) | 0.11.1, 0.6.0, 0.7.3 | NCC Group, 2020, séries anciennes seulement [S5] |
| `crypto-bigint` (0.15.0) | 0.7.12 | NCC Group, version ancienne ; « the implementation has diverged significantly since the last audit » (README) [S6] |
| `rsa` (0.15.0) | 0.10.0 | 2019, version ancienne ; failles trouvées depuis, dont RUSTSEC-2023-0071 (« Marvin », opérations à clé privée), corrigées en 0.10 selon son README [S7] ; Onyx n'en appelle que la vérification |
| `p256`, `p384`, `ecdsa`, `elliptic-curve` (0.15.0) | 0.14.0, 0.14.0, 0.17.1, 0.14.3 | aucun : « never been independently audited » (README de `p256`, `p384`, `ecdsa`) [S8] |

Écart accepté le 2026-12-11 (question Q1 d'Obsidienne), compensé par la
section 8 et le fuzzing. **Un audit d'Onyx et de ces crates est exigé avant
toute version 1.0.**

Le 2026-12-24, le code propre d'Onyx 0.17.0 (`onyx-crypto/src`,
`onyx-rustls/src`) a été relu en entier par un relecteur indépendant du
projet, en lecture seule ; ses constats et leurs suites sont en N14, et le
diff des correctifs a été relu à son tour avant publication. Ce
n'est **pas** l'audit exigé ci-dessus : ni tiers extérieur, ni rapport
publié, et les primitives des dépendances n'ont été lues que par extraits,
là où un constat en dépendait.

## 10. Décisions

### D28 — Rust seulement, aucun code C

Décidé par l'utilisateur le 2026-12-11 : « bibli rust... pas de C ! ».
Reprise d'Obsidienne. La vérification croisée contre OpenSSL et la
référence C se fait par vecteurs engendrés hors du dépôt (§8).
*Constat* : `cpufeatures` tire `libc` seulement pour aarch64 et loongarch
sous Linux, Android et Apple ; le contrôle l'attraperait si Silex visait
aarch64.
*Relecture 2, N-B (0.13.0)* : le contrôle écartait les crates locales par un
filtre sur leur chemin ; une crate de l'espace de travail dont le `build.rs`
lançait `gcc` passait au vert, et un échec de `cargo tree` aussi. Depuis
0.13.0, `scripts/aucun-c.py` examine chaque crate de l'arbre : nom, `links`,
script de construction (liste blanche pour le registre, jamais pour une
crate locale), macro procédurale locale, blocs `extern`, `#[link]`, fichiers
de C, d'assembleur ou d'objet ; tout échec de `cargo` est une erreur.
`scripts/essai-porte.sh` le joue sur des dépôts factices (propre, `build.rs`
natif, membre de l'espace de travail, outil de construction, bloc `extern`,
fichier `.c`, macro procédurale, `cargo tree` en échec, verrou absent).

### D29 — La cryptographie est commune

Décidé par l'utilisateur le 2026-12-11 : « Les bibli crypto serviront pour
tout le système ». La couche écrite pour Obsidienne en devient le projet
commun, extrait avec son historique ; l'interface ne sait rien du coffre.

### N1 — Extraction sans changement d'interface (0.1.0)

L'interface de 0.1.0 est octet pour octet celle d'Obsidienne 0.2.0 : le
premier client bascule sans toucher son format. Seuls s'ajoutent la garde
de la cible sans `std` (§7), des tests (SHA-256, `ct_eq`, provenance) et le
banc `onyx-fuzz`.

### N2 — Garde plutôt que contournement transmis

Cargo ne permet pas à une bibliothèque d'imposer des options de compilation
à ses clients. Plutôt que de laisser chaque client découvrir le plantage,
`onyx-crypto` refuse de se construire avec la marche à suivre (§7).
*Écarté* : dupliquer les moteurs (aucune primitive maison) ; dépendre d'une
fonction Cargo des crates (il n'en existe pas pour ces moteurs).

### N3 — Vérification Ed25519 la plus stricte (0.2.0)

Clé publique : encodage canonique (RFC 8032, §5.1.3), point ni de petit
ordre ni à composante de torsion ; signature : `verify_strict`
d'`ed25519-dalek` (équation sans cofacteur, `S < ℓ`, `R` canonique et d'ordre
non petit). *Raison* : un seul verdict possible pour une signature donnée,
quel que soit le vérificateur honnête ; aucun cas limite connu accepté.
*Coût* : une multiplication scalaire de plus à la validation d'une clé
(`is_torsion_free`), une fois par clé ; une clé produite par une
implantation qui ajouterait de la torsion serait refusée (aucune
implantation honnête ne le fait). *Écarté* : ZIP-215 (sert l'accord des
vérifications par lot, dont Onyx n'a pas besoin).

### N4 — Domaine encadré par sa longueur (0.2.0, préfixe en 0.4.0)

Message signé : `"onyx.sign.v1\0" ‖ longueur de l'étiquette (u64,
petit-boutiste) ‖ étiquette ‖ message`, jamais le message nu. Le préfixe
fixe (0.4.0, relecture S-1) sépare les signatures d'Onyx de tout autre
protocole qui encadrerait une chaîne de la même façon avec la même clé. *Raison* : la frontière entre étiquette et
message ne peut pas glisser. *Coût* : le message encadré est copié dans un
tampon (une allocation par signature et par vérification) ; pour un gros
contenu, le client signe son empreinte (`Sha256Stream`), comme Géode le fait
déjà. *Écarté* : Ed25519ctx (contexte limité à 255 octets et peu
d'implantations) ; préhachage maison.

### N5 — Moitié post-quantique de type vide (0.2.0)

La place de la seconde moitié est un `Option` d'un type sans variante :
toujours absente, et sa vérification est un `match` exhaustif. *Raison* :
le jour où SLH-DSA (ou un autre) s'ajoute, chaque endroit qui vérifie devra
le traiter, sous peine de ne pas compiler ; une signature n'est valide que
si toutes ses moitiés présentes le sont, et la clé et la signature doivent
avoir les mêmes moitiés. *Coût* : aucun aujourd'hui.
*Reste à trancher avec la seconde moitié* (relecture S-2) : c'est la
**clé** qui décide quelles moitiés sont exigées ; une clé hybride dont on
retirerait la moitié post-quantique en transit deviendrait une clé
« Ed25519 seule » valide (`PublicKey::from_ed25519` reste offert). Rien
d'exploitable aujourd'hui (aucune clé hybride n'existe) ; la seconde moitié
devra venir avec une clé hybride encodée d'un seul tenant et un identifiant
de clé qui couvre ses deux moitiés (ce que Géode fait déjà avec
`signature.key != key.id`), et sans chemin qui fabrique une clé Ed25519
seule à partir des octets d'une clé hybride.

### N6 — Une fonctionnalité Cargo par famille, aucune par défaut (0.3.0)

Décision du contrôleur, pour la légèreté. `hash`, `kdf`, `password`,
`random`, `aead` (qui active `random`) et `sign` ; le socle (types secrets,
`Domain`, `scrub_stack`, `CryptoError`) toujours compilé, sur `zeroize`
seul. *Raison* : Géode ne compile plus Argon2 ni ChaCha20-Poly1305, et
`geode-format` peut ne prendre que SHA-256 ; la garde de la cible sans `std`
n'exige que les options des familles activées. *Coût* : un client doit
nommer ses familles ; `check.sh` construit et teste le socle, chaque
famille seule, toutes, et les combinaisons des clients (Géode, Obsidienne,
et Tourmaline depuis 0.14.0, `legacy` en septième famille), et passe toutes
les combinaisons, 2ⁿ pour n familles, sous `clippy -D warnings` (relecture
2, N-12 : quatorze des 64 avertissaient sans échouer) ; les
fonctionnalités s'unifient dans un arbre, donc un client peut recevoir plus
que ce qu'il demande, jamais moins. `ct_eq` reste dans `hash` (module
`digest`) : un client qui compare des secrets prend `hash`. *Écarté* : un
découpage en plusieurs crates (une révision et une porte de qualité par
crate, pour le même effet).

### N7 — Nonce d'Ardoise aléatoire, rangé dans le pointeur (2026-12-11)

Décision du contrôleur sur le dossier de 0.2.0 : construction A de la
[feuille de route](feuille-de-route.md#31-nonce--décidé--aléatoire-rangé-dans-le-pointeur),
24 octets d'aléa par étendue rangés dans le pointeur avec l'étiquette.
*Raison* : ne dépend d'aucune garantie de non-réécriture. *Coût* : 24
octets par pointeur, un tirage d'aléa par étendue. L'interface détachée sur
place viendra après les corrections de la relecture, avec le même `Nonce`.


### N8 — HKDF encadrée morceau par morceau (0.4.0)

Relecture I-2 : `info = étiquette ‖ contexte`, sans longueur, n'était pas
injectif (`Domain("a.b")` + `".v1"` = `Domain("a.b.v1")`). Depuis 0.4.0,
IKM = `Σ LE64(|mᵢ|) ‖ mᵢ` et `info` = `LE64(|étiquette|) ‖ étiquette ‖
Σ LE64(|cᵢ|) ‖ cᵢ`. *Raison* : l'encodage est injectif, donc deux appels
différents donnent deux entrées HKDF différentes, même si un tiers choisit
un morceau. *Coût* : **toutes les clés dérivées changent** (rupture des
octets, version mineure) ; Obsidienne change de format ; huit octets par
morceau. *Écarté* : un séparateur (ambigu si le morceau le contient) ;
encadrer seulement l'étiquette (le contexte en morceaux restait ambigu).

### N9 — Générateur déterministe interne (0.8.0)

Décision de l'utilisateur après la seconde relecture (N-A). Aucun test
statistique ne reconnaît une mauvaise source : au lieu de promettre de la
refuser, Onyx ne rend plus jamais sa réponse telle quelle. `rng::Generator`
est la construction d'`arc4random` d'OpenBSD (ChaCha20, effacement rapide de
la clé [S9]) : état `k` de 32 octets ; nonce de ChaCha20
`LE64(numéro) ‖ 00000000` ; réensemencement par une graine `s` :
`k ← ChaCha20(k)[0..32] ⊕ s` ; tirage : réensemencement par une graine
fraîche, puis `flux = ChaCha20(k)`, `k ← flux[0..32]`, sortie
`flux[32..]`. Réensemencer à **chaque** tirage garde la règle « sans
entropie, pas de valeur » et fait diverger deux copies d'un état dès que la
source diverge. Le numéro, pris d'un compteur atomique, sépare deux
générateurs d'un même processus nourris des mêmes réponses. Le trait de la
source s'appelle `EntropySource` : son nom et sa documentation disent qui
répond de la qualité. *Coût* : `chacha20` devient une dépendance directe
(même version que sous `chacha20poly1305`), `random` exige son moteur
portable sur une cible sans SSE2, et un client ne peut plus rejouer un
vecteur en imposant un nonce par la source (les vecteurs passent par
`seal_for_vectors`, de test seulement). Un vecteur de la construction est
calculé hors du dépôt par OpenSSL.

### N10 — Sel de HKDF encadré, matière d'entrée vide refusée (0.11.0)

Relecture 2, N-1 : HKDF remet le sel à HMAC comme clé, et HMAC complète une
clé courte par des zéros et hache une clé de plus de 128 octets ; `"sel"`,
`"sel\0"` et `"sel"` suivi de huit zéros donnaient donc la même clé, un sel
vide et seize octets nuls aussi, un sel de 200 octets et son SHA-512 aussi.
Depuis 0.11.0, `info` = `LE64(|étiquette|) ‖ étiquette ‖ LE64(|sel|) ‖ sel ‖
Σ LE64(|cᵢ|) ‖ cᵢ` ; le sel reste aussi le sel d'extraction. *Raison* : un
sel se lit d'un en-tête, donc un tiers le choisit ; l'encodage d'`info` est
injectif, sel compris, et I4 vaut pour lui. *Coût* : **toutes les clés
dérivées changent encore** (rupture des octets) ; le sel est haché deux
fois. *Écarté* : hacher le sel avant l'extraction (une construction de plus
à justifier, et HKDF n'est plus celle de la RFC 5869 sur ses entrées) ;
l'écrire seulement (le défaut resterait à chaque client).
Relecture 2, N-2 : une matière d'entrée sans aucun octet rendait une clé qui
ne dépend d'aucun secret ; elle est refusée (`CryptoError::EmptyKeyMaterial`),
comme une phrase vide l'est par Argon2id (M-3).

### N11 — Primitives anciennes nommées par leur protocole (0.14.0)

Tourmaline (WPA2-Personnel) a besoin de HMAC-SHA1 (PRF et MIC des trames
EAPOL-Key), de PBKDF2-HMAC-SHA1 (PSK) et de l'AES key wrap (clé de groupe) ;
il les avait écrits en proposition (`onyx-ajouts`), enveloppes des mêmes
crates de RustCrypto. Ils entrent dans Onyx sous une fonctionnalité,
`legacy`, et chaque fonction exige un `legacy::Protocol` : l'appel dit pour
quel protocole il existe, et ajouter un protocole est une décision écrite
ici. *Raison* : SHA-1 n'est plus résistant aux collisions ; rien ne doit
pouvoir le prendre pour une empreinte ordinaire. HMAC-SHA1 et PBKDF2 n'en
dépendent pas. Les sorties secrètes ont un type : la PSK une `Key32`, la
clé désenveloppée des `SecretBytes`, la clé de chiffrement de clé une
`Key16` (nouveau type du socle) ou une `Key32`. L'étiquette HMAC-SHA1 reste
un tableau (publique comme MIC, secrète comme PRF : à l'appelant de
l'effacer), et la vérification d'une étiquette tronquée compare à temps
constant, de 10 à 20 octets. Sur la cible sans SSE2, les moteurs logiciels
d'AES (« fixslice », sans table) et de SHA-1 sont exigés, comme pour
ChaCha20 (§7). *Écarté* : une fonctionnalité nommée d'après le client
(`wpa2`) ; deux familles (`sha1`, `keywrap`), qui doubleraient encore les
combinaisons de la porte pour un seul client ; AES-192 (aucun usage).

### N12 — Les primitives de TLS 1.3, sans le protocole (0.15.0)

TLS est le premier usage qui remplace les primitives nues annoncées en §3 :
une pile TLS (le fournisseur `rustls` d'Onyx, puis `tourmaline-tls`) a
besoin de ChaCha20-Poly1305 et d'AES-GCM à nonce de 12 octets, de HKDF
sans encadrement, de HMAC entier, de X25519, et de vérifier des
signatures que Silex ne produira jamais (certificats du monde). Ils entrent
sous une seule fonctionnalité, `tls`, en quatre modules. Les choix :

- **Nonce dérivé, pas tiré** : TLS 1.3 fixe le nonce à `iv ⊕ numéro`
  (RFC 8446 § 5.3). Le type `RecordNonce` porte cette règle : il ne naît
  que du scelleur, au numéro qui suit ; `nonce_for(numéro)` existe pour une
  pile qui compte elle-même (`rustls`) mais n'accepte que le numéro
  attendu. L'unicité tient donc à la construction comme pour `aead::Nonce`
  (I1), par un autre chemin (I17). Le lien au scelleur est un numéro de
  processus (compteur atomique) : un nonce d'un autre scelleur est refusé à
  l'exécution, faute de pouvoir l'être à la compilation sans durée de vie
  qui gênerait toute pile.
- **HKDF sans domaine** : le calendrier de clés de TLS fixe ses étiquettes
  (`HkdfLabel`) ; l'encadrement de `hkdf_sha512` (N8, N10) le casserait.
  La séparation vient du protocole. L'extraction à IKM nulle, que TLS
  emploie deux fois, a son nom (`extract_from_zero_ikm`) ; `extract`
  garde le refus d'une IKM vide (N10).
- **Vérification seulement** : ECDSA et RSA n'entrent que pour lire des
  certificats et des `CertificateVerify` ; aucune signature ni aucun
  déchiffrement n'est offert, ce qui écarte le canal temporel de `rsa`
  (opérations à clé privée). RSA est borné à 2 048–8 192 bits (sous
  2 048, plus rien n'est protégé ; au-delà de 8 192, le coût d'une
  vérification devient une arme), exposant impair d'au moins 3. Ed25519
  passe par la vérification stricte de `sign` (N3), sans domaine : le
  message est celui du protocole.
- **Secret X25519 nul refusé**, comme RFC 8446 § 7.4.2 l'exige ; clé
  éphémère consommée par l'accord.
- **Grès** (bibliothèque partagée de Silex) n'a pas de primitive à offrir :
  rien n'en est tiré.

*Écarté* : AES-CCM et les suites à étiquette courte (aucun usage) ;
P-521 ; X448 ; RSA de signature ; une fonctionnalité par primitive (la
porte jouerait 2¹² combinaisons pour un seul usage).

### N13 — Le fournisseur de `rustls`, une crate à part (0.16.0)

`onyx-rustls` branche `rustls` 0.23 sur les primitives de `tls` (N12),
sans rien y ajouter. Les choix :

- **Une crate à part**, pas une fonctionnalité d'`onyx-crypto` : `rustls`
  tire cinq crates (protocole, chemins de certificats) qu'aucun autre
  client ne veut, et `onyx-crypto` reste sans protocole.
- **TLS 1.3 seulement**, trois suites, X25519 seul : ni TLS 1.2 (sa
  fonctionnalité n'est pas activée), ni P-256 en échange de clés, ni
  PSK hors reprise de session de `rustls`.
- **Le numéro de `rustls`, contrôlé par Onyx** : le chiffreur passe par
  `RecordSealer::nonce_for`, le déchiffreur par `RecordOpener::open` ; un
  numéro hors de l'ordre fait échouer l'enregistrement au lieu de
  réemployer un nonce (I17 tient même si `rustls` se trompait). Une clé
  refusée par Onyx donne un chiffreur qui échoue toujours ; une clé
  pseudo-aléatoire refusée, un expandeur dont `expand_slice` refuse.
  Là où le trait de `rustls` ne laisse pas refuser (`expand_block`,
  `hmac_sign`), le fournisseur **arrête le processus** (panique) plutôt
  que de rendre une valeur que le pair saurait calculer : sans clé pour
  `expand_block`, sous une clé d'une autre longueur que l'empreinte pour
  `hmac_sign` (0.18.0, N14 ; jusqu'en 0.17.0 : un bloc vide, puis le HMAC
  d'une clé vide). `rustls` fait de même sur une expansion refusée.
- **Aucun secret ne sort** : `extract_keys` (kTLS, export) refuse.
- **Aucune clé privée** : le `KeyProvider` refuse ; un serveur ou un
  client à certificat apporte son signataire. Onyx ne signe ni ECDSA ni
  RSA (N12), et son Ed25519 signe sous domaine (N4), ce que TLS ne veut
  pas.
- **L'aléa** : un `Generator` d'Onyx neuf par tirage (N9), ensemencé
  depuis la source partagée de l'appelant (`SharedEntropy`, `Send` +
  `Sync`, que `rustls` exige) : la source ne sort jamais telle quelle.
  Rien ne s'accumule d'un tirage à l'autre : chaque aléa et chaque clé
  X25519 ne valent que les 64 octets que la source vient de rendre.
  L'exigence est écrite sur le trait (0.18.0, N14) : la sortie d'un
  générateur cryptographique, jamais une source brute ; `RDRAND` seul
  est toléré pour l'essai, pas conforme.
- **Preuve** : poignées de main réelles client–serveur, toutes deux sur ce
  fournisseur (aucune autre pile sans C n'est disponible pour l'autre
  bout) ; la symétrie qui masquerait une erreur commune est levée par les
  vecteurs de RFC 8448 rejoués par les traits de `rustls`, et par ceux
  d'`onyx-crypto` (enregistrement `Finished` au bit près).

*Écarté* : `rcgen` pour les certificats d'essai (sa dépendance `time`
porte des blocs `extern`, que le contrôle « aucun C » refuse) : l'essai
écrit son DER lui-même ; `rustls-rustcrypto` (fournisseur tiers, autres
versions des primitives, hors de la porte d'Onyx).

### N14 — Suites de la relecture de sécurité du 2026-12-24 (0.18.0)

Une relecture indépendante du code propre d'Onyx 0.17.0 (lecture seule,
rien de rejoué) n'a trouvé aucun défaut grave ni moyen, trois mineurs et
trois points à vérifier. Chacun a été tranché par la lecture des
dépendances épinglées et par un essai.

- **Pont HKDF de `rustls` (vrai, corrigé).** Un expandeur sans clé rendait
  un bloc vide et `hmac_sign` signait sous toute clé, même vide. Non
  atteignable avec `rustls` 0.23.49, mais par ses seuls invariants.
  *Décision* : arrêt du processus (voir N13). *Écarté* : un bloc de la
  longueur de l'empreinte « empoisonné » ou une étiquette de repli, car
  toute valeur fixe est calculable par le pair, et le pont n'a ni secret
  ni aléa sous la main (les suites sont des statiques) ; une étiquette
  vide, que `rustls` comparerait égale à un `Finished` vide.
  *Portée* : chez un client construit avec `panic = "abort"`, l'arrêt
  tue le service qui porte TLS, donc tout son réseau. Ce n'est acceptable
  que parce qu'aucun pair ne peut y mener ; **cette inatteignabilité est
  une lecture de `rustls` 0.23.49, à retracer à chaque changement de
  version de `rustls`** (rappel à côté de l'épingle, dans `Cargo.toml`, et
  dans les [dépendances](../dependencies.md)). La trace, dans
  `src/tls13/key_schedule.rs` :

  | Appel de `rustls` | Site | Ce qui y arrive | Pourquoi la longueur est celle de l'empreinte |
  |---|---|---|---|
  | `expand_block` | `:907` (`hkdf_expand_label_block`), seul site | un expandeur né d'`extract_*` ou d'`expander_for_okm` | voir les trois lignes suivantes : aucun n'est sans clé |
  | `hmac_sign` | `:807` (`sign_verify_data` : `Finished` et binder), seul site | la clé `finished`, rendue par `expand_block` | un bloc d'`expand_block` a toujours la longueur de l'empreinte |
  | `extract_from_zero_ikm` | `:659`, `:674` | aucune matière | rend toujours une clé |
  | `extract_from_secret` | `:649` (PSK), `:683` (secret ECDHE) | PSK de reprise ; secret X25519 | PSK : sorti d'`expand_block` de la même empreinte (`derive_ticket_psk`) ; X25519 : 32 octets, nul refusé par Onyx |
  | `extract_from_secret` (ECH) | `:219`, `:954` | l'aléa du `ClientHello` intérieur | 32 octets, jamais vide ; ECH n'est pas offert (aucune suite HPKE dans le fournisseur) ; l'expansion y passe par `expand_slice`, qui sait refuser |
  | `expander_for_okm` | huit sites (`:628` à `:859`), deux de plus dans les essais de `rustls` | des blocs rendus par `expand_block` de la même suite | longueur de l'empreinte |

  Les **conditions** dont cette trace dépend, à revérifier avec elle :
  TLS 1.3 seul (`rustls` pris sans `tls12`, trois suites, `quic: None`) ;
  X25519 seul groupe ; **aucun PSK externe** (`rustls` 0.23 n'en offre
  pas) ; **reprise** : la suite reprise doit avoir la même empreinte, un
  ticket ne peut pas porter une clé d'une autre longueur
  (`Tls13ClientSessionValue::new` est `pub(crate)`), et sans `std`
  `Resumption::default()` est `disabled()` (`client/client_conn.rs`) :
  dans l'image de Silex la reprise n'existe pas ; HelloRetryRequest ne
  change ni la suite ni les longueurs. *Essais* (0.18.0, sur l'hôte, en
  mémoire, pour les trois suites) : une poignée avec HelloRetryRequest,
  des changements de clés (KeyUpdate) demandés par les deux bouts, et une
  reprise par ticket suivie d'un changement de clés vont au bout sans
  arrêt. Ils montrent que ces chemins passent ; ils ne remplacent pas la
  trace (un essai ne prouve pas qu'aucun message hostile n'y mène).
  *Chemin restant, non distant, côté serveur* : un serveur `rustls` qui
  reprend une session demande son secret au magasin de sessions ou au
  déchiffreur de tickets **de l'intégrateur** (`msgs/persist.rs`,
  `server/tls13.rs:108-120`) ; un secret **vide** rendu par ce magasin
  (corrompu, ou déchiffreur sans authentification) mène à `expand_block`
  sans clé, donc à l'arrêt. Jusqu'en 0.17.0 ce même chemin rendait un
  binder calculable par tous : l'arrêt est strictement meilleur. **Onyx
  ne fournit pas de serveur TLS** (aucune clé privée, pas de magasin de
  sessions, pas de déchiffreur de tickets) et Silex n'en a pas : qui en
  monterait un sur ce fournisseur répond de son magasin.
- **Étiquette HMAC comparable (vrai, corrigé).** `HmacKey::sign` et
  `Prk::hmac` rendaient un `Digest`, comparable par `==` et copiable.
  *Décision* : un type à part, `MacTag`. *Écarté* : l'effacer à la
  libération (une valeur rendue par déplacement laisse des copies de pile
  que seul le balayage couvre, et l'étiquette est faite pour être émise).
- **Générateur neuf par tirage (vrai, voulu, exigence écrite).** Garder un
  générateur d'un tirage à l'autre demanderait un verrou, donc de
  l'`unsafe` ou une dépendance de plus, pour un gain mince : les aléas de
  TLS étant publics, qui devine une graine faible suit l'état pas à pas ;
  l'accumulation ne protège que d'une source bonne au démarrage puis
  défaillante, ce qui est le rôle du générateur du système. *Décision* :
  l'exigence est écrite sur `SharedEntropy`.

  **Exigence à tenir avant tout client HTTPS livré dans l'image**
  (proposition de la relecture du diff, adoptée ; elle vit dans
  l'assemblage ou dans un service du système, pas dans Onyx, qui n'a ni
  verrou ni accès au matériel). Aujourd'hui la seule `SharedEntropy` de
  Silex est celle de la sonde d'essai de l'assemblage : `RDRAND` seul, à
  chaque tirage. Chaque clé X25519 et chaque aléa de TLS valent donc
  exactement `RDRAND`, source matérielle unique, non vérifiable, sans
  mélange : toléré tant que cela reste dans une construction d'essai,
  pas au-delà. Ce qu'il faut derrière `SharedEntropy` :

  1. un **générateur persistant** pour la vie du processus (clé ChaCha20,
     effacement de la clé à chaque sortie : la construction de
     `rng::Generator`, gardé au lieu d'être recréé) ;
  2. **ensemencé au démarrage par plusieurs sources mêlées** par une
     empreinte : `RDSEED` s'il est annoncé, `RDRAND`, une graine gardée
     sur le volume et réécrite à chaque démarrage, et de la gigue
     (compteur de cycles, instants d'interruption) ;
  3. **`RDRAND` frais mêlé à chaque tirage** : `RDRAND` seul ne suffit
     alors plus à prédire, et sa panne ne suffit plus à casser ;
  4. **un refus** tant que l'ensemencement initial n'a pas eu lieu.

  *Essai qui le montrera* : devant un `RDRAND` simulé rendant une suite
  connue, deux démarrages donnent des `ClientHello.random` différents,
  grâce à la graine du volume. Point favorable déjà vrai : un `RDRAND`
  défectueux qui rend une constante est refusé par les contrôles de santé
  d'Onyx (répétition), échec fermé.
- **Points ECDSA compressés (vrai, corrigé).** `sec1` 0.8.1 lit les formes
  `02`, `03` (compressée) et `05` (compacte), `primeorder` 0.14.0 les
  décompresse. *Décision* : `04 ‖ x ‖ y` seulement, la seule forme que
  la RFC 5480 (§ 2.2) impose de savoir lire : une clé, un encodage.
- **`s` haut en ECDSA (vrai, voulu).** `NORMALIZE_S` vaut `false` pour
  P-256 et P-384 (`ecdsa` 0.17.1, `hazmat.rs`). FIPS 186-5 tient `(r, s)`
  et `(r, n − s)` pour valides ; 71 des 174 vecteurs valides P-256 de
  Wycheproof ont un `s` haut. Les refuser casserait la moitié des
  serveurs, et TLS ne se sert pas d'une signature comme d'un identifiant.
- **Ed25519 (sémantique confirmée, rien à corriger).** `curve25519-dalek`
  5.1.0 : `decompress_rfc8032` réencode le point et compare, donc refuse
  tout `y` non réduit et le `x = 0` signé. `ed25519-dalek` 3.0.0 :
  `verify_strict` refuse `R` et `A` de petit ordre, compare le `R`
  recalculé (canonique) octet pour octet, et `S` passe par
  `Scalar::from_canonical_bytes` (la fonctionnalité `legacy_compatibility`,
  qui le relâcherait, n'est pas dans l'arbre).
- **`aes-kw` (ni `subtle`, ni fuite partielle, rien à corriger).** Voir
  § 5.7.

*Miri et `onyx-rustls`.* La crate n'est pas dans la matrice Miri de la CI
(ses poignées de main ouvrent des connexions TCP, que l'interpréteur ne
joue pas). Jouée à la main le 2026-12-24 sur les essais de `fournisseur`
(avec `-Zmiri-disable-isolation`, pour lire l'aléa de l'hôte) : **17
essais verts, aucun comportement indéfini signalé, puis 12 fuites de 16
octets signalées et un code de retour 1**. Ce n'est donc pas « Miri
vert ». Les douze fuites sont les deux `Box::leak` voulus de `provider()`
(le groupe X25519 et l'aléa, que `rustls` veut `'static`), six appels dans
ces essais. *Écarté* : les retirer. Sans `std` (`OnceLock`) ni `unsafe`,
une référence `'static` à une valeur née à l'exécution ne s'obtient que
par une fuite ; une cellule statique ne garderait que la première source
passée à `provider()`, et changerait son interface. La consigne reste :
un appel par processus (32 octets perdus par appel).

*Rupture d'interface.* Types de retour de `sign` et `hmac`, clé ECDSA
compressée refusée, arrêt du pont : la version est mineure (0.18.0), pas
un correctif. Aucun client de Silex n'appelait ces interfaces (vérifié
par la relecture sur Tourmaline, Ardoise, Obsidienne et l'assemblage, qui
épinglent tous Onyx par révision).


Consultées le 2026-12-11.

- [S1] RustCrypto, `chacha20poly1305`, README (mention de l'audit de NCC
  Group, rapport public du 2020-02-26) :
  <https://github.com/RustCrypto/AEADs/tree/master/chacha20poly1305>
- [S2] RustCrypto, `password-hashes`, ticket 940 (« I don't think `argon2`
  has ever been audited », 2026-10-18) :
  <https://github.com/RustCrypto/password-hashes/issues/940>
- [S3] RustCrypto, `KDFs`, ticket 215 (bloc de sortie de
  `expand_multi_info` laissé sur la pile, `hkdf` 0.12.4 et 0.13.0) :
  <https://github.com/RustCrypto/KDFs/issues/215>
- [S4] dalek-cryptography, `curve25519-dalek`, CHANGELOG, version 1.2.3
  (« Fix an issue identified by a Quarkslab audit ») :
  <https://github.com/dalek-cryptography/curve25519-dalek/blob/main/curve25519-dalek/CHANGELOG.md>
- [S9] D. J. Bernstein, « Fast-key-erasure random-number generators »,
  2017-07-23 : <https://blog.cr.yp.to/20170723-random.html> ; OpenBSD,
  `arc4random.c` (`_rs_stir`, `_rs_rekey`) ; NIST SP 800-90B, §4.4
  (contrôles de répétition et de proportion).
- [S5] RustCrypto, `aes-gcm`, `ghash` et `polyval`, README (audit de NCC
  Group financé par MobileCoin, rapport public du 2020-02-26), lus dans les
  sources publiées des versions employées (0.11.1, 0.6.0, 0.7.3), le
  2026-12-19.
- [S6] RustCrypto, `crypto-bigint` 0.7.12, README (audit de NCC Group
  financé par Entropy), lu le 2026-12-19.
- [S7] RustCrypto, `rsa` 0.10.0, README, « Security Warning » (audit de
  2019 financé par l'OTF ; RUSTSEC-2023-0071), lu le 2026-12-19.
- [S8] RustCrypto, `p256` 0.14.0, `p384` 0.14.0 et `ecdsa` 0.17.1, README,
  « Security Warning », lus le 2026-12-19.
- K. Chalkias, F. Garillot, V. Nikolaenko, *Taming the many EdDSAs*, SSR
  2020.
- RFC 8439, RFC 5869, RFC 9106, RFC 8032, draft-irtf-cfrg-xchacha-03,
  FIPS 180-4 ; et depuis 0.14.0 RFC 2104, RFC 2202, RFC 8018, RFC 6070,
  RFC 3394, IEEE 802.11-2020 annexe J.4 ; et depuis 0.15.0 RFC 8446,
  RFC 8448, RFC 7748, RFC 4231, RFC 8017, SP 800-38D, FIPS 186-5.
- Wycheproof (C2SP), `testvectors_v1/`, révision
  `c0cfeee0654850a5f407628a00381e6e685227cd` :
  <https://github.com/C2SP/wycheproof>
