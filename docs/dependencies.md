# Dépendances

Onyx n'écrit aucune primitive cryptographique. La bibliothèque
`onyx-crypto` tire les seules crates ci-dessous, toutes `#![no_std]`,
épinglées à la version exacte dans le `Cargo.toml` de l'espace de travail ;
`Cargo.lock` est versionné et toute commande de `check.sh` passe en
`--locked`. Aucune ne contient de code C (contrôle de `check.sh`).
Depuis 0.3.0, chacune n'est tirée que par sa fonctionnalité (colonne
« Fonctionnalité ») ; seul `zeroize` l'est toujours.

## Directes

| Crate | Version | Licence | Fonctionnalité | Rôle | Audit publié |
|---|---|---|---|---|---|
| `chacha20poly1305` | =0.11.0 | MIT OR Apache-2.0 | `aead` | XChaCha20-Poly1305 | NCC Group, 2020, série 0.3 seulement |
| `chacha20` | =0.10.2 | MIT OR Apache-2.0 | `random` | ChaCha20 du générateur déterministe (`rng::Generator`) ; la version que `chacha20poly1305` tire déjà | NCC Group, 2020, série 0.3 seulement (même rapport) |
| `ed25519-dalek` | =3.0.0 | BSD-3-Clause | `sign` | Ed25519 (`verify_strict`, signature) | aucun sourcé à cette version |
| `curve25519-dalek` | =5.1.0 | BSD-3-Clause | `sign` | décodage canonique (`decompress_rfc8032`), contrôle de torsion | Quarkslab, 2019, série 1.x seulement |
| `argon2` | =0.6.0 | MIT OR Apache-2.0 | `password` | Argon2id | aucun |
| `hkdf` | =0.13.0 | MIT OR Apache-2.0 | `kdf` | HKDF-SHA-512 | aucun |
| `sha2` | =0.11.3 | MIT OR Apache-2.0 | `hash`, `kdf` | SHA-256, SHA-512 | aucun |
| `subtle` | =2.6.1 | BSD-3-Clause | `hash` | comparaison à temps constant | aucun |
| `zeroize` | =1.9.2 | MIT OR Apache-2.0 | toujours | effacement de la mémoire | aucun |
| `sha1` | =0.11.0 | MIT OR Apache-2.0 | `legacy` | SHA-1 (WPA2 seulement) | aucun |
| `hmac` | =0.13.0 | MIT OR Apache-2.0 | `legacy` | HMAC-SHA1 ; la version que `hkdf` tire déjà | aucun |
| `pbkdf2` | =0.13.0 | MIT OR Apache-2.0 | `legacy` | PBKDF2-HMAC-SHA1 (PSK de WPA2) | aucun |
| `aes` | =0.9.4 | MIT OR Apache-2.0 | `legacy` | AES, moteur « fixslice » sans table, ou instructions AES de l'hôte | aucun |
| `aes-kw` | =0.3.1 | MIT OR Apache-2.0 | `legacy` | AES key wrap (RFC 3394) ; contrôle d'intégrité comparé comme un mot de 64 bits, sans `subtle` (lu et désassemblé, conception § 5.7) | aucun |
| `aes-gcm` | =0.11.1 | Apache-2.0 OR MIT | `tls` | AES-128-GCM, AES-256-GCM des enregistrements | NCC Group, 2020, série ancienne seulement (même rapport que `chacha20poly1305`) |
| `p256` | =0.14.0 | Apache-2.0 OR MIT | `tls` | P-256 (vérification ECDSA) ; la crate lirait aussi les points compressés et compacts, qu'Onyx refuse avant elle (0.18.0) | aucun (« never been independently audited », README) |
| `p384` | =0.14.0 | Apache-2.0 OR MIT | `tls` | P-384 (vérification ECDSA) | aucun (idem) |
| `ecdsa` | =0.17.1 | Apache-2.0 OR MIT | `tls` | vérification ECDSA sur empreinte, signature DER | aucun (idem) |
| `rsa` | =0.10.0 | MIT OR Apache-2.0 | `tls` | vérification RSA PKCS#1 v1.5 et RSA-PSS, clé `RSAPublicKey` DER | 2019, version ancienne ; failles trouvées depuis, dont RUSTSEC-2023-0071 (« Marvin », opérations à clé privée, qu'Onyx n'appelle pas), corrigées en 0.10 selon le README |

Fonctions activées : `argon2` sans ses fonctions par défaut, avec `alloc` et
`zeroize` ; `chacha20poly1305` sans ses fonctions par défaut, avec `zeroize` ;
`chacha20` sans ses fonctions par défaut, avec `cipher` et `zeroize` ;
`zeroize` avec `alloc` ; `ed25519-dalek` sans ses fonctions par défaut, avec
`fast` (tables précalculées de la base) et `zeroize` (les mêmes que Géode) ;
`curve25519-dalek` sans ses fonctions par défaut ; `sha1`, `hmac`, `aes`
et `aes-kw` sans leurs fonctions par défaut, avec `zeroize` ; `pbkdf2`
sans ses fonctions par défaut, avec `hmac` ; `aes-gcm` sans ses fonctions
par défaut, avec `aes` et `zeroize` ; `ecdsa` sans ses fonctions par
défaut, avec `der` ; `p256` et `p384` sans leurs fonctions par défaut,
avec `ecdsa` ; `rsa` sans ses fonctions par défaut, avec `encoding` et
`pkcs1v15`. `tls` tire aussi, par leur fonctionnalité, `curve25519-dalek`
(X25519, `MontgomeryPoint`), `chacha20poly1305`, `sha2`, `hmac` et
`hkdf`. Avis RustSec connus des
crates d'Ed25519, corrigés dans les versions employées : RUSTSEC-2022-0093
(oracle de double clé publique d'`ed25519-dalek`, corrigé en 2.0),
RUSTSEC-2024-0344 (canal temporel de `curve25519-dalek`, corrigé en 4.1.3).
Sources de l'état d'audit : [conception,
§9](design/conception.md#9-audit).

### `onyx-rustls` (0.16.0)

| Crate | Version | Licence | Rôle | `unsafe` | Audit publié |
|---|---|---|---|---|---|
| `rustls` | =0.23.49 (directe), sans fonctionnalité par défaut | Apache-2.0 OR ISC OR MIT | protocole TLS 1.3 : machine à états, transcription, calendrier de clés, couche d'enregistrement ; aucune primitive (aucun fournisseur activé) | interdit (`forbid(unsafe_code)`) | Cure53, 2020 (`audit/TLS-01-report.pdf` du dépôt), série ancienne seulement |
| `rustls-pki-types` | =1.16.0 (directe), `alloc` | MIT OR Apache-2.0 | types partagés (certificats, identifiants d'algorithmes, `SignatureVerificationAlgorithm`) | deux blocs (chaîne déjà validée, conversion d'adresse) | aucun |
| `rustls-webpki` | 0.103.17 (par `rustls`) | ISC | validation des chemins de certificats, appelant la vérification d'Onyx | aucun bloc | aucun |
| `untrusted` | 0.9.0 (par `rustls-webpki`) | ISC | lecture sûre d'entrées non fiables (DER) | aucun bloc | aucun |
| `once_cell` | 1.21.4 (par `rustls`), `alloc` et `race` | MIT OR Apache-2.0 | cellules d'initialisation unique, atomiques | oui (`race`) | aucun |

**Changer la version de `rustls` oblige à refaire une lecture** : le pont
HKDF d'`onyx-rustls` arrête le processus si `expand_block` est appelé sans
clé ou `hmac_sign` sous une clé d'une autre longueur que l'empreinte, et
seule la trace des appels de `rustls` 0.23.49 (deux sites dans
`src/tls13/key_schedule.rs`, lignes 807 et 907) établit qu'aucun pair ne
peut y mener. La trace et ses conditions (TLS 1.3 seul, aucun PSK externe,
reprise désactivée sans `std`) sont dans la
[conception, N14](design/conception.md#n14--suites-de-la-relecture-de-sécurité-du-2026-12-24-0180) ;
elles sont à retracer dans la nouvelle version avant de déplacer l'épingle.

`subtle` et `zeroize`, que `rustls` tire aussi, sont déjà dans l'arbre
d'Onyx. Le script de construction de `rustls` (`main` vide sans la
fonctionnalité `read_buf`, que rien n'active) est relu et sur la liste
blanche du contrôle « aucun C ». Les essais de `onyx-rustls` n'ajoutent
aucune crate : ils signent côté serveur par `p256` et `ed25519-dalek`, déjà
dans l'arbre, et écrivent leurs certificats en DER eux-mêmes.

`Cargo.lock` nomme aussi `ring`, `cc`, `getrandom` et les crates
`windows-*` : dépendances **optionnelles** de `rustls-webpki` et de
`rustls`, que Cargo inscrit au verrou sans les activer. Aucune n'est
construite (`cargo tree`, que lit le contrôle « aucun C », ne les montre
pas) ; activer le fournisseur `ring` de `rustls` ferait échouer ce
contrôle.

## Transitives

Toutes du projet RustCrypto, sous MIT OR Apache-2.0 : `aead` 0.6.1,
`base64ct` 1.8.3, `blake2` 0.11.0 (interne à Argon2 ; aussi dépendance de
test directe, pour recalculer la clé d'Argon2id depuis un bloc rendu), `block-buffer` 0.12.2,
`cfg-if` 1.0.5, `cipher` 0.5.2, `cmov` 0.5.4,
`cpufeatures` 0.3.2, `crypto-common` 0.2.2, `ctutils` 0.4.9, `digest`
0.11.3, `hybrid-array` 0.4.16, `inout` 0.2.6, `poly1305`
0.9.1, `typenum` 1.20.1, `universal-hash` 0.6.1 ; pour Ed25519,
`ed25519` 3.0.0 et `signature` 3.0.0 (RustCrypto, MIT OR Apache-2.0) ;
pour `legacy` (0.14.0), `cpubits` 0.1.1 (RustCrypto, MIT OR Apache-2.0) ;
pour `tls` (0.15.0), toutes de RustCrypto sous MIT OR Apache-2.0 (ou
MIT/Apache-2.0) : `ghash` 0.6.0 et `polyval` 0.7.3 (audités par NCC Group
en 2020 avec `aes-gcm`, sur des séries anciennes), `crypto-bigint` 0.7.12
(audité par NCC Group ; le code a beaucoup divergé depuis, dit son
README), et, sans audit publié à notre connaissance, `ctr` 0.10.1, `elliptic-curve` 0.14.3, `primeorder` et
`primefield` 0.14.0, `ff` et `group` 0.14.0, `wnaf` 0.14.1,
`crypto-primes` 0.7.2, `der` 0.8.3, `sec1` 0.8.1,
`spki` 0.8.1, `pkcs1` 0.8.0, `pkcs8` 0.11.0, `pem-rfc7468` 1.0.0,
`const-oid` 0.10.3, `base16ct` 1.0.0, `rfc6979` 0.6.0, `rand_core`
0.10.1 ; et `num-traits` 0.2.19 (projet rust-num, MIT OR Apache-2.0),
dont le script de construction, relu, ne fait qu'interroger `rustc` par
`autocfg` 1.5.2 (construction seulement).

À la construction seulement (aucun code embarqué), pour `curve25519-dalek` :
`rustc_version` 0.4.1 et `semver` 1.0.28 (script de construction), et, pour
son dorsal vectoriel de l'hôte, la macro `curve25519-dalek-derive` 0.1.1
avec `proc-macro2` 1.0.107, `quote` 1.0.47, `syn` 2.0.119 et
`unicode-ident` 1.0.27 (MIT OR Apache-2.0). `fiat-crypto` 0.3.0 figure dans
`Cargo.lock` comme dorsal facultatif, jamais construit.

## Banc de fuzzing

`onyx-fuzz` (hôte, non publiée) ne tire rien de plus : `hkdf`, `sha2` et
`curve25519-dalek` y servent de référence, appelées directement. Les tests
d'effacement emploient `aes-gcm` nu comme témoin (dépendance de
développement).

## Grès

Grès, la bibliothèque partagée de Silex, n'offre aucune primitive
cryptographique (son lecteur borné ne sert pas ici) : Onyx ne la tire pas.

## Cible sans `std`

Pour `x86_64-unknown-none`, les moteurs portables de `poly1305`, de
`chacha20`, de `curve25519-dalek`, depuis 0.14.0 d'`aes` et de `sha1`, et
depuis 0.15.0 de `polyval` (instructions du processeur choisies à
l'exécution, registres vectoriels que la cible ne sauve pas), sont exigés (rustc 1.96.0 plante sur le
moteur AVX2 de `poly1305` et sur le dorsal vectoriel de `curve25519-dalek`) : voir [conception, §7](design/conception.md#7-cible-sans-std--le-plantage-de-rustc-1960).

## Règles

- Aucune autre dépendance à l'exécution.
- Changer une version est une décision écrite : nouvelle entrée du
  CHANGELOG, vecteurs officiels et vérification croisée repassés, état
  d'audit relu.
- Un audit de ces crates et d'Onyx est exigé avant toute version 1.0.

## Données de test

Les vecteurs de Wycheproof (C2SP, Apache-2.0) sont des fichiers JSON copiés
dans `tests/vecteurs/wycheproof/`, avec la licence du projet et leur
révision dans [NOTICE](../NOTICE) ; ce ne sont pas des crates, rien n'est
téléchargé à la construction ni à l'exécution, et les tests les lisent par
un lecteur JSON écrit pour eux (aucune dépendance de développement de plus).
