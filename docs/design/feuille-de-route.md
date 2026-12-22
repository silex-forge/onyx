# Feuille de route d'Onyx, client par client

Ce qu'il faudra ajouter à Onyx pour chacun de ses clients, dans l'ordre
prévu, avec les questions encore ouvertes. Le §1 est écrit (0.2.0), sauf
l'empreinte par arbre ; le §0 l'est aussi (0.3.0) ; le reste ne l'est pas.
Chaque ajout suit les règles de la [conception](conception.md#2-règles) :
crate Rust pure vérifiée (audit, `no_std`, aucun C), version figée,
vecteurs officiels et Wycheproof quand ils existent, fuzzing, mutations,
Miri, et une interface qui rend le mauvais usage difficile à écrire ; et
chaque nouvelle famille arrive sous sa propre fonctionnalité Cargo.

| Version prévue | Client | Ajout |
|---|---|---|
| 0.2.0 (**fait**) | Géode, Galet, mise à jour du système | Ed25519 en vérification stricte et en signature ; SHA-256 en flux |
| 0.3.0 (**fait**) | tous | une fonctionnalité Cargo par famille, aucune par défaut ; vecteurs Wycheproof (Ed25519, XChaCha20-Poly1305, HKDF-SHA-256 et SHA-512) |
| 0.4.0 à 0.7.1 (**fait**) | tous | corrections de la relecture `onyx-review-1`, toutes : HKDF encadrée (rupture des octets, 0.4.0), préfixe des signatures, primitives nues privées, `Domain::try_new` ; mémoire d'Argon2id effacée et `KdfPolicy` (0.5.0) ; tests de santé de l'aléa (0.6.0) ; secrets sur le tas et pile morte mesurée dans les deux profils (0.7.0) ; fuzzing structuré, contrôle « aucun C » positif, garde UEFI (0.7.1) |
| 0.8.0 à 0.13.0 (**fait**) | tous | corrections de la seconde relecture `onyx-review-2` : générateur déterministe interne, `EntropySource` (0.8.0) ; paramètres d'Argon2id bornés par construction, 256 Mio, 4 passes, 4 voies (0.9.0) ; stricteté des signatures prouvée (0.10.0) ; sel de HKDF encadré, rupture des octets (0.11.0) ; mécanisme unique d'effacement de la pile, zone de 48 Kio mesurée (0.12.0) ; contrôle « aucun C » sur les crates locales, Miri exécutés et ignorés comptés à part, essai de la porte à vrais mutants, mutants de la porte (0.13.0) |
| 0.14.0 (**fait**) | Tourmaline (WPA2) | `legacy` : SHA-1, HMAC-SHA1, PBKDF2-HMAC-SHA1, AES key wrap, chaque appel nommant son protocole (conception N11) |
| 0.15.0 (**fait**) | Tourmaline (`tourmaline-tls`), Géode | `tls` : X25519, AES-128-GCM, AES-256-GCM et ChaCha20-Poly1305 à nonce dérivé du numéro d'enregistrement, SHA-256 et SHA-384, HMAC, HKDF, vérification ECDSA P-256 et P-384, Ed25519, RSA PKCS#1 v1.5 et RSA-PSS (conception N12) |
| 0.16.0 (**fait**) | Tourmaline (`tourmaline-tls`), Géode | `onyx-rustls` : fournisseur cryptographique de `rustls` 0.23 (TLS 1.3 seulement) qui n'expose que les primitives d'Onyx, certificats par `rustls-webpki` (conception N13) |
| **livré (0.17.0)** | Ardoise | chiffrement par étendue sur place, étiquette à part, nonce aléatoire rangé dans le pointeur (§3) |
| ensuite | comptes (`accountd`), `vaultd` | hachage de mot de passe stockable ; dérivation de longueur choisie ; enveloppe de clé |
| à proposer | Ardoise | chiffrement des noms de fichiers (§3.2, construction à choisir) |
| plus tard | SSH (agent d'Obsidienne, client) | signature `ssh-ed25519`, format de clé OpenSSH |
| dès qu'un second dépôt en a besoin | tous | générateur de test déterministe sous une fonctionnalité `test-utils`, refusée en production |

## 0. Fonctionnalités par client (0.3.0)

Décision du contrôleur (légèreté, conception N6) : un client ne compile que
les familles qu'il emploie, et n'a à poser, sur `x86_64-unknown-none`, que
les options de moteurs portables de ces familles (conception, §7).

| Client | Fonctionnalités | Crates tirées | Options sur `x86_64-unknown-none` |
|---|---|---|---|
| Géode (`geode-trust`) | `sign`, `hash` | `ed25519-dalek`, `curve25519-dalek`, `sha2`, `subtle`, `zeroize` | `curve25519_dalek_backend="serial"` |
| Géode (`geode-format`, empreinte seule) | `hash` | `sha2`, `subtle`, `zeroize` | aucune |
| Galet, mise à jour du système | `sign`, `hash` | comme Géode | `curve25519_dalek_backend="serial"` |
| Obsidienne (`obsidienne-format`) | `password`, `kdf`, `aead`, `random`, `hash` | `argon2`, `hkdf`, `chacha20poly1305`, `sha2`, `subtle`, `zeroize` | `poly1305_backend="soft"`, `chacha20_backend="soft"` |
| Ardoise (prévu) | `aead`, `kdf`, `random` | `chacha20poly1305`, `hkdf`, `sha2`, `zeroize` | `poly1305_backend="soft"`, `chacha20_backend="soft"` |
| comptes, `vaultd` (prévu) | `password`, `kdf`, `aead`, `random`, `hash` | comme Obsidienne | comme Obsidienne |

Obsidienne prend aussi `hash` (écart à l'exemple du contrôleur, qui ne
citait que `password`, `kdf`, `aead` et `random`) : son format compare des
empreintes SHA-256 à temps constant (anti-retour, pièces jointes).
`check.sh` construit, teste et documente chaque famille seule, le socle
seul, toutes ensemble et chacune des combinaisons de Géode et d'Obsidienne.

## 1. Géode : signatures et hachage par blocs

**Fait à 0.2.0** : module `sign` et `digest::Sha256Stream`, avec les choix
N3 à N5 de la [conception](conception.md#10-décisions). Reste : l'empreinte
par arbre.

**Marche à suivre pour Géode (bascule sur Onyx 0.3.0).**

1. Dépendance, dans le `Cargo.toml` de l'espace de travail :
   `onyx-crypto = { git = "https://github.com/silex-forge/onyx", rev = "<SHA de v0.3.0>", default-features = false, features = ["sign", "hash"] }` ;
   le SHA dans un fichier `onyx.rev`, recoupé par la porte de qualité avec
   `Cargo.toml` et la ligne `source = "git+…?rev=SHA#SHA"` de `Cargo.lock`
   (modèle : l'étape « révision d'Onyx » du `check.sh` d'Obsidienne).
   `geode-format` peut prendre `features = ["hash"]` seul : il ne tire alors
   que `sha2`, `subtle` et `zeroize`, ce qui ferme la question du coût
   soulevée à 0.2.0. Vérifier par `cargo tree` que les versions ne bougent
   pas (`ed25519-dalek` 3.0.0, `curve25519-dalek` 5.1.0, `sha2` 0.11.3).
2. Sur `x86_64-unknown-none`, la seule option exigée est
   `--cfg curve25519_dalek_backend="serial"` (celle que Géode pose déjà) ;
   sans elle, `onyx-crypto` s'arrête avec la marche à suivre.
3. `geode-trust` : `onyx_crypto::sign::PublicKey::from_ed25519(bytes)` à la
   place de `ed25519_key()` ; dans `verify()`,
   `onyx_crypto::sign::verify(&cle, &GEODE_SIGNATURE, message, &Signature::from_ed25519(sig))`,
   avec `const GEODE_SIGNATURE: Domain = Domain::new(b"geode.signature.v1");`
   et le message de rôle que Géode construit déjà ; la moitié
   post-quantique reste chez Géode tant qu'Onyx n'en a pas. Les domaines
   dynamiques de Géode (`publisher/<nom>`) ne deviennent pas des `Domain` :
   le domaine reste statique, le rôle et le nom vont dans le message que
   Géode encadre (relecture S-5) ; pas de `Box::leak`, pas de signature nue
   (elle n'est plus offerte).
4. Fabrique de test : `SigningKey::from_seed(&Key32::from_bytes(graine))`
   puis `sign(&GEODE_SIGNATURE, &msg)` ; `SigningKey::random` demanderait en
   plus `random`, inutile à Géode.
5. Tests : les signatures changent d'octets (encadrement du domaine) ; les
   vecteurs RFC 8032 et Wycheproof sont dans Onyx et peuvent quitter Géode ;
   ajouter les cas de torsion et `y + p`, désormais refusés.
6. CHANGELOG, `docs/dependencies.md`, mutations et fuzzing de Géode
   repassés.

**Signatures Ed25519.** Géode vérifie les métadonnées et les paquets ; Galet
et la mise à jour du système vérifieront les images. Crate : `ed25519-dalek`,
à la version que Géode emploie déjà (3.0.0, sur `curve25519-dalek` 5.1.0).
Exigences :

- vérification **stricte** (`verify_strict`) : refus des points de petit
  ordre, des encodages non canoniques de la clé, de `R` et de `S` (`S` hors
  de `[0, ℓ)`) ; un choix figé par des vecteurs de cas limites, car
  RFC 8032, ZIP-215 et les implémentations divergent sur ces cas ;
- `VerifyingKey` copiable (publique) ; `SigningKey` effacée, ni `Clone` ni
  `Debug` qui montre ;
- séparation de domaine : le message signé commence par un `Domain`, pour
  qu'une signature d'un usage ne vaille jamais pour un autre ;
- interface **hybride** dès le départ : une signature n'est valide que si
  toutes ses moitiés le sont ; la place de la moitié post-quantique est
  réservée et absente, faute d'implantation Rust auditée à ce jour (Géode
  vise SLH-DSA-SHA2-128s) ;
- pas de vérification par lot au départ (sa sémantique diffère de la
  vérification stricte une à une).

**Hachage par blocs.** SHA-256 en flux (`update` puis `finalize`), pour
hacher un paquet sans le tenir en mémoire. Plus tard, une empreinte par
arbre (Merkle par bloc) pour vérifier une partie sans tout lire : avec
SHA-256 sous domaine, ou BLAKE3 (`no_std`, sans C) si un arbre natif est
voulu ; une seule fonction d'empreinte par usage.

## 2. Galet et la mise à jour du système

Mêmes vérifications que Géode (§1), sur la cible sans `std` : la garde des
moteurs portables (conception, §7) s'applique.

## 3. Ardoise : chiffrement par étendue

Ardoise chiffre les fichiers par utilisateur, étendue par étendue.
Demandes : `seal_detached` / `open_detached` **sur place**, sans allouer,
étiquette de 16 octets rangée à part dans le pointeur de l'étendue.

### 3.1 Nonce : **décidé** — aléatoire, rangé dans le pointeur

**Décision du contrôleur (2026-12-11), sur le dossier de 0.2.0** : chaque
chiffrement d'étendue tire un nonce XChaCha20 de 24 octets frais, rangé
dans le pointeur de l'étendue avec l'étiquette (construction A ci-dessous).
*Raison* : l'unicité ne dépend que de l'aléa (collision négligeable même
après 2^64 écritures), d'aucune garantie de non-réécriture d'Ardoise : une
panne entre l'écriture des données et la validation du superbloc, un retour
à un instantané ou à un ancien superbloc, une image de disque copiée ou un
bogue ne peuvent pas faire réutiliser un nonce. *Coût* : 24 octets de nonce
par pointeur (40 avec l'étiquette) ; un tirage d'aléa par étendue écrite,
donc une écriture refusée quand la source d'aléa refuse (jamais un nonce
faible).

Interface **livrée en 0.17.0** : `aead::seal_detached(key, Nonce, aad, buf) ->
Tag` et `aead::open_detached(key, &[u8; 24], aad, buf, &Tag)`, sur place,
sans allocation, avec le même `Nonce` qu'aujourd'hui (tiré de l'aléa, ni
`Clone` ni `Copy`, consommé), donc la même impossibilité de réutilisation ;
en cas d'échec d'authentification, le tampon est remis à zéro avant le
retour, pour qu'aucun clair non authentifié ne survive. Une sous-clé par
fichier (`hkdf_sha512` sous domaine, avec l'identifiant du fichier) limite
la portée d'une faute à un fichier. Vecteurs : Wycheproof XChaCha20-Poly1305
(déjà versé, 0.3.0) rejoué sur la version détachée : `seal` et `open` sont
écrits sur `seal_detached` et `open_detached`, si bien que chaque vecteur
passe par la forme détachée. Mesures : §3.3.

Constructions écartées, pour mémoire :

| Construction | Unicité | Coût |
|---|---|---|
| A. Nonce aléatoire de 24 octets rangé dans le pointeur (**retenue**) | ne dépend que de l'aléa | 24 octets par pointeur ; un tirage par écriture |
| B. Nonce dérivé : `époque (16 octets aléatoires tirés au montage) ‖ génération (compteur en mémoire, monotone pendant le montage)` | sûre tant que le compteur ne recule pas pendant un montage et que deux montages simultanés de la même image sont exclus | 8 octets de génération et une référence d'époque ; repose sur deux garanties d'Ardoise, ce que la décision évite |
| C. AES-256-GCM-SIV (RFC 8452) | une réutilisation ne révèle que l'égalité de messages identiques | deux passes ; AES sans AES-NI sur la cible sans `std` ; nouvelle primitive et crate sans audit connu |

### 3.2 Noms de fichiers : besoin d'Ardoise, construction à proposer

Ardoise devra chiffrer aussi les noms de fichiers (le format v2 d'Ardoise en
réserve la place). Rien n'est écrit dans Onyx ; deux constructions sont
proposées, à trancher avec l'écrivain d'Ardoise. Dans les deux cas : sous-clé
de noms par répertoire (`hkdf_sha512` sous un domaine propre, avec
l'identifiant du répertoire en contexte), identifiant du répertoire dans les
données associées (un nom chiffré ne se déplace pas d'un répertoire à
l'autre), et longueur du nom **bourrée** à une classe fixe (par exemple 32,
64, 128 ou 256 octets) pour ne pas trahir la longueur exacte.

| Construction | Ce qu'elle révèle | Ce qu'elle coûte |
|---|---|---|
| D. Chiffrement déterministe authentifié résistant au mauvais usage (AES-SIV, RFC 5297, ou AES-GCM-SIV à nonce fixe sous la sous-clé du répertoire) | l'égalité de deux noms sous la même sous-clé et les mêmes données associées : dans un répertoire où un nom est unique, qu'un nom disparu puis recréé est le même (deux images du disque comparées) ; la classe de longueur | 16 octets par nom (vecteur synthétique) ; une nouvelle primitive, AES, sans AES-NI sur la cible sans `std` (moteur portable lent, sans gravité sur des noms courts) et peut-être sujet au même plantage de rustc que `poly1305` ; crates `aes-siv` et `aes-gcm-siv` sans audit publié connu ; recherche directe par le nom chiffré (index trié sur le chiffré, sans tout déchiffrer) |
| E. Nonce stocké : XChaCha20-Poly1305 à nonce aléatoire de 24 octets, rangé avec le nom (l'interface d'aujourd'hui) | rien au-delà de la classe de longueur, tant qu'il n'y a pas d'index ; si Ardoise veut chercher un nom sans tout déchiffrer, il lui faut une étiquette de recherche déterministe (par exemple 16 octets de `hkdf_sha512` sous un domaine d'index, avec le nom en contexte), qui révèle alors la même égalité que D | 40 octets par nom (nonce et étiquette), 56 avec une étiquette de recherche ; un tirage d'aléa par création ou renommage ; aucune nouvelle primitive ni crate : seulement `aead`, `kdf` et `random`, déjà vérifiés |

**Proposition** : E, parce qu'il ne demande ni AES ni crate nouvelle et ne
révèle rien de plus que D, au prix de 24 à 40 octets par nom ; D seulement
si la place par entrée de répertoire compte plus que l'ajout d'une primitive
non auditée. La sous-clé par répertoire et le bourrage valent pour les deux.

**Question ouverte** : faut-il des clés typées par usage (une clé
d'étendue ne pouvant servir qu'à chiffrer des étendues, une clé de noms
qu'à chiffrer des noms) ? Cela fermerait la confusion de clés (conception,
§5.3) au prix d'un type par usage.

### 3.3 Mesures (0.17.0)

`examples/banc.rs`, en profil optimisé, sur la machine de mesure (x86_64,
quatre cœurs partagés avec d'autres travaux, charge ≈ 5 : **les débits
varient du simple au double d'une passe à l'autre**, les fourchettes
ci-dessous sont celles de quatre passes). Moteurs portables
(`--cfg chacha20_backend="soft" --cfg poly1305_backend="soft"`, ceux de la
cible nue de Silex), sans SIMD et sans instruction AES, dont XChaCha20-Poly1305
n'a pas l'usage :

| Grandeur | 0.16.1 (balayage par octets) | 0.17.0 (par mots) |
|---|---|---|
| `scrub_stack` seul (48 Kio) | 7,3 µs | 3,3 à 3,8 µs |
| tirage d'un nonce (balayage compris) | 8,3 µs | 4,2 à 4,7 µs |
| `open_detached`, 512 octets | 9,3 µs | 5,8 à 7,7 µs (balayage : 43 à 65 %) |
| `open_detached`, 4 Kio | 15,5 µs | 10,6 à 21 µs (balayage : 18 à 31 %) |
| `open_detached`, 64 Kio | 135 µs | 107 à 292 µs (balayage : 1 à 3 %) |
| débit, 1 Mio | 500 Mio/s | 240 à 500 Mio/s |
| `hkdf_sha512` (sous-clé) | 9,6 µs | 3,0 µs |
| Argon2id, 64 Mio, t = 3, p = 1 | 136 ms | 129 à 250 ms |

Avec les moteurs détectés à l'exécution (SIMD), le débit atteint 580 à
610 Mio/s sur 64 Kio et 1 Mio.

**Le balayage ne domine plus à partir de 4 Kio** ; il reste la moitié d'une
opération sur 512 octets. Il n'est pas réduit davantage : la zone de 48 Kio
est le double de la plus grande profondeur mesurée **en profil de test**
(`chacha20poly1305` : 20 160 octets ; 3 912 en profil optimisé). Une zone
par profil (par exemple 24 Kio sous `--release`) reposerait sur
`debug_assertions`, qui ne dit pas le niveau d'optimisation : un profil
non optimisé sans assertions aurait la petite zone et les grands cadres.
Ce serait affaiblir l'effacement pour 1,7 µs.

## 4. Comptes : hachage de mot de passe stockable

`accountd` vérifie les mots de passe des sessions. Demandes :

- hachage **stockable** avec ses paramètres versionnés : encodage PHC
  (`$argon2id$v=19$m=…,t=…,p=…$sel$empreinte`) ou format binaire figé, à
  trancher ;
- vérification à temps constant ;
- remontée des paramètres : la vérification dit si l'empreinte est sous les
  paramètres courants, pour réhacher à la connexion ;
- mêmes planchers qu'aujourd'hui (64 Mio, t = 3) ; le barème de délais de
  refus reste dans `accountd`.

Pour `accountd` et `vaultd` aussi : dérivation de longueur choisie
(`hkdf_sha512_into(&Domain, …, out)`), et enveloppe de clé générique
(XChaCha20-Poly1305 sur 32 octets, données associées imposées).

**Question ouverte** : Argon2id mono-fil sur Silex ; les défauts (256 Mio,
t = 3, p = 4) sont à remesurer sur la machine cible (question Q15
d'Obsidienne).

## 5. TLS

Géode exige TLS (étape 7). Onyx n'en fournirait que les primitives :
X25519 (`x25519-dalek`), AES-128-GCM et AES-256-GCM (`aes-gcm`, audité par
NCC Group en 2020 sur une version ancienne, à vérifier), ChaCha20-Poly1305 à
nonce de 12 octets (RFC 8446), HKDF-SHA-256 et SHA-384, ECDSA P-256 en
vérification (`p256`), RSA en vérification seulement si les certificats
l'exigent (`rsa`, avis RUSTSEC-2023-0071 : jamais en déchiffrement ni en
signature). La pile elle-même (`rustls` sans `ring` ni `aws-lc-rs`, qui
tirent du C, ou une pile minimale) est une question ouverte de Géode.

## 6. SSH

Agent SSH d'Obsidienne (O.6), puis un client : signature `ssh-ed25519` par
le §1, format de clé OpenSSH (`ssh-key`, sans audit, ou un décodage strict
écrit pour Onyx). L'agent ne fait que signer ; il n'exporte jamais la clé.
ECDSA P-256 à discuter.

## 7. Pour tous

- **Générateur de test** : un générateur déterministe exporté sous une
  fonctionnalité `test-utils`, pour cesser de recopier `Fixed` et `Exact` dans
  chaque dépôt ; `check.sh` des clients vérifie par `cargo tree` que la
  fonctionnalité n'est jamais activée hors des tests.
- **L'aléa du système** est un adaptateur `rt::random` côté Silex, pas
  dans Onyx.
- **Primitives nues** : privées et de test seulement depuis 0.4.0 ; TLS
  apportera de vraies enveloppes de ChaCha20-Poly1305 à 12 octets et de
  HKDF-SHA-256.
