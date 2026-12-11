# Feuille de route d'Onyx, client par client

Ce qu'il faudra ajouter à Onyx pour chacun de ses clients, dans l'ordre
prévu, avec les questions encore ouvertes. Le §1 est écrit (0.2.0), sauf
l'empreinte par arbre ; le reste ne l'est pas. Chaque ajout suit les règles de la [conception](conception.md#2-règles) :
crate Rust pure vérifiée (audit, `no_std`, aucun C), version figée,
vecteurs officiels, fuzzing, mutations, Miri, et une interface qui rend le
mauvais usage difficile à écrire.

| Version prévue | Client | Ajout |
|---|---|---|
| 0.2.0 (**fait**) | Géode, Galet, mise à jour du système | Ed25519 en vérification stricte et en signature ; SHA-256 en flux |
| 0.3.0 | Ardoise | chiffrement par étendue, étiquette à part, nonce à construction sûre |
| 0.4.0 | comptes (`accountd`), `vaultd` | hachage de mot de passe stockable ; dérivation de longueur choisie ; enveloppe de clé |
| plus tard | TLS (Géode, étape 7) | X25519, AES-GCM, ChaCha20-Poly1305 à 12 octets, HKDF-SHA-256 et SHA-384, vérification P-256 |
| plus tard | SSH (agent d'Obsidienne, client) | signature `ssh-ed25519`, format de clé OpenSSH |
| dès qu'un second dépôt en a besoin | tous | générateur de test déterministe sous une fonction `test-utils`, refusée en production |

## 1. Géode : signatures et hachage par blocs

**Fait à 0.2.0** : module `sign` et `digest::Sha256Stream`, avec les choix
N3 à N5 de la [conception](conception.md#10-décisions). Reste : l'empreinte
par arbre.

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

**Le problème du nonce.** Le nonce aléatoire d'Onyx (I1, I2) suppose que
chaque chiffrement tire 24 octets frais et les range. Ardoise voudrait un
nonce **dérivé** de ce qu'il sait déjà (fichier, étendue, génération), pour
ne rien ranger de plus. Mais un nonce dérivé n'est unique que si ce dont il
dérive ne se répète jamais sous la même clé, et la réutilisation est la
faute la plus grave de ChaCha20-Poly1305 (XOR des clairs révélé, clé de
Poly1305 révélée, donc forgeable).

**Question ouverte (Ardoise)** : Ardoise peut-il garantir qu'aucune
réécriture ne réutilise un nonce ? Un compteur de génération par étendue ne
suffit pas s'il peut revenir en arrière : panne entre l'écriture des données
et la validation du superbloc (la génération N est rejouée avec un autre
contenu), retour à un instantané ou à un ancien superbloc, copie d'une image
de disque, bogue. Onyx propose donc des constructions qui **ne dépendent pas
de cette garantie** :

| Construction | Unicité | Coût |
|---|---|---|
| A. Nonce aléatoire de 24 octets rangé dans le pointeur (l'actuel `aead::Nonce`, en version détachée) | ne dépend que de l'aléa ; collision négligeable même après 2^64 écritures | 24 octets par pointeur (40 avec l'étiquette) ; un tirage d'aléa par écriture, donc une écriture refusée sans entropie |
| B. Nonce dérivé de la naissance du pointeur, avec époque : `époque (16 octets aléatoires tirés au montage) ‖ génération (8 octets, compteur en mémoire, monotone pendant le montage)` | en copie sur écriture, chaque écriture naît dans un nouveau pointeur sous une génération nouvelle ; l'époque fraîche à chaque montage rend sans danger le retour en arrière du compteur sur disque (panne, instantané, image copiée) | 8 octets de génération, souvent déjà dans le pointeur, plus une référence d'époque (une table des époques au superbloc, ou 16 octets par pointeur) ; repose sur un compteur en mémoire monotone pendant un montage, ce qui se teste ; deux montages simultanés de la même image doivent être exclus |
| C. AEAD résistant au mauvais usage : AES-256-GCM-SIV (RFC 8452) | une réutilisation ne révèle que l'égalité de deux messages identiques (même clé, nonce, données associées et clair), sans forge | deux passes sur les données (POLYVAL puis CTR) ; AES sans AES-NI sur la cible sans `std` (moteur portable « fixslice », bien plus lent, et le même risque de plantage que `poly1305` pour le moteur matériel, à vérifier) ; crate `aes-gcm-siv` sans audit publié connu, à vérifier |

**Proposition** : A par défaut, parce qu'il ne dépend que de ce qu'Onyx
garantit déjà ; B si les 24 octets par pointeur coûtent trop, sous un type
distinct (`DerivedNonce`), construit seulement à partir d'une `Epoch` tirée
de l'aléa et d'un compteur que l'on ne peut qu'avancer, pour que le cas
aléatoire reste impossible à réutiliser ; C seulement si Ardoise ne peut
tenir ni A ni B. Dans tous les cas, une sous-clé par fichier (HKDF sous
domaine, avec l'identifiant du fichier) limite la portée d'une faute à un
fichier. À trancher avec l'écrivain d'Ardoise.

**Question ouverte** : faut-il des clés typées par usage (une clé
d'étendue ne pouvant servir qu'à chiffrer des étendues) ? Cela fermerait la
confusion de clés (conception, §5.3) au prix d'un type par usage.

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
  fonction `test-utils`, pour cesser de recopier `Fixed` et `Exact` dans
  chaque dépôt ; `check.sh` des clients vérifie par `cargo tree` que la
  fonction n'est jamais activée hors des tests.
- **L'aléa du système** est un adaptateur `rt::random` côté Silex, pas
  dans Onyx.
- **Retrait des `*_for_vectors`** quand TLS apportera de vrais usages de
  ChaCha20-Poly1305 à 12 octets et de HKDF-SHA-256.
