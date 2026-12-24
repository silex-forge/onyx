# Onyx

**La couche cryptographique commune de Silex.** L'onyx est la pierre dans
laquelle on gravait les sceaux : Onyx scelle, dérive et vérifie pour tout le
système. Silex est un système d'exploitation écrit en Rust, à micro-noyau ;
ses projets portent des noms de pierres et vivent sous
[`silex-forge`](https://github.com/silex-forge).

**État : 0.18.0 — suites de la relecture de sécurité du 2026-12-24,
avec une rupture d'interface (famille `tls` et `onyx-rustls` seulement) :
le pont HKDF d'`onyx-rustls` s'arrête au lieu de rendre un bloc vide, une
étiquette HMAC (`tls::hash::MacTag`) ne se compare plus par `==`, une clé
ECDSA compressée est refusée, et l'exigence faite à la source d'entropie
de TLS est écrite sur `SharedEntropy`. 0.17.0 : scellement détaché, sur place, pour Ardoise :
`aead::seal_detached` chiffre le tampon de l'appelant sans allouer et rend
l'étiquette à part, `aead::open_detached` le déchiffre sur place et le
remet à zéro s'il refuse ; `seal` et `open` passent désormais par eux.
Balayage de pile deux fois plus rapide (même zone, écrite par mots de 64
bits), et banc de mesure (`examples/banc.rs`). 0.16.1 : tests allégés sous Miri seulement, pour tenir loin du
plafond de 600 s de la CI, et limite de `sha2` sur la cible nue écrite
(`sha2_backend="soft"`). 0.16.0 : `onyx-rustls`, nouvelle crate du dépôt, branche `rustls`
0.23 (TLS 1.3 seulement) sur les seules primitives d'Onyx : trois suites,
X25519, vérification des signatures des certificats (chemins par
`rustls-webpki`), aléa du générateur d'Onyx, aucune clé privée ; une
poignée de main réelle par suite, client et serveur `rustls` en TCP
local, le prouve sur l'hôte. 0.15.0 y a mis les primitives de TLS 1.3,
sous la fonctionnalité `tls` : X25519, AES-128-GCM, AES-256-GCM et
ChaCha20-Poly1305 à nonce dérivé du numéro d'enregistrement, SHA-256,
SHA-384, HMAC et HKDF, et la seule vérification des signatures des
certificats (ECDSA P-256 et P-384, Ed25519, RSA PKCS#1 v1.5 et RSA-PSS de
2 048 à 8 192 bits). 0.14.0 y a mis les primitives anciennes que WPA2
impose (SHA-1, HMAC-SHA1, PBKDF2-HMAC-SHA1, AES key wrap), sous `legacy`,
pour le Wi-Fi de Tourmaline. La seconde relecture
adverse a été corrigée de 0.8.0 à 0.13.0 : générateur déterministe interne (0.8.0), paramètres d'Argon2id
bornés par construction (0.9.0), vérification stricte des signatures prouvée
(0.10.0), sel de HKDF encadré, ce qui **change tous les octets dérivés**
(0.11.0), un seul mécanisme d'effacement de la pile et une zone réécrite
mesurée (0.12.0), contrôle « aucun C » étendu aux crates locales et porte
de qualité mise elle-même à l'épreuve (0.13.0). La première
relecture a été corrigée de 0.4.0 à 0.7.1.** Onyx est sorti, avec son historique, du dépôt du
coffre de mots de passe [Obsidienne](https://github.com/silex-forge/obsidienne),
son premier client (0.1.0) ; 0.2.0 a ajouté les signatures et le hachage par
blocs dont le répertoire d'applications Géode a besoin ; 0.3.0 l'a découpé en
fonctionnalités Cargo, aucune par défaut, et a rejoué les vecteurs de
Wycheproof ; 0.4.0 change les octets de toute dérivation et de toute
signature (rupture voulue, avant qu'un client ne les fige). Ce n'est pas une
bibliothèque prête pour la production.

## À lire avant tout : l'état d'audit

**Aucune des primitives Rust qu'Onyx enveloppe n'a d'audit publié à sa
version employée.** Les seules exceptions sourcées portent sur des versions
anciennes : `chacha20poly1305` a été audité par NCC Group en 2020, sur la
série 0.3 (Onyx emploie la 0.11) ; `curve25519-dalek` a été audité par
Quarkslab en 2019, sur la série 1.x (Onyx emploie la 5.1.0, sous
`ed25519-dalek` 3.0.0) ; `aes-gcm`, `ghash` et `polyval` l'ont été par NCC
Group en 2020, dans le même rapport que `chacha20poly1305`, sur des séries
anciennes ; `crypto-bigint` par NCC Group (son README note que le code a
beaucoup divergé depuis) ; `rsa` en 2019, sur une version ancienne, et son
README écrit que des failles trouvées depuis, dont le canal temporel
« Marvin » des opérations à clé privée (RUSTSEC-2023-0071), sont corrigées
dans la série 0.10 qu'Onyx emploie, qui n'en appelle d'ailleurs que la
vérification. `p256`, `p384` et `ecdsa` disent dans leur README n'avoir
jamais été audités. `argon2`, `hkdf`, `sha2`, `subtle`, `zeroize`,
`ed25519-dalek` 3.0.0, et depuis 0.14.0 `sha1`, `hmac`, `pbkdf2`, `aes` et
`aes-kw`, n'ont, à notre connaissance, aucun audit publié. Onyx lui-même
n'a jamais été audité par un tiers. Son code propre (0.17.0) a été relu en
entier le 2026-12-24 par un relecteur indépendant du projet, en lecture
seule : aucun défaut grave ni moyen, trois mineurs et trois points à
vérifier, tous tranchés en 0.18.0 (voir la
[conception, N14](docs/design/conception.md#n14--suites-de-la-relecture-de-sécurité-du-2026-12-24-0180)) ;
ce n'est pas un audit publié, et les primitives des dépendances n'y ont
été lues que par extraits.

`onyx-rustls` (0.16.0) tire en plus cinq crates : `rustls` 0.23.49 (le
protocole, sans fournisseur ni `std`), `rustls-webpki` 0.103.17 (chemins
de certificats), `rustls-pki-types` 1.16.0, `untrusted` 0.9.0 et
`once_cell` 1.21.4. `rustls` porte dans son dépôt un seul rapport d'audit,
`audit/TLS-01-report.pdf` (Cure53, 2020), sur une série ancienne ; les
quatre autres n'ont, à notre connaissance, aucun audit publié. `rustls`
interdit `unsafe` ; `rustls-webpki` et `untrusted` n'en contiennent
aucun ; `rustls-pki-types` en a deux blocs, `once_cell` ceux de ses
cellules atomiques (`race`). Aucune ne contient de C.

Ce qui compense, sans remplacer un audit :

- versions **figées exactement** (`=X.Y.Z`) et `Cargo.lock` versionné ;
- vecteurs officiels (RFC 8439, draft XChaCha A.3.1, RFC 5869, RFC 9106,
  RFC 8032, FIPS 180-4, RFC 2202, RFC 6070, RFC 3394, IEEE 802.11 annexe
  J.4, RFC 7748, RFC 4231, et la poignée de main de RFC 8448 § 3 : secret
  ECDHE, calendrier de clés, enregistrement `Finished` du client chiffré
  au bit près) et cas limites connus d'Ed25519 ;
- vecteurs de **Wycheproof** (Ed25519, XChaCha20-Poly1305, HKDF-SHA-256,
  SHA-384 et SHA-512, HMAC-SHA1, PBKDF2-HMAC-SHA1, AES key wrap, et depuis
  0.15.0 AES-GCM, ChaCha20-Poly1305, X25519, HMAC-SHA-256 et SHA-384, ECDSA
  P-256 et P-384, RSA PKCS#1 v1.5 et RSA-PSS : 5 865 vecteurs, tous jugés),
  copiés avec leur provenance ; trois écarts, voulus et vérifiés : les clés
  Ed25519 de petit ordre ou à torsion, l'enveloppe d'une clé de 8 octets
  (que la RFC 3394 exclut) et le secret X25519 nul (que RFC 8446 § 7.4.2
  interdit), que Wycheproof dit « acceptables », sont refusés ; les nonces
  AES-GCM et ChaCha20-Poly1305 d'une autre longueur que 12 octets et
  AES-192, que TLS 1.3 n'emploie pas, sont hors du type et comptés à part ;
- vecteurs indépendants, engendrés une fois hors du dépôt par OpenSSL et la
  référence C d'Argon2, dont la provenance est écrite dans chaque fichier ;
- fuzzing déterministe, mutations, Miri.

**Un audit est exigé avant toute version 1.0.**

## Ce qu'Onyx garantit par construction

- **Un nonce ne sert qu'une fois** : `aead::Nonce` ne naît que d'un tirage
  de 24 octets du générateur d'Onyx, ne se copie ni ne se clone, et `seal`
  le consomme ; le réutiliser ne compile pas.
- **Deux tirages d'un même processus ne sont jamais identiques, même si la
  source d'entropie se répète** : tout tirage (clé, nonce, graine de
  signature) passe par `rng::Generator`, un générateur déterministe
  (ChaCha20 à effacement rapide de la clé, la construction d'`arc4random`
  d'OpenBSD, décrite dans le module `rng`), réensemencé depuis la source à
  chaque tirage, dont l'état avance à chaque sortie et qui porte un numéro
  unique dans le processus. Aucune sortie n'est la réponse de la source
  telle quelle. `tests/alea.rs` rejoue les six sources faibles de la
  seconde relecture, dont celle qui alterne deux réponses : mille clés et
  quatre mille tirages, tous différents (depuis 0.8.0).
- **Sans source, refus** : chaque tirage redemande 32 octets à la source et
  rend une erreur si elle refuse ; il n'y a aucun repli sur l'état du
  générateur.
- **La séparation de domaine est obligatoire et sans ambiguïté** : toute
  dérivation HKDF nomme un `Domain`, et chaque morceau (étiquette, sel,
  contexte, matière d'entrée) est précédé de sa longueur ; deux domaines,
  deux sels, deux contextes ou deux découpages différents ne donnent jamais
  la même entrée HKDF, même quand un tiers choisit une partie du contexte
  (depuis 0.4.0) ou le sel (depuis 0.11.0 : HMAC confond `"sel"` et
  `"sel\0"`, et un sel de plus de 128 octets avec son SHA-512 ; le sel est
  donc répété, encadré, dans `info`). Une matière d'entrée sans aucun octet
  est refusée : une clé qui ne dépend d'aucun secret n'en est pas une. Un
  domaine vide ne se construit pas : `Domain::new` le refuse à la
  compilation, `Domain::try_new` par une erreur ; aucun des deux ne panique.
- **Aucune primitive nue n'est offerte** : ChaCha20-Poly1305 à nonce choisi,
  signature Ed25519 sans domaine et Argon2id sous les planchers n'existent
  que dans la construction de test d'Onyx, pour rejouer les vecteurs
  publics ; un test de compilation prouve qu'un client ne peut pas les
  nommer (depuis 0.4.0).
- **Les clés s'effacent et ne s'impriment pas** : `Key32`, `Key16`,
  `SigningKey` et `SecretBytes` vivent sur le tas dès leur création (les déplacer ne copie
  qu'un pointeur), sont effacées à la libération sur toute leur capacité,
  ne sont ni `Clone` ni `Copy`, et leur `Debug` ne montre que leur forme.
- **La pile morte est réécrite, et c'est mesuré dans les deux profils** :
  chaque opération qui touche un secret passe par un seul mécanisme
  (`secret::scrubbed`) : le travail dans un cadre à part, puis `scrub_stack`,
  qui réécrit 48 Kio de pile (`SCRUB_BYTES`), au moins le double de ce que
  la plus gourmande des primitives écrit, mesuré par un test dans les deux
  profils. *Coût* : chaque opération demande 48 Kio de pile en plus de sa
  primitive. *Limite* : une source d'entropie qui emploierait plus de pile
  que cette zone n'est pas couverte. `tests/effacement.rs` lit 64 Kio de pile
  morte après `hkdf_sha512`, `seal`, `open`, `seal_detached`, `open_detached` (0.17.0), `argon2id`, `Generator::new`,
  `Key32::random`, `SigningKey::from_seed`, `sign`, `pbkdf2_hmac_sha1`,
  `aes128_unwrap`, et depuis 0.15.0 un enregistrement TLS scellé puis
  ouvert, un accord X25519, une dérivation HKDF et un HMAC de `tls`,
  chacune seule, et n'y trouve ni la sortie, ni l'IKM, ni
  le PRK, ni la clé, ni le clair, ni la phrase secrète ou sa clé HMAC
  masquée, ni les
  graines du générateur (même laissées par la source dans sa propre pile),
  ni la clé tirée, ni la graine de signature, son préfixe, son scalaire ou
  le nonce `r`, en profil de test comme en profil optimisé (`--release`),
  sur la machine de mesure (x86_64) ; des témoins montrent que les crates
  nues en laissent (sortie de HKDF, nonce `r` d'Ed25519, clé et clair de
  l'AEAD sans optimisation). `scripts/mutants.py` retire tour à tour le
  mécanisme, chaque appel au mécanisme et les effacements **de sa liste**
  (elle est dans le script ; ce n'est pas « tous ») : chacun est tué dans un
  profil au moins, sauf un, équivalent et dit tel avec sa raison ; le script
  affiche le compte et échoue sur un survivant.
- **Une signature ne vaut que pour son usage, sa clé et son message** :
  vérification Ed25519 stricte (refus des clés non canoniques, de petit
  ordre ou à composante de torsion, de `S` et de `R` non canoniques), sous
  un `Domain` obligatoire ; forme hybride, où une signature n'est valide que
  si toutes ses moitiés le sont (la moitié post-quantique a sa place,
  vide tant qu'aucune implantation Rust auditée n'existe). La stricteté de
  la vérification a sa preuve : une signature à `R` neutre, que le
  détenteur de la clé sait fabriquer et que la vérification ordinaire
  d'`ed25519-dalek` accepte, est refusée (test et cible de fuzzing, qui
  échouent tous deux si `verify_strict` devient `verify`).
- **Les comparaisons de secrets sont à temps constant** (`digest::ct_eq`,
  la vérification d'une étiquette HMAC-SHA1 tronquée, et celle d'une
  étiquette HMAC de TLS, entière seulement).
- **Un nonce d'enregistrement TLS ne se choisit pas** : il vaut `iv ⊕
  numéro` (RFC 8446 § 5.3) ; seul `tls::record::RecordSealer` fait naître
  un `RecordNonce`, au numéro qui suit, sans retour en arrière ni saut ni
  retour à zéro après 2⁶⁴ − 1 ; le nonce ne se copie ni ne se clone, `seal`
  le consomme (le sceller deux fois ne compile pas) et refuse celui d'un
  autre scelleur. `RecordOpener` n'ouvre que le numéro attendu et n'avance
  qu'après une étiquette juste (depuis 0.15.0).
- **La clé X25519 est éphémère** : elle ne naît que du générateur, ne se
  copie pas, et l'accord la consomme ; un secret partagé nul (clé publique
  de petit ordre) est refusé (depuis 0.15.0).
- **Les signatures des certificats ne sont que vérifiées** : Onyx n'offre
  aucune signature ECDSA ou RSA ni aucun déchiffrement RSA. Une clé RSA de
  moins de 2 048 bits ou de plus de 8 192, ou d'exposant pair ou inférieur
  à 3, est refusée avant tout calcul ; une signature ECDSA n'est lue qu'en
  DER strict ; Ed25519 est vérifié strictement, comme pour `sign` (depuis
  0.15.0).
- **Les primitives anciennes disent pourquoi elles existent** : SHA-1,
  HMAC-SHA1, PBKDF2-HMAC-SHA1 et AES key wrap ne se compilent qu'avec la
  fonctionnalité `legacy`, et chaque appel nomme le protocole qui les impose
  (`legacy::Protocol::Wpa2`, seule variante) ; un protocole de plus est une
  décision d'Onyx. Une étiquette tronquée sous 10 octets, une clé à
  envelopper de moins de 16 octets, PBKDF2 à zéro tour ou sans phrase
  secrète sont refusés ; la PSK sort en `Key32`, la clé désenveloppée en
  `SecretBytes` (depuis 0.14.0).
- **Argon2id ne tourne que sur des paramètres bornés** : il n'existe qu'un
  type de paramètres, `KdfParams`, et qu'un constructeur, qui refuse avant
  tout calcul ce qui sort de 64 à 256 Mio, de 3 ou 4 passes, de 1 à 4 voies ;
  `KdfParams::new(1 Gio, 64, 16)` rend une erreur, que les paramètres soient
  choisis ou lus d'un en-tête (depuis 0.9.0 ; avant, le plafond était un
  chemin facultatif). Une phrase vide est refusée. Coût mesuré plus bas.
- **La mémoire de travail d'Argon2id est effacée** avant d'être rendue à
  l'allocateur ; un test à allocateur espion prouve que la clé ne s'en
  reconstruit plus (depuis 0.5.0).
- `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, **aucun code C** :
  ni crate `-sys`, ni `cc`, `cmake`, `bindgen` ou `pkg-config` dans l'arbre,
  aucune crate qui déclare `links`, et des scripts de construction en liste
  blanche, relus à leur version épinglée (`cpufeatures`, `curve25519-dalek`,
  `proc-macro2`, `quote` : ils n'exécutent que `rustc`). `scripts/aucun-c.py`
  le vérifie pour l'hôte et pour `x86_64-unknown-none`, sur toute crate de
  l'arbre, **locale ou non** (depuis 0.13.0 : une crate locale n'a ni script
  de construction, ni macro procédurale, ni bloc `extern`, ni `#[link]`, ni
  fichier de C), dépendances de construction et de développement comprises,
  et échoue si `cargo` échoue. *Limite* : le contrôle porte sur ces deux
  cibles ; sur aarch64, `cpufeatures` tire `libc`, et le contrôle le
  refuserait.

## Ce qu'Onyx ne garantit pas

- **Les canaux auxiliaires matériels** : consommation, rayonnement, fautes
  provoquées, caches partagés au-delà de ce que les crates employées
  évitent. Le temps constant est celui que promettent les crates, pas une
  mesure.
- **L'audit** : voir plus haut.
- **La qualité de l'entropie** : elle est la responsabilité de qui
  implémente `EntropySource`, sur Silex le service `entropy` du système.
  **Aucun test statistique ne reconnaît une mauvaise source**, et Onyx ne
  le promet pas. Ses contrôles de santé (à la manière de SP 800-90B :
  six octets consécutifs égaux, une même valeur dix fois parmi les
  trente-deux d'une graine, une graine égale à la précédente) ne voient
  qu'une panne franche : rien d'écrit, sortie nulle ou constante, moitié
  du tampon oubliée, deux fois de suite la même réponse. Un compteur, un
  motif de cinq octets répété, cinq octets oubliés, une source prévisible
  d'apparence aléatoire passent, et un test l'écrit. Le générateur rend
  alors des sorties toutes différentes, **pas des sorties imprévisibles** :
  qui connaît les réponses de la source et le numéro du générateur
  recalcule tout.
- **Deux processus clonés** (instantané de machine restauré, `fork`) dont
  la source rejoue les mêmes réponses rendent la même suite : le numéro du
  générateur n'est unique que dans un processus. C'est à la source de ne
  jamais se rejouer.
- **L'effacement au-delà de ce qui est mesuré** : les registres, les zones
  de sauvegarde du processeur, les pages copiées par le système, une autre
  architecture, un autre compilateur ou d'autres options ne sont pas
  mesurés ; la mesure dit l'absence de copie sur une machine et une
  chaîne, pas une propriété du langage. Les tableaux que le client passe
  par valeur (`Key32::from_bytes`) et ses propres variables sont à lui
  (conception, §5.5).
- **L'interopérabilité de `onyx-rustls`** : ses poignées de main sont
  jouées entre deux `rustls` sur ce même fournisseur, faute d'une autre
  pile TLS sans C pour l'autre bout ; les vecteurs de RFC 8448 rejoués par
  les traits de `rustls` et par `onyx-crypto` lèvent l'erreur symétrique,
  pas un essai contre un serveur du monde. Le protocole lui-même est celui
  de `rustls`, non audité à cette version.
- **Le type d'une clé ne dit pas son usage** : une même `Key32` sert de clé
  d'AEAD, de graine Ed25519 ou de sortie de dérivation ; c'est la
  séparation de domaine à la dérivation, pas le type, qui sépare les
  usages.

## Ce qu'il y a dedans (0.18.0)

Chaque famille est une fonctionnalité Cargo ; **aucune n'est active par
défaut**.

| Fonctionnalité | Module | Contenu | Crate tierce |
|---|---|---|---|
| `aead` (active `random`) | `aead` | XChaCha20-Poly1305, nonce à usage unique ; forme attachée (`seal`, `open`) ou détachée, sur place (`seal_detached`, `open_detached`, 0.17.0) | `chacha20poly1305` =0.11.0 |
| `kdf` | `kdf` | HKDF-SHA-512 à domaine obligatoire | `hkdf` =0.13.0, `sha2` =0.11.3 |
| `password` | `argon` | Argon2id v0x13 à paramètres bornés | `argon2` =0.6.0 |
| `hash` | `digest` | SHA-256 d'un tenant ou en flux, comparaison à temps constant | `sha2`, `subtle` =2.6.1 |
| `sign` | `sign` | Ed25519 strict, sous domaine, de forme hybride | `ed25519-dalek` =3.0.0, `curve25519-dalek` =5.1.0 |
| `random` | `rng` | `EntropySource`, fournie par l'appelant ; `Generator` (ChaCha20), d'où sortent clés et nonces | `chacha20` =0.10.2 |
| `legacy` | `legacy` | **pour les protocoles anciens qui les imposent seulement** (WPA2) : SHA-1, HMAC-SHA1 et sa vérification tronquée à temps constant, PBKDF2-HMAC-SHA1, AES-128 et AES-256 key wrap (RFC 3394) | `sha1` =0.11.0, `hmac` =0.13.0, `pbkdf2` =0.13.0, `aes` =0.9.4, `aes-kw` =0.3.1 |
| `tls` (active `random` et `sign`) | `tls` | primitives de TLS 1.3 : X25519 (`kx`) ; enregistrements AES-128-GCM, AES-256-GCM et ChaCha20-Poly1305 à nonce dérivé du numéro (`record`) ; SHA-256, SHA-384, transcription, HMAC (étiquette `MacTag`, sans `==`, 0.18.0), HKDF (`hash`) ; vérification seulement d'ECDSA P-256 et P-384 (clé non compressée seulement, 0.18.0), Ed25519, RSA PKCS#1 v1.5 et RSA-PSS (`verify`) | `curve25519-dalek`, `aes-gcm` =0.11.1, `chacha20poly1305`, `sha2`, `hmac`, `hkdf`, `p256` =0.14.0, `p384` =0.14.0, `ecdsa` =0.17.1, `rsa` =0.10.0 |
| (socle) | `secret` | `Key32`, `Key16`, `SecretBytes`, `Domain`, `scrub_stack`, `CryptoError` | `zeroize` =1.9.2 |

À côté, la crate **`onyx-rustls`** (`no_std` + `alloc`, sans `unsafe`) est
le fournisseur cryptographique (`CryptoProvider`) de `rustls` =0.23.49 :
`TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384` et
`TLS_CHACHA20_POLY1305_SHA256` (enregistrements par `tls::record`, qui
refuse tout numéro hors de l'ordre au lieu de réemployer un nonce), le
groupe X25519, les onze algorithmes de vérification de `tls::verify`
pour `rustls-webpki` et le `CertificateVerify`, l'aléa d'un générateur
d'Onyx neuf par tirage, et un `KeyProvider` qui refuse toute clé privée.
Ni TLS 1.2, ni autre groupe, ni export des secrets de trafic.

**Ce que le fournisseur exige de qui l'emploie** : la `SharedEntropy`
qu'on lui donne doit être la sortie d'un générateur cryptographique,
jamais une source brute. Rien ne s'accumule d'un tirage à l'autre : chaque
aléa et chaque clé X25519 valent exactement ce que vaut la source à cet
instant (l'exigence complète est écrite sur le trait). `RDRAND` seul, ce
que fait la sonde d'essai de Silex, est toléré pour l'essai et **pas
conforme** : avant tout client HTTPS livré, il faut un générateur
persistant ensemencé par plusieurs sources (conception, N14).

Il **arrête le processus** (panique) si `rustls` lui demandait un bloc
HKDF sans clé ou un HMAC sous une clé d'une autre longueur que
l'empreinte : aucune valeur de repli ne serait sûre. Qu'aucun pair ne
puisse y mener tient à une lecture de `rustls` 0.23.49, **à refaire à
chaque changement de version de `rustls`** ; des poignées avec
HelloRetryRequest, changement de clés et reprise par ticket passent sans
arrêt. Onyx ne fournit pas de serveur TLS : qui en monte un répond de son
magasin de sessions (un secret de session vide y mènerait).

Chaque appel à `provider()` perd 32 octets pour de bon (deux `Box::leak`
voulus, que `rustls` impose sans `std`) : l'appeler une fois par
processus. Sous Miri, les essais du fournisseur passent (17 verts, aucun
comportement indéfini) mais ces fuites sont signalées et le code de retour
est 1 ; la crate n'est pas dans la matrice Miri de la CI.

La suite, client par client (chiffrement par étendue pour Ardoise : l'interface
détachée est livrée en 0.17.0 ; hachage de mot de passe stockable
pour les comptes, puis SSH), est dans la
[feuille de route](docs/design/feuille-de-route.md).

### Coût d'Argon2id, et valeurs proposées pour une connexion

Mesuré sur la machine de développement (Intel Core Ultra 9 285H), en profil
optimisé, sur un cœur (`argon2` calcule les voies l'une après l'autre : le
nombre de voies ne change pas la durée). Plus petite de huit mesures ; la
machine portait d'autres travaux, et les plus grandes vont jusqu'à deux fois
et demie plus :

| Paramètres | Durée | Emploi |
|---|---|---|
| 256 Mio, 4 passes, 4 voies | 2,13 s | **plafond** : le plus qu'un en-tête hostile fasse dépenser par essai |
| 256 Mio, 3 passes, 4 voies | 1,52 s | `KdfParams::DEFAULT`, ouverture d'un coffre |
| 128 Mio, 3 passes, 4 voies | 0,77 s | **proposé pour une connexion** (cible : moins d'une seconde) |
| 64 Mio, 3 passes, 1 voie | 0,41 s | plancher ; proposé pour une connexion sur une machine deux fois plus lente |

Ces durées sont celles d'une machine ; rien n'est figé dans Onyx au-delà des
bornes : le client choisit, mesure sur sa cible
(`cargo test --release --test argon_memoire -- --ignored --nocapture`) et
range ses paramètres à côté du sel.

## Employer Onyx

Onyx n'est pas publié sur crates.io. Un client le prend par révision git
exacte, notée dans un fichier de révision que sa porte de qualité recoupe
avec `Cargo.toml` et `Cargo.lock` (c'est ce que fait Obsidienne) :

```toml
onyx-crypto = { git = "https://github.com/silex-forge/onyx", rev = "<SHA complet>", default-features = false, features = ["sign", "hash"] }
```

Les combinaisons de Géode (`sign`, `hash`), d'Obsidienne (`password`,
`kdf`, `aead`, `random`, `hash`) et de Tourmaline (`legacy`, puis
`legacy` et `tls`) sont
construites et testées par `check.sh`, comme chaque famille seule.

**Sur une cible x86_64 sans SSE2** — `x86_64-unknown-none`, et aussi
`x86_64-unknown-uefi` (vérifié en 0.7.1) —, rustc 1.96.0 plante (SIGILL
dans LLVM) en compilant le moteur AVX2 de `poly1305` et le dorsal vectoriel
de `curve25519-dalek`. Le contournement, des moteurs portables, est une option
de compilation que Cargo ne transmet pas d'un dépôt à ses clients. Chaque
client pose dans son `.cargo/config.toml` celles des familles qu'il active,
et seulement celles-là :

```toml
[target.x86_64-unknown-none]   # de même pour [target.x86_64-unknown-uefi]
rustflags = [
    # random (et donc aead)
    "--cfg", 'chacha20_backend="soft"',
    # aead
    "--cfg", 'poly1305_backend="soft"',
    # sign
    "--cfg", 'curve25519_dalek_backend="serial"',
    # legacy : AES (« fixslice », sans table) et SHA-1 logiciels
    "--cfg", 'aes_backend="soft"',
    "--cfg", 'sha1_backend="soft"',
    # tls : aussi chacha20, poly1305, curve25519-dalek et aes ci-dessus
    "--cfg", 'polyval_backend="soft"',
    # hash, kdf, password, sign, tls : SHA-2 logiciel, sans SHA-NI (limite
    # ci-dessous, non exigée par la garde)
    "--cfg", 'sha2_backend="soft"',
]
```

Un client TLS prend `onyx-rustls` à la même révision ; il fournit son
entropie (`SharedEntropy`, sur Silex le service `entropy`) et sa
configuration `rustls`, sans `std` (`ClientConfig::builder_with_details`,
avec sa propre horloge) :

```rust,ignore
static ENTROPIE: ServiceEntropie = ServiceEntropie; // impl onyx_rustls::SharedEntropy
let provider = Arc::new(onyx_rustls::provider(&ENTROPIE));
let config = ClientConfig::builder_with_details(provider, Arc::new(Horloge))
    .with_protocol_versions(&[&rustls::version::TLS13])?
    .with_root_certificates(racines)
    .with_no_client_auth();
```

Il pose sur la cible nue les options de `tls` ci-dessus.

Sans elles, `onyx-crypto` refuse de se construire sur cette cible et affiche
la marche à suivre, au lieu de laisser rustc planter. `hash`, `kdf` et
`password` n'en demandent aucune ; `random` exige le moteur portable de
`chacha20` depuis 0.8.0 (son générateur l'emploie) ; `legacy` ceux d'`aes`
et de `sha1` depuis 0.14.0 ; `tls` ceux de `chacha20`, `poly1305`,
`curve25519-dalek`, `aes` et `polyval` (GHASH) depuis 0.15.0 : ces crates
choisiraient à l'exécution les instructions AES, SHA et de multiplication
sans retenue du processeur, qui emploient des registres vectoriels que ces
cibles ne sauvent pas. Les moteurs logiciels d'AES (« fixslice ») et de
POLYVAL (multiplication « ctmul ») sont à temps constant et sans table.
*Limite* : `sha2` choisit de même à l'exécution les instructions SHA du
processeur (SHA-NI), qui emploient ces mêmes registres, et aucune famille
n'exige encore son moteur logiciel : écart antérieur à 0.15.0, que la
garde ne voit pas. Comme Tourmaline l'a relevé, **`sha2_backend="soft"` est
nécessaire sur la cible nue** pour toute famille qui hache (`hash`, `kdf`,
`password`, `sign`, `tls`) ; cette option **supprime la détection de
SHA-NI à l'exécution** : SHA-256 et SHA-512 y sont calculés en logiciel,
plus lentement, quel que soit le processeur.

## Vérifier

```sh
./check.sh             # tout : documents, fmt, clippy, tests, mutants,
                       # doc, quatorze combinaisons de fonctionnalités
                       # (tests, no_std) et les 256 sous clippy, garde,
                       # onyx-rustls sans std et ses poignées de main,
                       # aucun C, essai de la porte et ses mutants,
                       # fuzzing court, Miri
./check.sh --no-miri   # sans Miri
```

Chaîne stable 1.96.0 (`rust-toolchain.toml`) ; Miri sur la chaîne nocturne
figée `nightly-2026-12-06`. Le banc `onyx-fuzz` rejoue tout échec par sa
graine (`onyx-fuzz <cible> --case GRAINE`). Une étape n'est verte que si
elle a produit tous ses résultats attendus (nombre de tests Miri, de cibles
de fuzzing, de mutants jugés). Sous Miri, un test ignoré n'est pas un test
vert : la porte compte à part les tests exécutés et les ignorés, et exige
pour chaque ignoré une raison écrite dans `scripts/miri-ignores.txt` (six
aujourd'hui, trop longs pour l'interpréteur, joués hors Miri).
`scripts/essai-porte.sh` met la porte à l'épreuve à chaque passage : faux
`cargo`, faux banc de fuzzing, dépôts factices dont une crate locale
compile du C, et de vrais mutants écrits par `scripts/mutants.py` (un
mutant qui ne se construit pas n'est pas compté comme tué).
`scripts/mutants-porte.py` mute à son tour la porte, le script des mutants
et le contrôle « aucun C » (28 mutants) et exige que l'essai voie chacun.
*Limite* : l'essai prouve ce que ses cas jouent, pas davantage.

## Documents

- [Conception](docs/design/conception.md) : interface et fonctionnalités,
  invariants, modèle de menace, effacement, cible sans `std`, vecteurs et
  provenance (Wycheproof et ses écarts), audit, décisions.
- [Feuille de route par client](docs/design/feuille-de-route.md), et ses
  questions ouvertes.
- [Dépendances](docs/dependencies.md) : versions, licences, état d'audit.
- [Journal des versions](CHANGELOG.md).

## Licence

MIT OR Apache-2.0, au choix ([LICENSE-MIT](LICENSE-MIT),
[LICENSE-APACHE](LICENSE-APACHE)) ; voir [NOTICE](NOTICE).
