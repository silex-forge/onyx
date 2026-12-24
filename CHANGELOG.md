# Journal des versions d'Onyx

> **Rupture à connaître avant de mettre à jour** : depuis **0.11.0**, le sel
> de HKDF est encadré et **toutes les clés dérivées par `hkdf_sha512`
> changent** (comme en 0.4.0). Voir l'entrée 0.11.0.

## 0.18.0 — 2026-12-24 · « Relu, tranché »

**Rupture d'interface** (famille `tls` d'`onyx-crypto` et `onyx-rustls`
seulement ; les autres familles ne changent pas) :

- `tls::hash::HmacKey::sign` et `Prk::hmac` rendent un **`MacTag`**
  (nouveau type public) et non plus un `Digest` : `as_bytes()` reste ;
  `==`, `Clone` et `Copy` disparaissent. Un appelant qui range le résultat
  dans un `Digest`, le compare ou le copie ne se compile plus ; pour
  comparer, `HmacKey::verify`.
- `tls::verify::verify_signature` **refuse une clé ECDSA compressée ou
  compacte** (`InvalidKey`) : une clé `02`/`03 ‖ x` qui vérifiait ne
  vérifie plus.
- `onyx-rustls` **arrête le processus** (panique) là où il rendait un bloc
  vide (voir O1).

Aucun client de Silex n'est touché : ni Tourmaline, ni Ardoise, ni
Obsidienne, ni l'assemblage n'appellent ces interfaces, et tous épinglent
Onyx par révision. Cette version s'est d'abord appelée 0.17.1 dans la
branche de travail, jamais publiée sous ce numéro : une rupture
d'interface est une version mineure.

Suites de la relecture de sécurité indépendante du 2026-12-24 (code propre
d'Onyx 0.17.0 lu en entier, en lecture seule : aucun défaut grave ni moyen,
trois mineurs, trois points à vérifier), puis de la relecture du diff des
correctifs (aucun défaut de sécurité ; version, texte de `SharedEntropy`,
essais et rappels demandés). Chaque constat est tranché par la lecture des
dépendances épinglées et par un essai ; rien n'est reporté. Détail et
décisions : conception, N14.

Constat par constat :

- **O1, pont HKDF de `rustls` (vrai, corrigé).** Sans clé pseudo-aléatoire
  (matière d'entrée vide ou bloc d'une autre longueur que l'empreinte,
  refusés par Onyx), `expand_block` rendait un bloc **vide**, et
  `hmac_sign` signait sous toute clé, même vide : un `Finished` que
  n'importe qui calcule. Non atteignable avec `rustls` 0.23.49, mais par
  ses seuls invariants. Désormais le fournisseur **arrête le processus**
  (panique) : `expand_block` sans clé, `hmac_sign` sous une clé d'une
  autre longueur que l'empreinte ; `expand_slice`, qui peut refuser,
  refuse comme avant. Aucune valeur de repli n'est sûre (toute constante
  est calculable par le pair, une étiquette vide égale un `Finished`
  vide) et le pont n'a ni secret ni aléa sous la main. Essais vus rouges
  (quatre « did not panic » contre l'ancien pont), deux mutants.
  **L'inatteignabilité de cet arrêt est une lecture de `rustls` 0.23.49, à
  retracer à chaque changement de version de `rustls`** : c'est écrit à
  côté de l'épingle (`Cargo.toml`), dans les dépendances et dans la
  conception (N14), avec les deux sites d'appel (`key_schedule.rs`,
  lignes 807 et 907) et les conditions (TLS 1.3 seul, aucun PSK externe,
  reprise désactivée sans `std`). Nouveaux essais, en mémoire, pour les
  trois suites : poignée avec **HelloRetryRequest** (un groupe d'essai
  mal nommé force le second `ClientHello`), **changements de clés**
  (KeyUpdate) demandés par les deux bouts, **reprise par ticket** (PSK
  et binder ; possible parce que l'essai prend `rustls` avec `std`)
  suivie d'un changement de clés : tous vont au bout sans arrêt. Côté
  serveur, un chemin non distant reste, et il est dit : un secret de
  session **vide** rendu par le magasin de sessions de l'intégrateur mène
  à l'arrêt (avant : à un binder calculable par tous). Onyx ne fournit
  pas de serveur TLS.
- **O2, étiquette HMAC comparable en temps variable (vrai, corrigé).**
  Nouveau type `tls::hash::MacTag` : ni `PartialEq`, ni `Clone`, ni
  `Copy`, `Debug` muet. `Digest` (empreinte, publique) garde les siens.
  Essai vu rouge (il ne se compilait pas : quatre E0283), documentation
  `compile_fail`, un mutant. L'étiquette n'est pas effacée à la
  libération, et c'est écrit : elle est faite pour être émise.
- **O3, générateur neuf par tirage dans `onyx-rustls` (vrai, voulu ;
  exigence écrite).** Rien ne s'accumule d'un tirage à l'autre : un aléa
  ou une clé X25519 ne vaut que les 64 octets que la source vient de
  rendre et un compteur du processus. Garder un générateur demanderait un
  verrou (donc de l'`unsafe` ou une dépendance), pour un gain mince, les
  aléas de TLS étant publics. L'exigence est écrite sur `SharedEntropy` :
  la sortie d'un générateur cryptographique du système, jamais une source
  brute ni périodique, jamais rejouée, un refus plutôt qu'un repli. Essai
  de caractérisation (source qui alterne deux réponses : aucun tirage
  répété dans le processus) ; pas d'essai rouge possible pour une
  exigence écrite. Le seuil est dit exactement : la force qu'on attend de
  la connexion (128 bits pour X25519 et les suites à clé de 128 bits),
  parce que la force d'un tirage est celle de la source à cet instant.
  **`RDRAND` seul**, ce que fait la sonde d'essai de l'assemblage, est
  **toléré pour l'essai, pas conforme** : c'est un générateur
  cryptographique (`CTR_DRBG` sur AES, réensemencé au plus tard tous les
  511 blocs de 128 bits : guide DRNG d'Intel, révision 2.1, § 3.2.3, relu
  ce jour), mais sa force en bits n'est pas vérifiée ici, il n'est pas
  vérifiable et il est seul. La mention d'un service `entropy`, qui
  n'existe pas, est retirée. **Exigence à tenir avant tout client HTTPS
  livré dans l'image**, écrite en conception (N14) et demandée à
  l'assemblage : générateur persistant, ensemencé par plusieurs sources
  mêlées (`RDSEED`, `RDRAND`, graine sur le volume, gigue), `RDRAND`
  frais à chaque tirage, refus tant qu'il n'est pas ensemencé.
- **ECDSA, points compressés (vrai, corrigé).** `sec1` 0.8.1 lit les
  formes `02`, `03` et `05`, `primeorder` 0.14.0 les décompresse : la clé
  compressée d'un vecteur valide de Wycheproof vérifiait sa signature
  (essai vu rouge). Onyx ne lit plus que `04 ‖ x ‖ y`, sur P-256 et
  P-384 ; un mutant.
- **ECDSA, `s` haut (vrai, voulu ; épinglé).** `NORMALIZE_S = false` pour
  P-256 et P-384 (`ecdsa` 0.17.1). FIPS 186-5 tient `(r, s)` et
  `(r, n − s)` pour valides, 71 des 174 vecteurs valides P-256 de
  Wycheproof ont un `s` haut : les refuser casserait la moitié des
  serveurs, et TLS ne se sert pas d'une signature comme d'un identifiant.
  Nouvel essai : le vecteur à `s` haut et sa jumelle à `s` bas passent.
- **Ed25519, `decompress_rfc8032` et `verify_strict` (sémantique
  confirmée ; rien à corriger).** Lus dans `curve25519-dalek` 5.1.0 et
  `ed25519-dalek` 3.0.0 : encodage canonique exigé de la clé (réencodage
  comparé), `R` et `A` de petit ordre refusés, `R` recalculé comparé
  octet pour octet, `S` canonique (`legacy_compatibility` absente de
  l'arbre). L'essai N9 fabrique en plus l'identité sous ses deux
  encodages non canoniques : refusées.
- **`aes-kw` 0.3.1, comparaison du contrôle d'intégrité (constat précisé ;
  rien à corriger).** Elle n'emploie pas `subtle`, mais compare les huit
  octets comme un seul mot de 64 bits (`kw.rs`), sans s'arrêter au premier
  octet différent ; le code produit pour l'hôte a été désassemblé (une
  comparaison d'un mot avec `0xA6A6A6A6A6A6A6A6`). Seul le résultat se
  voit. Écrit en conception § 5.7.

Non prouvé, et dit : aucun temps constant n'est **mesuré** (lecture et
désassemblage seulement, pour l'hôte et non pour la cible nue) ;
l'implémentation de `SharedEntropy` vit dans l'assemblage, hors de ce
dépôt ; la non-atteignabilité d'O1 repose toujours sur la lecture de
`rustls` 0.23.49, mais n'est plus une condition de sûreté.

Porte : fmt, clippy, tests, mutants (90, dont les quatre nouveaux),
fonctionnalités, `no_std`, aucun C, fuzzing, et Miri d'`onyx-crypto`, par
les commandes de la CI dans un clone neuf, sur la seconde machine ; un
test de plus ignoré sous Miri, avec sa raison
(`ecdsa_high_and_low_s_are_both_accepted` : ECDSA dépasse le plafond de
l'interpréteur, comme les vecteurs de Wycheproof).

Miri et `onyx-rustls` (hors de la matrice de la CI, joué à la main sur les
essais de `fournisseur`) : **17 essais verts, aucun comportement indéfini
signalé, 12 fuites de 16 octets signalées, code de retour 1**. Ce n'est
pas « Miri vert ». Les fuites sont les deux `Box::leak` voulus de
`provider()` (six appels dans ces essais), gardés : sans `std` ni
`unsafe`, rien d'autre ne donne à `rustls` les références `'static`
qu'il exige. `provider()` le dit désormais : 32 octets perdus par appel,
un appel par processus.

## 0.17.0 — 2026-12-22 · « Sceller sur place »

- **`aead::seal_detached(clé, Nonce, aad, tampon) -> étiquette`** : chiffre
  le tampon de l'appelant **sur place**, sans allouer, et rend l'étiquette
  de 16 octets à part (pour Ardoise : rangée dans le pointeur de l'étendue,
  avec les octets du nonce). Même `Nonce` qu'avant : tiré de l'aléa, ni
  `Clone` ni `Copy`, consommé. En cas de refus (`Length`), le tampon est
  laissé tel quel : le clair appartient à l'appelant.
- **`aead::open_detached(clé, nonce, aad, tampon, étiquette)`** : déchiffre
  sur place ; **sur un refus (`Authentication`), le tampon est remis à
  zéro** sur toute sa longueur, pour qu'aucun octet non authentifié n'y
  survive.
- `seal` et `open` sont écrits sur les formes détachées (même
  construction : `chiffré ‖ étiquette`) : les 306 vecteurs Wycheproof
  XChaCha20-Poly1305 à nonce de 24 octets (sur 315) et celui de la draft
  passent donc par elles.
- Essais : `tests/interface.rs` (aller-retour sur place, forme détachée =
  forme attachée coupée, refus de toute modification du chiffré, de
  l'étiquette, des données associées, du nonce ou de la clé avec tampon
  nul, tampon vide authentifié) ; `tests/effacement.rs` (ni clé ni clair
  dans la pile morte après `seal_detached` seul, puis `open_detached`
  seul, dans les deux profils).
- **Balayage de pile deux fois plus rapide, sans rien céder** : la même
  zone de 48 Kio, écrite par mots de 64 bits au lieu d'octets (7,3 µs →
  3,3 µs sur la machine de mesure). Le balayage pesait plus que le
  chiffrement d'une étendue de 4 Kio ; il n'en fait plus que 18 à 31 %.
  La zone n'est pas réduite par profil : `debug_assertions` ne dit pas le
  niveau d'optimisation (feuille de route §3.3).
- **Banc de mesure** `examples/banc.rs` (fonctionnalités `aead`, `kdf`,
  `password`) : débit de l'AEAD détaché de 512 octets à 1 Mio, balayage
  seul, tirage d'un nonce, HKDF, Argon2id au plancher ; avec les moteurs
  portables de la cible nue (sans SIMD ni instruction AES) ou ceux
  détectés à l'exécution. Mesures dans la feuille de route §3.3 : 240 à
  500 Mio/s en portable sur une machine chargée.
- Mutants : le balayage retiré de `seal_detached` ou d'`open_detached`, et
  le tampon non effacé après un refus d'ouverture, sont tués.

## 0.16.1 — 2026-12-19 · « Miri tient dans le plafond de la CI »

- **CI rouge sur 0.16.0** : le job Miri (4 tests à la fois, 600 s au plus
  chacun) dépassait le plafond sur
  `ancien::aes_key_unwrap_refuses_any_modified_bit`. Reproduit sur une
  machine chargée (4 tests Miri à la fois sur 4 cœurs, une boucle de tests
  en release à côté) : ce test, et RSA-PSS, X25519 et XChaCha20-Poly1305
  de Wycheproof, y dépassaient aussi 600 s ; dix autres passaient 250 s.
- **Allégés sous `cfg(miri)` seulement**, chaque test vérifiant la même
  propriété, en entier hors Miri :
  - AES key unwrap : un bit modifié sur 13 (premier avec 8 : chaque
    position dans l'octet), au lieu des 320 ;
  - HMAC-SHA1 tronquée : les longueurs extrêmes (10 et 20 octets), chaque
    octet compris ;
  - XChaCha20-Poly1305 (vecteur de la draft) : un octet modifié sur 5 du
    chiffré, de l'AAD et du nonce, premier et dernier compris ;
  - Ed25519 : clé de la RFC 8032 et témoin laxiste (N9) sur la première
    clé, clés honnêtes de deux scalaires (8 et un grand) ;
  - générateur : longueurs 1 à 19, 100 et 130, refus au-delà de `MAX_DRAW`
    gardé ;
  - Wycheproof : un vecteur sur 25 × 6 pour Ed25519, AES-GCM,
    ChaCha20-Poly1305 et les signatures, × 10 pour X25519, × 3 pour
    XChaCha20-Poly1305, un groupe de clés Ed25519 sur 75, et le seul
    fichier RSA-PSS de 2 048 bits (`cases_thinned`).
- **Lecteur JSON des vecteurs** : sa lecture des chaînes, octet par octet,
  dominait les tests de Wycheproof sous Miri (une centaine de secondes pour
  un fichier de 250 Kio, quel que soit le nombre de vecteurs joués) ; le
  texte sans échappement est désormais repéré huit octets à la fois et
  copié d'un bloc (`plain_run`, essai de chaque position et de chaque
  octet spécial).
- **Mesure après correction**, comme la CI (`check.sh --miri-only
  onyx-crypto`, 4 tests à la fois, 600 s au plus, sur les 4 cœurs plafonnés
  de la machine de développement) : 121 tests verts et 6 ignorés justifiés
  sur 127, en 20 minutes ; sur deux passes, le plus lent entre 198 et
  227 s (XChaCha20-Poly1305 puis X25519 de Wycheproof), aucun au-delà de
  230 s (`ancien::aes_key_unwrap…` sous 80 s). Avec en plus une boucle de tests en release sur les mêmes cœurs
  (mesure faite avant la nouvelle lecture JSON), les tests de Wycheproof
  atteignaient 400 à 530 s : la marge vaut pour la CI, pas pour une
  machine doublement chargée.
- **Limite écrite** (remarque de Tourmaline) : `sha2_backend="soft"` est
  nécessaire sur la cible nue pour toute famille qui hache, et cette option
  supprime la détection de SHA-NI à l'exécution (SHA-2 en logiciel
  seulement) ; ajoutée à l'exemple de `.cargo/config.toml` du README et à
  la conception (§7). La garde ne l'exige pas encore.

## 0.16.0 — 2026-12-19 · « onyx-rustls : TLS 1.3 par rustls, sur Onyx seulement »

- **Nouvelle crate `onyx-rustls`** (`no_std` + `alloc`, `forbid(unsafe_code)`) :
  le fournisseur cryptographique de `rustls` =0.23.49, sans fonctionnalité
  par défaut (ni `std`, ni TLS 1.2, ni `aws-lc-rs`, ni `ring`). Il n'expose
  que les primitives de la fonctionnalité `tls` d'Onyx :
  - suites `TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384`,
    `TLS_CHACHA20_POLY1305_SHA256` : empreinte et transcription par
    `tls::hash`, HKDF directement sur `Prk` (extraction, expansion, HMAC de
    `Finished`), enregistrements par `RecordSealer::nonce_for` et
    `RecordOpener::open` : un numéro hors de l'ordre fait échouer
    l'enregistrement, jamais réemployer un nonce ; une clé refusée donne un
    chiffreur qui échoue toujours (échec fermé) ; les secrets de trafic ne
    sortent pas (`extract_keys` refuse) ;
  - groupe X25519 par `X25519Secret` (secret nul refusé :
    `InvalidKeyShare`) ;
  - vérification des signatures (`SUPPORTED_SIG_ALGS`) : ECDSA P-256 et
    P-384, Ed25519, RSA PKCS#1 v1.5 et RSA-PSS de 2 048 à 8 192 bits, par
    `tls::verify`, pour `rustls-webpki` et le `CertificateVerify` ;
  - aléa : un `Generator` d'Onyx neuf par tirage, ensemencé depuis la
    `SharedEntropy` de l'appelant ;
  - `KeyProvider` qui refuse toute clé privée (Onyx ne signe ni ECDSA ni
    RSA).
- **Preuve sur l'hôte** (`tests/poignee.rs`) : client et serveur `rustls`
  sur ce fournisseur, en TCP sur 127.0.0.1, une poignée de main TLS 1.3 et
  un écho par suite, deux fois (serveur ECDSA P-256 sous une autorité
  Ed25519, serveur Ed25519 sous une autorité ECDSA P-256) ; autorité
  inconnue refusée (`UnknownIssuer`), `CertificateVerify` signé d'une autre
  clé refusé (`BadSignature`). Les certificats d'essai sont écrits en DER
  par l'essai lui-même pendant qu'il tourne, clés tirées de `/dev/urandom` :
  rien sur disque, rien de commité (`rcgen` écarté : sa dépendance `time`
  porte des blocs `extern`).
- **Par les traits de `rustls`** (`tests/fournisseur.rs`) : calendrier de
  clés de RFC 8448 § 3 (secret dérivé, transcription, secret de trafic du
  client, clé, `iv`, clé de `Finished`), refus d'une clé pseudo-aléatoire
  de mauvaise longueur et d'une expansion trop longue, enregistrements dans
  l'ordre seulement (rejeu, saut, falsification, trop court), échec fermé
  d'une clé refusée, X25519, aléa long et distinct de la source, source qui
  refuse, schémas RSA non confondus (vecteurs Wycheproof).
- **Porte** : `onyx-rustls` construit pour `x86_64-unknown-none` et
  `x86_64-unknown-uefi` (dev et release) avec les seuls moteurs portables
  de `tls`, essais en release ; 8 mutants du fournisseur (7 tués, 1
  équivalent dit tel : le contrôle de longueur d'un enregistrement trop
  court, que la conversion de l'étiquette refait) ; « aucun C » sur 76
  crates, `rustls` 0.23.49 ajouté à la liste blanche des scripts de
  construction après relecture (`main` vide sans `read_buf`). Miri reste
  sur `onyx-crypto` : `onyx-rustls` n'a pas d'`unsafe` et ses essais
  ouvrent des sockets.
- **Dépendances** : `rustls` =0.23.49, `rustls-pki-types` =1.16.0
  (et par `rustls` : `rustls-webpki` 0.103.17, `untrusted` 0.9.0,
  `once_cell` 1.21.4) ; état d'audit dans `docs/dependencies.md`.
- README, conception (N13), dépendances, feuille de route et NOTICE à jour.

## 0.15.0 — 2026-12-19 · « Les primitives de TLS 1.3, nonce compté et non tiré »

Ce qu'une pile TLS 1.3 appelle — et rien du protocole — entre dans Onyx,
pour le futur `tourmaline-tls` et le fournisseur `rustls` d'Onyx
(conception N12, d'après le § 8.1 du plan du réseau de Silex). Aucune
interface existante ne change, aucun octet dérivé non plus.

- **Nouvelle famille `tls`** (module `tls`, active `random` et `sign`) :
  - `tls::kx` : **X25519** (RFC 7748). `X25519Secret` ne naît que du
    générateur, ne se copie pas, s'efface ; `agree(self, pair)` la consomme
    (un second accord ne compile pas) et **refuse un secret nul** (pair de
    petit ordre, RFC 8446 § 7.4.2) ;
  - `tls::record` : enregistrements **AES-128-GCM, AES-256-GCM et
    ChaCha20-Poly1305** (nonce de 12 octets, étiquette de 16). **Le nonce
    vaut `iv ⊕ numéro`** (RFC 8446 § 5.3) : `RecordSealer` est seul à faire
    naître un `RecordNonce`, au numéro qui suit (`next_nonce`, ou
    `nonce_for(n)` pour le seul numéro attendu), sans retour en arrière ni
    retour à zéro après 2⁶⁴ − 1 ; le nonce ne se copie ni ne se clone,
    `seal` le consomme (le sceller deux fois ne compile pas) et refuse
    celui d'un autre scelleur. `RecordOpener` n'ouvre que le numéro attendu
    et n'avance qu'après une étiquette juste ; sur refus, le chiffré reste
    tel quel. Nouvelle variante `CryptoError::Sequence` ;
  - `tls::hash` : **SHA-256 et SHA-384** (`hash`, `Transcript` clonable à
    instantanés), **HMAC** (`HmacKey`, vérification de l'étiquette entière
    à temps constant), **HKDF** de RFC 5869 (`Prk` : `extract`, qui refuse
    une IKM vide, `extract_from_zero_ikm`, le zéro du calendrier de TLS
    nommé, `from_okm`, `expand`, qui remet la sortie à zéro sur refus) ;
  - `tls::verify` : **vérification seulement** des signatures des
    certificats et de `CertificateVerify` : ECDSA P-256 et P-384 (SHA-256
    ou SHA-384, clé SEC1, signature DER stricte), Ed25519 (vérification
    stricte de `sign`, message tel quel), RSA PKCS#1 v1.5 et RSA-PSS
    (SHA-256/384/512, sel de la longueur de l'empreinte), clé `RSAPublicKey`
    DER de **2 048 à 8 192 bits**, refusée avant tout calcul sinon. Aucune
    signature ECDSA ou RSA, aucun déchiffrement RSA n'est offert.
- **Crates** épinglées : `aes-gcm` =0.11.1 (AES « fixslice » sans table, ou
  instructions AES ; GHASH par `polyval`, multiplication à temps constant),
  `p256` =0.14.0, `p384` =0.14.0, `ecdsa` =0.17.1, `rsa` =0.10.0
  (`encoding`, `pkcs1v15`) ; `curve25519-dalek`, `chacha20poly1305`,
  `sha2`, `hmac`, `hkdf` déjà présents. État d'audit relu dans les README
  publiés : `aes-gcm`, `ghash`, `polyval` (NCC Group, 2020, séries
  anciennes), `crypto-bigint` (NCC Group, code divergé depuis), `rsa`
  (2019, version ancienne ; RUSTSEC-2023-0071 corrigé en 0.10, opérations
  à clé privée qu'Onyx n'appelle pas), `p256`, `p384`, `ecdsa` (« never
  been independently audited »). Contrôle « aucun C » : `num-traits`
  0.2.19 entre dans la liste blanche des scripts de construction, relu
  (`autocfg` n'interroge que `rustc`) ; 70 crates examinées. Grès n'offre
  aucune primitive : rien n'en est tiré.
- **Cible sans SSE2** : `tls` exige les moteurs logiciels d'`aes`, de
  `polyval` (`--cfg polyval_backend="soft"`, nouveau), de `poly1305` et de
  `chacha20` (et `curve25519-dalek`, par `sign`) ; garde vérifiée par
  `check.sh` sur `x86_64-unknown-none` et `x86_64-unknown-uefi`, construction
  en profil de test et optimisé. *Limite notée* : `sha2` choisit encore à
  l'exécution les instructions SHA du processeur sur ces cibles, faute de
  `sha2_backend="soft"` exigé (écart antérieur, à corriger).
- **Vecteurs** : RFC 7748 § 5.2 et § 6.1 ; RFC 8448 § 3 (secret ECDHE des
  deux côtés, calendrier de clés jusqu'au secret maître, clés et `iv` des
  deux sens, enregistrement `Finished` du client scellé et ouvert au bit
  près par l'interface publique) ; RFC 4231 (cas 2) ; FIPS 180-4 ; RFC 8032
  (TEST 2). Wycheproof, même révision, 4 772 vecteurs de plus (5 865 en
  tout) : AES-GCM (79 acceptés, 54 refusés, 183 hors du type : nonces
  d'autre longueur que 12 octets, AES-192), ChaCha20-Poly1305 (256, 60,
  9), X25519 (487, 31), HMAC-SHA-256 et SHA-384, HKDF-SHA-256 et SHA-384,
  ECDSA (P-256/SHA-256, P-384/SHA-384, P-384/SHA-256), RSA PKCS#1 v1.5
  (2 048 à 4 096 bits) et RSA-PSS. **Troisième écart voulu avec
  Wycheproof** : les 31 secrets X25519 nuls (« acceptables ») sont
  refusés.
- **Effacement** : extension de clé, scellement, ouverture, accord X25519,
  extraction et expansion HKDF, HMAC passent par `scrubbed` ;
  `tests/effacement.rs` mesure la pile morte après `RecordSealer::new`,
  `seal`, `RecordOpener::new` et `open` (ni la clé, ni le clair), après
  `agree` (ni le secret partagé), après `Prk::extract` (ni le PRK), après
  `expand` et un HMAC (ni la matière d'entrée, ni sa clé masquée), avec
  témoins des crates nues ; `aes-gcm` et X25519 entrent dans la mesure de
  profondeur de pile.
- **Porte** : huitième famille, donc 256 combinaisons sous clippy ;
  combinaisons `tls` seule, toutes, et `legacy,tls` (Tourmaline) ; garde ;
  dix-sept mutants de plus (seize tués, un équivalent dit tel avec sa
  raison : l'accord X25519 sans balayage, dont le secret partagé est
  effacé à la main) ; cibles de fuzzing `tls_record` (enregistrement
  changé, numéro décalé, autre clé ou autre `iv` : refusé, sans faire
  avancer l'ouvreur ni toucher au chiffré) et `tls_signature` (Ed25519
  intacte seule acceptée ; octets quelconques en ECDSA et RSA refusés sans
  panique) ; quatre tests `compile_fail` de plus (primitives nues de
  test : scellement et ouverture à nonce choisi, clé X25519 posée, HKDF
  de longueur quelconque) ; sous Miri, deux tests ignorés et justifiés
  (Wycheproof ECDSA, 600 s dépassées même à un vecteur sur 25 ; RSA
  PKCS#1 v1.5, 528 s, trop près du plafond), RSA-PSS, AES-GCM,
  ChaCha20-Poly1305, X25519, HMAC et HKDF y passent.

## 0.14.0 — 2026-12-19 · « Les primitives anciennes, nommées par leur protocole »

Tourmaline (WPA2-Personnel) avait écrit en proposition, dans son dépôt
(`onyx-ajouts`), les primitives qui manquaient à Onyx pour le Wi-Fi. Elles
entrent dans Onyx, à sa façon (conception N11). Aucune interface existante
ne change, aucun octet dérivé non plus.

- **Nouvelle famille `legacy`** (module `legacy`), **seulement pour les
  protocoles anciens qui imposent ces primitives** : SHA-1 (FIPS 180-4),
  HMAC-SHA1 (RFC 2104) et sa vérification d'une étiquette tronquée à
  gauche, de 10 à 20 octets, à temps constant, PBKDF2-HMAC-SHA1 (RFC 8018),
  AES-128 et AES-256 key wrap (RFC 3394). Crates RustCrypto épinglées :
  `sha1` =0.11.0, `hmac` =0.13.0 (celle que `hkdf` tirait déjà), `pbkdf2`
  =0.13.0, `aes` =0.9.4, `aes-kw` =0.3.1.
- **Chaque appel nomme son protocole** : toute fonction de `legacy` exige un
  `legacy::Protocol`, dont la seule variante est `Wpa2` ; un protocole de
  plus est une décision d'Onyx. SHA-1 n'est plus résistant aux collisions,
  rien ne doit le prendre pour une empreinte ordinaire.
- **Les sorties secrètes ont un type** : la PSK sort en `Key32`, la clé
  désenveloppée en `SecretBytes`, la clé de chiffrement de clé est une
  `Key16` (nouveau type du socle : sur le tas, effacée, ni `Clone` ni
  `Copy`, `Debug` muet) ou une `Key32`. Refusés : étiquette tronquée hors de
  10 à 20 octets (`Authentication`), clé à envelopper qui n'est pas un
  multiple de 8 octets d'au moins 16 (`Length`), PBKDF2 sans phrase secrète
  (`EmptyPassphrase`) ou à zéro tour (`KdfParams`, dont le message devient
  « paramètres de dérivation hors bornes »). Contrôle d'intégrité faux au
  désenveloppement : `Authentication`.
- **Cible sans SSE2** : `legacy` exige les moteurs logiciels d'`aes`
  (« fixslice », sans table, à temps constant) et de `sha1`
  (`--cfg aes_backend="soft"`, `--cfg sha1_backend="soft"`) ; sans eux, la
  construction s'arrête avec la marche à suivre. Ces crates choisiraient à
  l'exécution les instructions du processeur, sur des registres vectoriels
  que la cible ne sauve pas. La garde de `check.sh` le vérifie pour
  `x86_64-unknown-none` et `x86_64-unknown-uefi`.
- **Vecteurs** : FIPS 180-4 (dont le million de « a »), RFC 2202 (cas 1, 2,
  3, 6, 7), RFC 6070, IEEE 802.11-2020 annexe J.4.2 (deux PSK, recoupées
  par OpenSSL), RFC 3394 § 4.1 et § 4.6 (`tests/ancien.rs`) ; Wycheproof,
  même révision : HMAC-SHA1 (170), PBKDF2-HMAC-SHA1 (64, par une primitive
  nue de test, dont 16 777 216 tours), AES key wrap (165 : 24 acceptés, 86
  refusés, 55 inexprimables, groupes AES-192). **Second écart voulu avec
  Wycheproof** : envelopper une clé de 8 octets (« acceptable ») est
  refusé, la RFC 3394 exigeant n ≥ 2.
- **Effacement** : PBKDF2, HMAC-SHA1 et les deux sens de l'AES key wrap
  passent par `scrubbed` ; `tests/effacement.rs` mesure la pile morte après
  `pbkdf2_hmac_sha1` (ni la PSK, ni la phrase secrète, ni sa clé HMAC
  masquée) et après `aes128_unwrap` (ni la clé désenveloppée, ni la clé de
  chiffrement de clé), avec témoins des crates nues ; `pbkdf2` et `aes-kw`
  entrent dans la mesure de profondeur de pile (4 552 et 7 528 octets en
  profil de test, sous la moitié des 48 Kio réécrits).
- **Porte** : septième famille, donc 128 combinaisons sous clippy (le
  nombre se calcule désormais depuis la liste des familles) ; combinaisons
  `legacy` seule (Tourmaline) et toutes ; garde de la cible sans SSE2 ;
  huit mutants de plus (tous tués) ; cible de fuzzing `legacy_keywrap`
  (enveloppe mutée ou clé changée : refusée, par sa taille ou son
  intégrité) ; deux tests de plus ignorés sous Miri, justifiés (le million
  de « a » de SHA-1, la PSK de WPA2 à 4 096 tours), et PBKDF2 borné à 64
  tours sous Miri (RFC 6070 à 1 et 2 tours, Wycheproof), tous joués hors
  Miri.

## 0.13.0 — 2026-12-12 · « La porte à l'épreuve »

Seconde relecture adverse, constats importants **N-B** et **N-C**, **M-7**
(incomplet), **N-12** et **N-13**. Aucun octet, aucune interface ne change :
c'est la porte de qualité qui est corrigée. Avec cette version, tous les
constats de la seconde relecture sont traités (0.8.0 à 0.13.0).

- **N-B et M-7, le défaut** : le contrôle « aucun C » écartait de l'examen
  toute crate locale (membre de l'espace de travail, dépendance par chemin)
  par un filtre sur son chemin, et sa liste noire ne regardait que des noms.
  La preuve du relecteur ajoutait une crate locale dont le `build.rs` lance
  `gcc` et `ar` sans la crate `cc`, avec un bloc `extern "C"` : le code C
  était compilé et exécuté, et le contrôle restait vert. Sa première étape
  passait aussi au vert quand `cargo tree` échouait.
- **La correction** : `scripts/aucun-c.py` remplace les deux étapes de
  `check.sh`. Pour l'hôte et pour `x86_64-unknown-none`, il examine chaque
  crate de l'arbre (`cargo metadata`, `cargo tree -e normal,build,dev`),
  **locale ou non** : nom d'une liaison ou d'un outil de construction de C,
  clé `links`, script de construction (liste blanche à version épinglée
  pour le registre ; **jamais** pour une crate locale), macro procédurale
  locale, bloc `extern` de fonctions étrangères, attribut `#[link]`,
  fichier de C, d'assembleur ou d'objet. Tout échec de `cargo` arrête le
  contrôle en erreur. Sur l'arbre réel : 37 crates examinées, dont 2
  locales.
- **N-C, l'essai de la porte, le défaut** : `essai-porte.sh` n'écrivait
  jamais un mutant (son faux `cargo` échouait dès la version non mutée) ;
  le défaut d'origine, « un échec de construction compté comme tué »,
  réintroduit, le laissait vert. Quatre mutants de `porte.sh` sur onze lui
  échappaient (liste Miri en partie illisible, lien symbolique admis par
  `work_file`, `work_file` retiré de la liste et des échecs).
- **La correction** : l'essai lance le vrai `scripts/mutants.py` sur une
  copie factice, avec un faux `cargo` qui reconnaît la source mutée : un
  mutant tué, un mutant qui ne se construit pas (ce n'est **pas** un mutant
  tué : l'essai l'exige), un disque plein, un survivant, un compte de
  résultats faux, une base qui ne se construit jamais ; puis il vérifie
  que les sources sont intactes. Miri est joué sur six faux tests, avec
  liste liée, échecs liés, liste en partie illisible, tests ignorés. Le
  contrôle « aucun C » est joué sur dix dépôts factices (propre, `build.rs`
  qui lance `gcc`, script de construction renommé d'un membre, dépendance
  de construction par chemin qui déclare `links`, bloc `extern`, `#[link]`,
  fichier `.c`, macro procédurale locale, `cargo tree` en échec, verrou
  absent). 44 cas, tous comme attendu.
- **Les mutants de la porte** : `scripts/mutants-porte.py`, nouvelle étape
  de `check.sh`, mute `porte.sh`, `mutants.py` et `aucun-c.py` (28 mutants,
  dont les quatre du relecteur et le défaut N-B lui-même) et exige que
  l'essai échoue sur chacun : 28 vus sur 28. En l'écrivant, trois trous de
  l'essai ont été trouvés et fermés (une fonction de la porte qui sortait
  emportait l'essai ; une liste de cibles de fuzzing vide ; un test ignoré
  sans aucune justification au fichier).
- **N-C, Miri, le défaut** : `miri_all` comptait un test **ignoré** comme
  vert. Le « 67 tests verts sur 67 » de 0.7.1 valait 65 exécutés et 2
  ignorés. **La correction** : la porte lit la ligne de résultat de chaque
  test, compte à part exécutés et ignorés, les affiche (« N tests exécutés
  et verts, K ignorés et justifiés, sur E listés »), et échoue sur un
  ignoré sans raison écrite dans `scripts/miri-ignores.txt` comme sur une
  raison sans test ignoré. Deux tests y sont justifiés, tous deux joués
  hors Miri à chaque passage : `argon2id_like_the_c_reference` (Argon2id à
  64 Mio et plus) et `fips180_sha256_million_a` (un million d'octets).
- **N-12** : quatorze des 64 combinaisons de fonctionnalités avertissaient
  sans échouer, et `check.sh` n'en jouait que dix. La cause (une source de
  test inemployée) est partie en 0.8.0 ; `check.sh` passe désormais les 64
  sous `clippy --all-targets -D warnings`, en plus des dix qu'il construit
  et teste.
- **N-13** : le rapport disait que l'essai « tourne entièrement sous
  `lourd` » ; il héritait du plafond de qui le lançait. L'essai se plafonne
  lui-même en mémoire virtuelle (`ulimit -v`, 4 Gio par défaut).
- **Intégration continue** : délais portés à 90 minutes (porte) et 45
  minutes (Miri), les mutants et les 64 combinaisons s'y ajoutant.
- **Ce qui reste vrai et écrit** : aucun audit publié de cette couche ni de
  l'assemblage ; l'essai prouve ce que ses cas jouent, pas davantage ; le
  contrôle « aucun C » vaut pour l'hôte x86_64 et `x86_64-unknown-none`
  (sur aarch64, `cpufeatures` tire `libc`).

### Ce que les clients doivent changer

- **Obsidienne, Géode** : aucun changement de code pour cette version ;
  épingler la révision du tag `v0.13.0`. Les ruptures à reprendre sont
  celles de 0.8.0 (`Generator`, `EntropySource`), 0.9.0 (`KdfParams::new`
  seul, plafonds 256 Mio, 4 passes, 4 voies), 0.11.0 (octets de HKDF,
  `Domain::new`, `EmptyKeyMaterial`) et 0.12.0 (48 Kio de pile par
  opération).
- **Les dépôts qui recopient le contrôle « aucun C »** : reprendre
  `scripts/aucun-c.py` ; l'ancien contrôle n'examinait jamais une
  dépendance par chemin.

## 0.12.0 — 2026-12-12 · « La zone mesurée »

Seconde relecture adverse, constats **M-9** (incomplet) et **N-10**, et les
deux soupçons sur l'effacement (`inline(never)`, marge de `SCRUB_BYTES`).
Aucun octet ne change ; `SCRUB_BYTES` devient public. **Chaque opération
demande désormais 48 Kio de pile en plus de sa primitive.**

- **Le soupçon sur `inline(never)`, confirmé** : le retrait de l'attribut
  dans `aead.rs`, `argon.rs` et `rng.rs` survivait dans les deux profils. La
  garantie tenait à ce que rustc 1.96.0 n'intègre pas ces fonctions.
- **La correction** : un seul mécanisme, `secret::scrubbed(travail)`, joue
  le travail dans un cadre à part (`#[inline(never)]`, écrit une seule
  fois), puis `scrub_stack`. `hkdf_sha512`, `seal`, `open`, `argon2id`,
  `Generator::new`, `Generator::fill`, `SigningKey::from_seed` et `sign`
  passent tous par lui ; les sept `#[inline(never)]` des modules sont
  retirés. Le mécanisme est muté lui-même (balayage retiré, cadre fondu dans
  l'appelant par `inline(always)`, `inline(never)` retiré) : trois mutants
  tués.
- **Le soupçon sur la marge, confirmé et pire que dit** : `SCRUB_BYTES`
  valait 16 Kio, fixés à l'essai. La profondeur de pile écrite par chaque
  crate nue est maintenant mesurée (pile peinte, puis relue, contre une
  fonction vide de référence) : `chacha20poly1305` écrit **20 160 octets**
  en profil de test, plus que la zone. Aucun secret n'avait été trouvé sous
  les 16 Kio, mais rien ne le garantissait.
- **La correction** : `SCRUB_BYTES` = **48 Kio**, et le test
  `scrub_zone_is_twice_the_deepest_bare_crate` exige, dans les deux profils,
  que la zone fasse au moins le double de la plus grande profondeur mesurée
  (profil de test : `hkdf` 7 624, `chacha20poly1305` 20 160, `argon2`
  11 848, `ed25519-dalek` 3 400 ; profil optimisé : 2 856, 3 896, 11 864,
  2 768 ; rustc 1.96.0, x86_64). Deux mutants (zone ramenée à 16 Kio, à
  32 Kio) sont tués. *Limites, écrites* : la mesure vaut pour cette chaîne
  et cette machine, et le test échouera ailleurs si la marge n'y est plus ;
  une source d'entropie qui emploie plus de pile que la zone n'est pas
  couverte, et c'est alors à elle d'effacer (dit dans la documentation de
  `Generator::fill`).
- **N-10, le défaut** : « `seal` efface le clair copié si le chiffrement
  échoue » n'avait aucun test, et son retrait survivait ; le chemin demande
  un clair de plus de 256 Gio. **La correction** : la fin de `seal` est une
  fonction, `finish`, qui reçoit le résultat du chiffrement ; un test
  unitaire lui remet un échec et vérifie que le clair copié est remis à
  zéro (`failed_seal_erases_the_copied_plaintext`), un autre que le succès
  ajoute l'étiquette. Le mutant I-3f est tué. La phrase « chaque balayage et
  chaque effacement » est retirée de la conception : le script mute **sa
  liste**, qui est dans le script.
- **M-9** : « neuf sont tués et deux sont équivalents » comptait pour
  équivalent un mutant qui ne l'était pas (N-5, corrigé en 0.8.0). État
  réel : un seul équivalent, l'effacement du PRK de HKDF, masqué par le
  balayage (sans les deux, 2 à 3 copies du PRK ; sans l'effacement seul,
  aucune), dit tel avec sa raison dans le script.
- **Mutants** : `scripts/mutants.py` compte 52 mutants : 51 tués,
  1 équivalent dit tel, 0 survivant.

### Ce que les clients doivent changer

- **Tous** : compter 48 Kio de pile par opération d'Onyx, en plus de la
  primitive (Argon2id, Ed25519, AEAD, HKDF, tirage). Un fil à petite pile
  (Galet, services de Basalte) doit le prévoir.
- **Obsidienne, Géode** : aucun changement de code.

## 0.11.0 — 2026-12-12 · « Le sel encadré »

> **RUPTURE DES OCTETS DÉRIVÉS.** Toute clé rendue par `hkdf_sha512` change :
> à entrées égales, 0.11.0 ne rend pas les octets de 0.4.0 à 0.10.0. Ce qui a
> été chiffré ou scellé sous une clé dérivée par une version antérieure ne
> s'ouvre plus sans rejouer l'ancienne dérivation. Argon2id, l'AEAD, les
> signatures et le hachage ne changent pas d'un octet.

Seconde relecture adverse, constats **N-1**, **N-2**, **M-1** (incomplet) et
**N-11**. Rupture d'octets (HKDF) et d'interface (`Domain::new`, une erreur
de plus).

- **N-1, le défaut** : le sel de HKDF n'était pas encadré. HKDF le remet à
  HMAC comme clé ; HMAC complète une clé courte par des zéros et hache une
  clé de plus de 128 octets. `hkdf_sha512` rendait donc la même clé pour
  `"sel"`, `"sel\0"` et `"sel"` suivi de huit zéros, pour un sel vide et
  seize octets nuls, pour un sel de 200 octets et son SHA-512. Or un sel se
  lit d'un en-tête : un tiers le choisit.
- **La correction** : le sel est répété, précédé de sa longueur, dans
  `info` : `info = LE64(|étiquette|) ‖ étiquette ‖ LE64(|sel|) ‖ sel ‖
  Σ LE64(|cᵢ|) ‖ cᵢ`. Il reste le sel d'extraction. L'invariant I4 vaut
  désormais pour le sel (conception N10).
- **N-2, le défaut** : `hkdf_sha512(d, sel, &[], &[])` et `&[b""]` rendaient
  une clé qui ne dépend d'aucun secret, alors qu'une phrase vide est refusée
  par Argon2id. **La correction** : une matière d'entrée sans aucun octet
  rend `CryptoError::EmptyKeyMaterial` (variante nouvelle) ; un seul octet,
  dans n'importe quel morceau, suffit.
- **M-1 et N-11, le défaut** : `Domain::new(b"")` paniquait à l'exécution
  hors d'une constante. **La correction** : `Domain::new` prend une
  référence à un tableau (`&'static [u8; N]`, ce qu'est un littéral
  `b"..."`) et refuse l'étiquette vide **à la compilation**, constante ou
  non ; `Domain::try_new` prend une tranche et rend une erreur. Plus aucun
  chemin ne panique.
- **Vecteurs** : `tests/vecteurs/hkdf.txt` réengendré hors du dépôt
  (encadrement récrit en Python, HKDF par OpenSSL), 12 cas au lieu de 8 :
  sel suivi d'un octet nul, seize octets nuls, sel de 200 octets, son
  SHA-512, matière d'entrée d'un octet ; le cas « IKM vide » disparaît,
  puisqu'il est refusé.
- **Preuves** : `regression_n1_two_salts_two_keys` (les cinq confusions de la
  preuve du relecteur), `regression_n2_empty_key_material_refused`,
  `literal_domain_outside_a_constant_never_panics`, un `compile_fail` sur
  `Domain::new(b"")`, la cible de fuzzing `hkdf_parts` (sel dans `info`,
  refus de la matière vide) ; trois mutants de plus dans
  `scripts/mutants.py` (sel absent d'`info`, matière vide acceptée,
  étiquette littérale vide admise), tous tués.

### Ce que les clients doivent changer

- **Obsidienne** : toutes les clés dérivées par `hkdf_sha512` changent ;
  les vecteurs du format « v1 » du coffre qui passent par HKDF sont à
  réengendrer, et un coffre écrit avec une version antérieure d'Onyx ne
  s'ouvre plus (aucun n'est publié). `CryptoError::EmptyKeyMaterial` est à
  traiter là où l'erreur est filtrée de façon exhaustive.
- **Tous** : `Domain::new` ne prend plus une tranche (`&'static [u8]`) mais
  un littéral ou une référence à un tableau ; une étiquette tenue dans une
  constante de type `&[u8]` passe par `Domain::try_new`, ou la constante
  devient `&[u8; N]`.
- **Géode** : rien pour les signatures ; `Domain::new(b"...")` sur un
  littéral se construit comme avant.

## 0.10.0 — 2026-12-12 · « La signature du détenteur »

Seconde relecture adverse, constats **N-9** et **M-6** (incomplet), et les
deux soupçons sur Ed25519. Aucun octet ne change, aucune interface non plus :
des preuves qui manquaient, et le banc de fuzzing qui les porte.

- **N-9, le défaut** : rien ne prouvait `verify_strict`. Le remplacer par
  `verify` (mutant ED-2 du relecteur) survivait à toute la suite et aux deux
  cibles de fuzzing d'Ed25519.
- **Le soupçon du relecteur, construit** : avec une clé d'ordre premier, la
  vérification ordinaire et la stricte ne diffèrent que sur une signature à
  `R` de petit ordre, que seul le détenteur de la clé peut fabriquer. Le
  test la fabrique : `R` = le neutre, `k = SHA-512(R ‖ A ‖ M)`,
  `S = k·a mod ℓ`. `ed25519-dalek` l'accepte par `Verifier::verify` (le test
  l'affirme, pour que la preuve ne soit pas vide) et Onyx la refuse
  (`regression_n9_identity_r_made_by_the_key_holder_is_refused`).
- **M-6, le défaut** : sur trois relâchements de la stricteté, la cible
  `ed25519_verify` n'en voyait aucun en 20 s et plus de 100 000 cas. Son
  oracle ne séparait pas un refus à la clé d'un refus à la signature : une
  clé à torsion admise à tort passait pour une signature refusée.
- **La correction** : la cible juge la clé et la signature séparément
  (une clé que la référence refuse doit être refusée par Onyx, et
  réciproquement), et joue un huitième cas, la signature à `R` neutre du
  détenteur. Deux tests lancent chaque cible d'Ed25519 seule sur 600 graines
  (`ed25519_verify_alone_holds_on_many_seeds`,
  `ed25519_key_alone_holds_on_many_seeds`).
- **Preuves** : huit mutants de plus dans `scripts/mutants.py`, tous tués :
  clé de petit ordre ou à torsion admise (ED-1), torsion admise seule (ED-3),
  `verify` au lieu de `verify_strict` (ED-2), chacun jugé par les tests de
  `tests/signature.rs` et par les cibles de fuzzing prises seules. La cible
  `ed25519_key` ne juge que des clés : ED-2 ne la concerne pas.

### Ce que les clients doivent changer

Rien.

## 0.9.0 — 2026-12-12 · « Le plafond »

Seconde relecture adverse, constats **I-5** (incomplet), **N-4** et **N-8**.
**Rupture d'interface** de la famille `password` ; aucun octet dérivé ne
change (les mêmes paramètres donnent la même clé).

- **I-5 et N-4, le défaut** : le refus des paramètres ruineux lus d'un
  en-tête passait par un second constructeur, `KdfParams::from_untrusted`,
  et une `KdfPolicy`. Rien n'obligeait à l'appeler :
  `KdfParams::new(1 Gio, 64, 16)` rendait le même type, qu'`argon2id`
  acceptait, et une `KdfPolicy::new(1 Gio, 64, 16)` aussi. Le README rangeait
  pourtant ce refus sous « garantit par construction ».
- **La correction** : il n'existe plus qu'un type, `KdfParams`, à champs
  privés, et qu'un constructeur, `KdfParams::new`, plafonné à **256 Mio,
  4 passes, 4 voies** (planchers inchangés : 64 Mio, 3 passes, 1 voie).
  `KdfParams::new(1 Gio, 64, 16)` rend `CryptoError::KdfParams`.
  `from_untrusted`, `KdfPolicy` et `CryptoError::KdfPolicy` sont retirés :
  des paramètres lus passent par `new`, comme les autres.
  `KdfParams::DEFAULT` reste 256 Mio, 3 passes, 4 voies.
- **Coût mesuré** (plus petite de huit mesures, profil optimisé, un cœur,
  Intel Core Ultra 9 285H ; les voies sont calculées l'une après l'autre) :
  **2,13 s au plafond** (256 Mio, 4 passes), 1,52 s pour `DEFAULT`, 0,77 s
  pour 128 Mio et 3 passes, 0,41 s pour 64 Mio et 3 passes. **Proposé pour
  une connexion** (moins d'une seconde) : 128 Mio, 3 passes, 4 voies ; rien
  n'est figé dans Onyx, le client choisit et mesure sur sa cible (test
  `report_the_cost_of_ceiling_and_login_parameters`, ignoré par défaut parce
  qu'il n'affirme rien).
- **N-8, le défaut** : le test de I-1 ne jugeait que la **dernière** grande
  zone rendue à l'allocateur ; si `argon2` allouait et rendait sa propre
  mémoire sans l'effacer, puis qu'Onyx rendait la sienne, propre, le test
  restait vert (mutant I-1b du relecteur, survivant dans les deux profils).
  L'allocateur espion compte maintenant chaque grande zone rendue et celles
  qui ne sont pas nulles, garde le dernier bloc de chacune, et un témoin
  (`spy_judges_every_zone_not_only_the_last`) montre qu'une zone sale suivie
  d'une zone propre est vue. Le calcul au plafond est joué et jugé de même.
- **Preuves** : `regression_i5_hostile_parameters_cannot_be_built`,
  `kdf_params_bounds`, un `compile_fail` sur la construction directe du type,
  la cible de fuzzing `kdf_params` (prédicat écrit autrement, bornes 262 143
  à 262 145 ajoutées) ; neuf mutants de plus dans `scripts/mutants.py`
  (chaque plafond non vérifié, chaque plafond relevé, champs publics, retour
  à la mémoire d'`argon2`, phrase vide), tous tués.

### Ce que les clients doivent changer

- **Obsidienne** : remplacer `KdfParams::from_untrusted(m, t, p, &politique)`
  par `KdfParams::new(m, t, p)` ; retirer `KdfPolicy` ; traiter
  `CryptoError::KdfParams` là où `CryptoError::KdfPolicy` l'était (un seul
  refus, sous un plancher comme au-dessus d'un plafond). Un coffre créé
  au-dessus de 256 Mio, 4 passes ou 4 voies ne s'ouvrirait plus : aucun
  n'existe (plafond du format « v1 », décision du 2026-12-11).
- **Géode** : rien (`sign`, `hash`).

## 0.8.0 — 2026-12-12 · « Le générateur »

Seconde relecture adverse (`onyx-review-2`), constat **N-A** (important) et
ses suites **I-6**, **N-5**, **N-12**. **Rupture d'interface** pour qui tire
de l'aléa (famille `random`, donc `aead`) ; aucun octet dérivé, signé ou
chiffré ne change.

- **N-A, le défaut** : les tests de santé de 0.6.0 acceptaient, et rendaient
  **telles quelles** comme clé et comme nonce, six sources faibles : un
  compteur `01 02 03…`, un motif de cinq octets, un octet sur deux, sept
  octets oubliés, un trou de quatorze octets, et une source qui alterne deux
  réponses (deux fois de suite la même clé et le même nonce,
  `c1 ^ c2 = p1 ^ p2`). Le README et le journal de 0.6.0 promettaient le
  contraire (« remplissage partiel à toute longueur », « rend deux fois la
  même chose »). Aucun test statistique ne reconnaît une mauvaise source :
  la promesse est retirée.
- **N-A, la correction** : tout tirage passe par `rng::Generator`,
  générateur déterministe à ChaCha20 (construction d'`arc4random`
  d'OpenBSD, effacement rapide de la clé), réensemencé depuis la source à
  chaque tirage, dont l'état avance à chaque sortie et qui porte un numéro
  unique dans le processus. Deux réponses identiques de la source ne donnent
  jamais deux clés ni deux nonces identiques dans un même processus, et
  aucune sortie n'est la réponse de la source. `tests/alea.rs` rejoue les
  six sources du relecteur ; un vecteur de la construction est calculé hors
  du dépôt par OpenSSL ; onze mutants du générateur et de ses contrôles,
  tous tués.
- **Sans source, refus** : chaque tirage redemande 32 octets à la source ;
  aucun repli sur l'état. Un tirage est borné à 65 536 octets.
- **Contrôles de santé décrits pour ce qu'ils sont** (I-6) : garde minimale
  à la manière de SP 800-90B sur chaque graine (six octets consécutifs
  égaux, une valeur dix fois parmi trente-deux, graine égale à la
  précédente). Ils ne voient qu'une panne franche ; ce qu'ils laissent
  passer est écrit et testé (`what_the_health_checks_let_through`).
- **Qui répond de l'entropie** : le trait de la source s'appelle
  `EntropySource` (ex-`RandomSource`) et le dit : sur Silex, le service
  `entropy`. Limite écrite : deux processus clonés dont la source rejoue
  rendent la même suite.
- **N-5** : le balayage de pile du tirage, dit « mutant équivalent » en
  0.7.0, ne l'était pas. La source de la preuve du relecteur (elle laisse sa
  réponse dans sa propre pile) est devenue le test
  `generator_leaves_neither_seed_nor_key`, rouge sans le balayage de
  `Generator::new` ou de `Generator::fill`, dans les deux profils. L'état
  du générateur est effacé à la libération (test à allocateur espion).
- **N-12** : la source `Exact` des tests, qui imposait un nonce par la
  source, n'existe plus (c'est précisément ce que le générateur interdit) ;
  l'avertissement de quatorze combinaisons de fonctionnalités disparaît avec
  elle. Les vecteurs qui exigent un nonce choisi passent par
  `aead::seal_for_vectors`, privée et de test seulement.
- `scripts/mutants-effacement.py` devient `scripts/mutants.py` : treize
  mutants d'effacement (douze tués, un équivalent dit tel), onze du
  générateur, deux d'interface ; un survivant ou un « équivalent » tué fait
  échouer la porte ; délai et plafond de mémoire par mutant.
- **Ce que les clients doivent changer** : `RandomSource` → `EntropySource` ;
  `rng::fill_checked` n'existe plus ; `Key32::random`, `Nonce::random` et
  `SigningKey::random` prennent `&mut Generator<S>` (créé une fois par
  `Generator::new(source)`, qui peut refuser) ; sur une cible x86_64 sans
  SSE2, `random` exige `--cfg chacha20_backend="soft"`. `chacha20` =0.10.2
  devient une dépendance directe (déjà dans l'arbre sous
  `chacha20poly1305`).

## 0.7.1 — 2026-12-11 · « Les bords »

Fin des corrections de la relecture adverse `onyx-review-1`. Aucun octet ni
aucune interface ne change.

- **M-6** : fuzzing à déformations de structure. `ed25519_verify` produit,
  à côté des mutations quelconques, `S + kℓ` (k de 1 à 15), `R + T` (T de
  torsion), `A + T`, les deux ensemble, `R` de petit ordre avec `S = 0`,
  `R` encodé `y + p` : tout doit être refusé (comme la campagne
  différentielle `p3d` du relecteur). `aead_open` déplace la frontière entre
  données associées et chiffré, et greffe le chiffré d'un autre clair sous
  la même clé et le même nonce sur l'étiquette d'origine. Une minute par
  cible sans défaut.
- **M-7** : le contrôle « aucun C » n'est plus seulement une liste noire :
  aucune crate de l'arbre (hôte et cible nue, dépendances de développement
  et de construction comprises) ne déclare `links`, et seules
  `cpufeatures` 0.3.2, `curve25519-dalek` 5.1.0, `proc-macro2` 1.0.107 et
  `quote` 1.0.47, relues (elles n'exécutent que `rustc`), ont un script de
  construction ; toute autre, ou toute autre version, arrête `check.sh`
  (contre-épreuve faite en retirant une crate de la liste).
- **S-3** : `x86_64-unknown-uefi` plante comme la cible nue (SIGILL sur
  `poly1305`, profils de test et optimisé). La garde couvre désormais toute
  cible x86_64 sans SSE2 (`not(target_feature = "sse2")`), et `check.sh`
  vérifie ses deux faces sur les deux cibles ; `rust-toolchain.toml`
  installe `x86_64-unknown-uefi`.
- **S-2** : la rétrogradation d'une clé hybride par retrait de sa moitié
  post-quantique est écrite comme condition de la seconde moitié
  (conception N5).
- **S-4** : temps constant des moteurs portables lu, ni mesuré ni
  désassemblé : dit tel quel (conception §5.7).
- Reproductibilité : `check.sh` dit qu'elle ne vaut que pour un chemin
  donné.
- Mutations : `cargo mutants` ne mute plus `src/vecteurs/` (code de test
  depuis 0.4.0) ; un mutant réel trouvé dans `fill_checked` (tirage de moins
  de 16 octets rendu nul) est tué par un test qui compare chaque tirage à
  celui de la source. Campagne complète : 153 mutants, 107 tués, 44 non
  viables, 2 manqués, deux vrais trous de `draw` (`|=` devenu `&=` ou `^=` :
  un bloc nul au-delà des 64 premiers octets passait, ou deux blocs nuls
  s'annulaient), tués par `zero_chunks_past_the_paired_window_refused`.
- **Porte de qualité qui compte ses résultats** (défaut trouvé chez Géode :
  disque plein, porte « verte » avec 94 tests Miri sur 246). Miri, fuzzing
  et lecture des fichiers de travail passent dans `scripts/porte.sh` :
  Miri échoue si le nombre de tests verts n'est pas celui des tests listés
  (disque plein, écriture refusée, test perdu), si la liste ne se lit pas ou
  est vide ; le fuzzing échoue si `--list` échoue ou ne donne rien, et
  attend chaque cible par son PID (aucun code de sortie perdu) ; aucun
  fichier de travail n'est relu s'il n'est pas un fichier ordinaire d'au
  plus 1 Mio. Les mutants d'effacement ne comptent un mutant tué que si un
  test échoue (un échec de construction arrête tout, « rien n'est
  conclu »), vérifient d'abord la version non mutée et restaurent les
  sources par remplacement atomique.
- `scripts/essai-porte.sh`, nouvelle étape de `check.sh` : faux `cargo` et
  faux banc, écriture refusée par `chmod a-w`, 19 cas. Sur la porte
  d'avant, 13 cas passent pour verts à tort ; sur la nouvelle, tous se
  comportent comme attendu.

## 0.7.0 — 2026-12-11 · « La pile morte »

Suite des corrections de la relecture adverse `onyx-review-1` :
l'effacement. Les octets dérivés ne changent pas ; `Key32` et `SigningKey`
vivent désormais sur le tas (une allocation de 32 octets par clé).

- **I-3** : la promesse « aucune copie sur la pile morte » était fausse en
  profil optimisé (le relecteur : une copie de la sortie de HKDF, de la
  graine Ed25519, de la sortie d'Argon2id, de la clé tirée). Rouge
  reproduit sur 0.6.0 dans les deux profils (`--release` : HKDF, Argon2id,
  signature ; test : clé de l'AEAD), puis corrigé : chaque opération
  publique délègue tout ce qui touche un secret à une fonction
  `#[inline(never)]` puis balaie la pile, et les secrets sont rangés sur le
  tas dès leur création. `tests/effacement.rs` mesure désormais, en profil
  de test **et** optimisé (`check.sh`), chaque opération seule : zéro copie
  de la sortie, de l'IKM ou du PRK de HKDF, de la clé ou du clair de
  l'AEAD, de la sortie ou de la phrase d'Argon2id, de la clé tirée, de la
  graine, du préfixe, du scalaire ou du nonce `r` de la signature ; témoins
  des crates nues (HKDF, nonce `r` d'Ed25519). README réécrit : ce qui est
  mesuré, dans quel profil, sur quelle machine, et ce qui ne peut pas
  l'être (registres, zones de sauvegarde, autre architecture ou chaîne).
- **M-5** : déplacer une `Key32` ou une `SigningKey` ne copie plus qu'un
  pointeur ; `Key32::from_bytes` dit que le tableau passé appartient à
  l'appelant.
- **M-8** : IKM, PRK, préfixe, scalaire et nonce de signature cherchés,
  plus seulement la sortie.
- **M-9** : `scripts/mutants-effacement.py`, dans `check.sh`, retire tour à
  tour onze balayages ou effacements : neuf tués dans un profil au moins
  (dont M12 `seal`, M19 `argon2id`, M28 `sign`, M27 capacité de
  `SecretBytes`, tous survivants en 0.2.0), deux équivalents et dits tels
  (M22 effacement du PRK, masqué par le balayage, mesure à l'appui ;
  balayage de `fill_checked`). M29 (`ct_eq` remplacé par `==`) reste
  indécelable par un test fonctionnel : le temps constant est lu, pas
  mesuré (conception §5.7). Les phrases « aucun survivant » des versions
  précédentes sont rectifiées.
- **M-4** : le README ne promet plus des « types distincts » par usage :
  une même `Key32` sert à l'AEAD, à la signature et à la dérivation.
- `seal` efface le clair copié si le chiffrement échoue (défaut trouvé en
  écrivant ces tests : le tampon repartait tel quel à l'allocateur).

## 0.6.0 — 2026-12-11 · « La source qui ment »

Suite des corrections de la relecture adverse `onyx-review-1` : l'aléa.
Les octets dérivés ne changent pas ; une source faible qui passait sans
erreur est maintenant refusée.

- **I-6** : `rng::fill_checked`, par où passent `Key32::random`,
  `Nonce::random` et `SigningKey::random` : tampon mis à zéro avant le
  tirage ; morceau de 8 octets resté nul refusé (chaque morceau aligné et
  les 8 derniers octets, ce qui attrape un remplissage partiel à toute
  longueur) ; deux morceaux égaux parmi les 64 premiers octets refusés ;
  second tirage de 16 octets égal au début du premier refusé (source
  bloquée) ; un tirage de moins de 16 octets se fait sur 16 ; sur refus, la
  sortie est remise à zéro. Pour une source honnête, chaque test se trompe
  avec une probabilité de l'ordre de 2^-64 ; coût, un tirage de 16 octets
  de plus. Les sources de la preuve `p01` du relecteur (constante, nulle,
  à moitié remplie) sont devenues `tests/alea.rs` : rouges sur 0.5.0 (cinq
  échecs), vertes depuis.
- **Promesse reformulée** : un générateur cloné ou restauré d'un instantané
  reste indétectable (ses tirages sont ceux de son jumeau) ; un test
  l'écrit (`cloned_generator_stays_undetectable`), le README et la
  conception (§5.6) le disent.
- Les sources de test (exemples de la documentation, vecteurs, fuzzing)
  fournissent la sonde ; l'exemple de la documentation n'est plus une
  source constante. Aucun nonce valide de Wycheproof n'est refusé par les
  tests de santé (compté par le test). La cible de fuzzing `aead_open`
  compte un nonce refusé comme un refus.

## 0.5.0 — 2026-12-11 · « La mémoire rendue »

Suite des corrections de la relecture adverse `onyx-review-1` : Argon2id.
Les octets dérivés ne changent pas ; l'interface s'étend
(`KdfPolicy`, `KdfParams::from_untrusted`) et refuse désormais une phrase
vide.

- **I-1** : la mémoire de travail d'Argon2id (64 Mio à 1 Gio) est allouée
  par Onyx et effacée par `zeroize` avant d'être rendue, même sur erreur ;
  `argon2` 0.6.0 la rendait sans l'effacer, et le relecteur recalculait la
  clé depuis le dernier bloc libéré. Sa preuve (allocateur espion,
  `Blake2b-256(LE32(32) ‖ dernier bloc)`) est devenue
  `tests/argon_memoire.rs` : rouge sur 0.4.0 (« clé reconstruite depuis la
  mémoire rendue »), vert depuis, la zone rendue étant entièrement nulle.
  Aucun `unsafe` dans la crate ; celui de l'allocateur espion reste dans ce
  seul fichier de test. `blake2` 0.11.0, déjà tirée par `argon2`, devient
  dépendance de test directe.
- **I-5** : `KdfPolicy` (plafonds de mémoire, de passes et de voies fixés
  par l'appelant ; `DEFAULT` = 256 Mio, 4 passes, 4 voies) et
  `KdfParams::from_untrusted`, qui refuse avant tout calcul des paramètres
  lus au-delà (`CryptoError::KdfPolicy`) ; 1 Gio et 64 passes lus d'un
  en-tête ne passent plus. `KdfParams::new` reste pour un choix local.
- **M-3** : phrase de passe vide refusée (`CryptoError::EmptyPassphrase`).

## 0.4.0 — 2026-12-11 · « Le cadre »

**Rupture des octets dérivés** : toute clé dérivée par `hkdf_sha512`
change, et toute signature d'Onyx aussi. Aucun client n'a figé ces octets
hors d'Obsidienne, qui change de format avec cette version. Premières
corrections de la relecture adverse `onyx-review-1` (sur 0.2.0).

- **I-2** : HKDF encadrée morceau par morceau (conception N8) : IKM =
  `Σ LE64(|mᵢ|) ‖ mᵢ`, `info` = `LE64(|étiquette|) ‖ étiquette ‖
  Σ LE64(|cᵢ|) ‖ cᵢ`. L'invariant I4 redevient vrai : deux domaines, deux
  contextes ou deux découpages différents ne donnent plus la même clé
  (`Domain("silex.compte.cle")` + `".v1"` et `Domain("silex.compte.cle.v1")`
  collisionnaient). Sept morceaux d'IKM au plus (`MAX_IKM_PARTS`). Les
  preuves p2a à p2d du relecteur sont devenues des tests de non-régression
  (`regression_i2_*`) ; référence encadrée écrite autrement dans les tests et
  dans la cible de fuzzing `hkdf_parts` ; `tests/vecteurs/hkdf.txt`
  réengendré hors du dépôt par OpenSSL, l'encadrement écrit en Python
  indépendamment du code Rust, provenance en tête du fichier.
- **S-1** : préfixe fixe `"onyx.sign.v1\0"` devant tout message signé
  (`sign::SIGN_PREFIX`), pour qu'aucun autre protocole à chaîne préfixée de
  sa longueur ne puisse partager une signature avec Onyx sous la même clé.
- **I-4** : les primitives nues (`chacha20poly1305_for_vectors`,
  `ed25519_sign_for_vectors`, `ed25519_verify_for_vectors`,
  `argon2id_for_vectors`, `hkdf_sha256_for_vectors`,
  `hkdf_sha512_for_vectors`) sont privées et n'existent qu'en construction de
  test (`#[cfg(test)]`) ; leurs vecteurs (RFC 8439, 5869, 9106, 8032 et
  Wycheproof) sont rejoués dans la crate (`src/vecteurs/`) ; six tests
  `compile_fail` prouvent qu'un client ne peut ni choisir un nonce, ni
  signer ou vérifier hors domaine, ni descendre sous les planchers
  d'Argon2id. Les tests de stricteté Ed25519 passent par l'interface sous
  domaine.
- **M-2** : ces primitives rendent une erreur au lieu d'une sortie mise à
  zéro ou vide.
- **M-1** : `Domain::try_new`, sans panique, et `CryptoError::EmptyDomain` ;
  `Domain::new` reste pour les constantes (refus à la compilation).
- **S-5** : une étiquette de domaine est fixe ; ce qui varie va dans le
  contexte encadré ou dans le message (marche à suivre de Géode).

## 0.3.0 — 2026-12-11 · « La taille »

- Une fonctionnalité Cargo par famille, **aucune par défaut** (décision du
  contrôleur, conception N6) : `hash` (SHA-256, `ct_eq`), `kdf`
  (HKDF-SHA-512), `password` (Argon2id), `random` (`RandomSource`, clés
  tirées de l'aléa), `aead` (XChaCha20-Poly1305, active `random`) et `sign`
  (Ed25519). Le socle (`Key32`, `SecretBytes`, `Domain`, `scrub_stack`,
  `CryptoError`) est toujours compilé et ne tire que `zeroize`. Un client
  nomme ses familles : `default-features = false, features = [...]`.
  **Rupture** pour un client de 0.2.0, qui ne recevait tout que par défaut.
- `Domain` et `scrub_stack` passent au socle (chemins `onyx_crypto::Domain`
  et `onyx_crypto::scrub_stack` inchangés ; `kdf::Domain`,
  `kdf::scrub_stack` et `kdf::SCRUB_BYTES` deviennent `onyx_crypto::Domain`,
  `onyx_crypto::scrub_stack` et `secret::SCRUB_BYTES`).
- Garde de la cible sans `std` par famille : `aead` n'exige que les moteurs
  portables de `poly1305` et `chacha20`, `sign` que le dorsal `serial` de
  `curve25519-dalek` ; `hash`, `kdf`, `password` et `random` n'exigent rien.
  `check.sh` prouve chaque refus (`cargo check`) et chaque construction avec
  les seules options de la famille (`cargo build`, par LLVM).
- `check.sh` et la CI construisent, testent, documentent et compilent sans
  `std` dix combinaisons : le socle seul, chaque famille seule, toutes
  ensemble, celle de Géode (`sign`, `hash`) et celle d'Obsidienne
  (`password`, `kdf`, `aead`, `random`, `hash`) ; tests réorganisés en
  modules par famille ; pas de cache incrémental dans la porte.
- Vecteurs de **Wycheproof** (C2SP, révision `c0cfeee`, Apache-2.0, fichiers
  JSON copiés tels quels avec leur licence ; provenance dans NOTICE) : 210
  Ed25519, 315 XChaCha20-Poly1305, 86 HKDF-SHA-256, 83 HKDF-SHA-512, tous
  jugés, décompte vérifié. Un seul écart, voulu : les 29 vecteurs Ed25519
  « acceptables » (clés de petit ordre ou à torsion) sont refusés, par la
  clé (N3) ; un test vérifie groupe par groupe que ce sont les seules clés
  refusées. Lecteur JSON de test écrit pour eux, sans dépendance.
- `hkdf_sha512_for_vectors` (cachée) : HKDF-SHA-512 de longueur et d'`info`
  libres par le chemin même de `hkdf_sha512` ; `hkdf_sha256_for_vectors`
  rend désormais `CryptoError::Length` au lieu d'une sortie mise à zéro.
- Ardoise : nonce **aléatoire rangé dans le pointeur**, décidé par le
  contrôleur (N7), inscrit dans la feuille de route avec l'interface
  détachée sur place prévue en 0.4.0 ; chiffrement des noms de fichiers
  inscrit comme besoin d'Ardoise, deux constructions proposées (déterministe
  résistante au mauvais usage, ou nonce stocké), avec ce que chacune révèle
  et coûte.
- Feuille de route par client (fonctionnalités, crates tirées, options de la
  cible sans `std`) et marche à suivre de Géode sur 0.3.0 ; README,
  conception, dépendances à jour.
- Vérifications : `check.sh` vert ; Miri vert sur 47 tests (Wycheproof à un
  vecteur sur 25) ; `cargo mutants` : 90 mutants, 48 tués, 42 non viables,
  aucun manqué — ce que `cargo mutants` engendre (corps de fonction,
  opérateurs), pas le retrait d'un appel d'effacement ou de balayage, que
  ses mutants ne couvrent pas.

## 0.2.0 — 2026-12-11 · « Le sceau »

- Signatures Ed25519 pour Géode, Galet et la mise à jour du système
  (module `sign`), par `ed25519-dalek` 3.0.0 et `curve25519-dalek` 5.1.0,
  les versions et fonctions de Géode : `PublicKey` validée à la construction
  (encodage canonique selon la RFC 8032 §5.1.3, refus des huit points de
  petit ordre et de toute composante de torsion), vérification stricte
  (`verify_strict` : `S` et `R` canoniques, `R` d'ordre non petit),
  `SigningKey` effacée, ni `Clone` ni `Copy`, `Debug` muet, tirée de l'aléa
  (qui peut refuser) ou d'une graine.
- Séparation de domaine obligatoire : le message signé est `longueur de
  l'étiquette ‖ étiquette ‖ message`, jamais le message nu.
- Forme hybride : `PublicKey` et `Signature` ont une moitié post-quantique
  réservée, d'un type sans variante (aucune implantation Rust auditée à ce
  jour) ; une signature n'est valide que si toutes ses moitiés le sont, et
  tout futur algorithme devra être traité à la compilation.
- SHA-256 en flux (`digest::Sha256Stream`), pour le hachage par blocs.
- `CryptoError` : variantes `InvalidKey` et `Signature`, et
  `#[non_exhaustive]` pour que les prochaines n'obligent plus les clients à
  changer leurs `match`.
- Garde de la cible sans `std` étendue au dorsal vectoriel de
  `curve25519-dalek`, qui fait aussi planter rustc 1.96.0 : un client qui
  passe à 0.2.0 ajoute `--cfg curve25519_dalek_backend="serial"` à ses
  options pour `x86_64-unknown-none`.
- Tests : RFC 8032 §7.1 (TEST 1 à 3), chaque bit retourné, `S + ℓ`, points
  de petit ordre, clé à torsion, encodages `y + p`, point hors courbe, domaine
  et frontière étiquette-message, SHA-256 en flux (dont le million de « a »
  de FIPS 180-4), effacement de la clé de signature ; trois cibles de
  fuzzing de plus (`ed25519_verify`, `ed25519_key` contre un prédicat écrit
  autrement, `sha256_stream`), 20 s chacune sans défaut ; mutations :
  89 mutants, 47 tués, 42 non viables, aucun survivant parmi ce
  qu'engendre `cargo mutants` (deux accesseurs `is_hybrid`, toujours faux
  tant que la moitié post-quantique est vide, étaient des mutants
  équivalents : retirés). *Rectifié en 0.7.0* : `cargo mutants` ne retire ni
  balayage ni effacement, et la relecture adverse en a fait vivre cinq.
- Conception (interface, invariants I12 à I16, menaces des signatures,
  décisions N3 à N5), feuille de route (§1 fait), dépendances (nouvelles
  crates, état d'audit, avis RustSec) et README à jour.

## 0.1.0 — 2026-12-11 · « Extraction d'Obsidienne »

- Onyx devient un projet à part, la couche cryptographique commune de Silex
  (décisions de l'utilisateur du 2026-12-11 : « Les bibli crypto serviront
  pour tout le système », « bibli rust... pas de C ! »). La crate
  `onyx-crypto` est extraite du dépôt d'Obsidienne **avec son historique**
  (filtrage de l'historique sur une copie ; celui d'Obsidienne n'est pas
  réécrit), avec ses vecteurs HKDF-SHA-512 et Argon2id et son test
  d'effacement.
- Interface inchangée, octet pour octet celle d'Obsidienne 0.2.0 :
  XChaCha20-Poly1305 à nonce à usage unique par construction, HKDF-SHA-512 à
  séparation de domaine obligatoire, Argon2id à paramètres bornés, SHA-256,
  comparaison à temps constant, clés effacées qui ne se copient ni ne
  s'impriment, aléa fourni par l'appelant et qui peut refuser.
- Garde du plantage de rustc 1.96.0 sur `poly1305` AVX2 pour
  `x86_64-unknown-none` : sans les moteurs portables, `onyx-crypto` refuse
  de se construire et affiche la marche à suivre ; `check.sh` vérifie les
  deux faces (construction avec les options, refus sans elles, par
  `cargo check` qui ne déclenche pas le plantage).
- Tests ajoutés : SHA-256 (FIPS 180-4), comparaison à temps constant,
  vérification croisée par vecteurs incluse à la compilation (tourne sous
  Miri), provenance écrite en tête de chaque fichier de vecteurs ; mesure
  d'effacement (allocateur qui lit les blocs libérés, pile morte après
  HKDF) déplacée dans Onyx.
- Banc `onyx-fuzz` : fuzzing maison déterministe à quatre cibles à
  propriétés fortes (`aead_open`, `hkdf_parts`, `kdf_params`, `ct_eq`),
  rejouables par graine ; configuration de `cargo mutants` : 62 mutants
  d'`onyx-crypto`, 33 tués, 29 non viables, aucun survivant parmi ce
  qu'engendre `cargo mutants` (*rectifié en 0.7.0* : ni balayage ni
  effacement retiré). Miri vert sur
  tous les tests d'`onyx-crypto` (la vérification croisée y tourne sans
  fuite : les étiquettes vivent dans un statique).
- `check.sh` : documents, fmt, clippy, tests, doc, construction `no_std`,
  garde, contrôle « aucun code C » par `cargo tree` (hôte et
  `x86_64-unknown-none`), fuzzing court, Miri un test par processus ;
  toute commande Cargo en `--locked`. Intégration continue identique.
- README honnête en tête : aucune primitive enveloppée n'a d'audit publié à
  sa version employée (`chacha20poly1305` audité par NCC Group en 2020 sur
  la série 0.3 seulement), audit exigé avant toute 1.0 ; conception
  (interface, invariants, modèle de menace, effacement, cible sans `std`,
  vecteurs et provenance, décisions) et feuille de route par client
  (Géode, Galet, Ardoise et la question du nonce dérivé, comptes, TLS,
  SSH).
