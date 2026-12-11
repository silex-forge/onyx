# Journal des versions d'Onyx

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
  89 mutants, 47 tués, 42 non viables, aucun survivant (deux accesseurs
  `is_hybrid`, toujours faux tant que la moitié post-quantique est vide,
  étaient des mutants équivalents : retirés).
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
  d'`onyx-crypto`, 33 tués, 29 non viables, aucun survivant. Miri vert sur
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
