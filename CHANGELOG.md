# Journal des versions d'Onyx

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
