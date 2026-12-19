//! Lecteur JSON minimal, pour les fichiers de Wycheproof seulement (RFC 8259
//! complète, sans extension) : il refuse toute entrée mal formée par une
//! panique, ce qui fait échouer le test. Écrit ici plutôt que tiré de
//! `serde_json` : une poignée de lignes contre six crates de plus dans
//! l'arbre des tests.

use super::prelude::*;

/// Valeur JSON. Les nombres restent en texte : seuls des entiers servent.
#[derive(Debug)]
pub enum Value {
    /// `null`.
    Null,
    /// `true` ou `false`.
    Bool(bool),
    /// Nombre, tel qu'écrit.
    Number(String),
    /// Chaîne, échappements résolus.
    String(String),
    /// Tableau.
    Array(Vec<Value>),
    /// Objet, dans l'ordre du fichier.
    Object(Vec<(String, Value)>),
}

impl Value {
    /// Champ `key` d'un objet ; panique s'il manque.
    pub fn get(&self, key: &str) -> &Value {
        match self {
            Value::Object(fields) => fields
                .iter()
                .find(|(k, _)| k == key)
                .map(|(_, v)| v)
                .unwrap_or_else(|| panic!("champ {key} absent")),
            _ => panic!("pas un objet : {key}"),
        }
    }

    /// Chaîne ; panique sinon.
    pub fn str(&self) -> &str {
        match self {
            Value::String(s) => s,
            _ => panic!("pas une chaîne"),
        }
    }

    /// Entier positif ; panique sinon.
    pub fn u64(&self) -> u64 {
        match self {
            Value::Number(n) => n.parse().expect("pas un entier positif"),
            _ => panic!("pas un nombre"),
        }
    }

    /// Éléments d'un tableau ; panique sinon.
    pub fn array(&self) -> &[Value] {
        match self {
            Value::Array(items) => items,
            _ => panic!("pas un tableau"),
        }
    }

    /// Chaînes d'un tableau de chaînes.
    pub fn strings(&self) -> Vec<&str> {
        self.array().iter().map(Value::str).collect()
    }
}

/// Lit un document JSON entier ; panique s'il est mal formé ou suivi d'autre
/// chose que des blancs.
pub fn parse(text: &str) -> Value {
    let mut p = Parser {
        s: text.as_bytes(),
        i: 0,
    };
    let v = p.value();
    p.blank();
    assert_eq!(p.i, p.s.len(), "texte après le document JSON");
    v
}

/// Longueur du texte de chaîne sans guillemet, barre oblique inverse ni
/// caractère de contrôle au début de `rest` ; panique s'il n'y a pas de fin.
/// Huit octets à la fois (« SWAR ») : sous Miri, chaque itération est
/// interprétée, et la lecture des fichiers de Wycheproof dominait.
fn plain_run(rest: &[u8]) -> usize {
    const ONES: u64 = u64::from_le_bytes([0x01; 8]);
    const HIGHS: u64 = u64::from_le_bytes([0x80; 8]);
    // Octet nul dans `v` : bit haut posé (faux positifs seulement au-dessus
    // d'un vrai zéro, que la lecture octet par octet tranche ensuite).
    let zero = |v: u64| v.wrapping_sub(ONES) & !v & HIGHS;
    let mut start = 0;
    for chunk in rest.chunks_exact(8) {
        let v = u64::from_le_bytes(chunk.try_into().unwrap());
        let special = zero(v ^ (ONES * u64::from(b'"')))
            | zero(v ^ (ONES * u64::from(b'\\')))
            | (v.wrapping_sub(ONES * 0x20) & !v & HIGHS);
        if special != 0 {
            break;
        }
        start += 8;
    }
    start
        + rest[start..]
            .iter()
            .position(|&c| c == b'"' || c == b'\\' || c < 0x20)
            .expect("fin inattendue du JSON")
}

struct Parser<'a> {
    s: &'a [u8],
    i: usize,
}

impl Parser<'_> {
    fn peek(&self) -> u8 {
        *self.s.get(self.i).expect("fin inattendue du JSON")
    }

    fn next(&mut self) -> u8 {
        let c = self.peek();
        self.i += 1;
        c
    }

    fn blank(&mut self) {
        while self.i < self.s.len() && matches!(self.s[self.i], b' ' | b'\t' | b'\n' | b'\r') {
            self.i += 1;
        }
    }

    fn word(&mut self, w: &[u8]) {
        assert_eq!(
            self.s.get(self.i..self.i + w.len()),
            Some(w),
            "mot JSON inconnu"
        );
        self.i += w.len();
    }

    fn value(&mut self) -> Value {
        self.blank();
        match self.peek() {
            b'{' => self.object(),
            b'[' => self.array(),
            b'"' => Value::String(self.string()),
            b't' => {
                self.word(b"true");
                Value::Bool(true)
            }
            b'f' => {
                self.word(b"false");
                Value::Bool(false)
            }
            b'n' => {
                self.word(b"null");
                Value::Null
            }
            _ => self.number(),
        }
    }

    fn object(&mut self) -> Value {
        self.next();
        let mut fields = Vec::new();
        self.blank();
        if self.peek() == b'}' {
            self.next();
            return Value::Object(fields);
        }
        loop {
            self.blank();
            let key = self.string();
            self.blank();
            assert_eq!(self.next(), b':', "deux-points attendus");
            fields.push((key, self.value()));
            self.blank();
            match self.next() {
                b',' => {}
                b'}' => return Value::Object(fields),
                _ => panic!("virgule ou accolade attendue"),
            }
        }
    }

    fn array(&mut self) -> Value {
        self.next();
        let mut items = Vec::new();
        self.blank();
        if self.peek() == b']' {
            self.next();
            return Value::Array(items);
        }
        loop {
            items.push(self.value());
            self.blank();
            match self.next() {
                b',' => {}
                b']' => return Value::Array(items),
                _ => panic!("virgule ou crochet attendu"),
            }
        }
    }

    fn number(&mut self) -> Value {
        let start = self.i;
        while self.i < self.s.len()
            && matches!(
                self.s[self.i],
                b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9'
            )
        {
            self.i += 1;
        }
        assert!(self.i > start, "valeur JSON attendue");
        Value::Number(String::from_utf8(self.s[start..self.i].to_vec()).unwrap())
    }

    fn hex4(&mut self) -> u32 {
        let digits = core::str::from_utf8(&self.s[self.i..self.i + 4]).unwrap();
        self.i += 4;
        u32::from_str_radix(digits, 16).expect("échappement \\u mal formé")
    }

    fn string(&mut self) -> String {
        assert_eq!(self.next(), b'"', "chaîne attendue");
        let mut out = Vec::new();
        loop {
            // Le texte sans échappement est copié d'un bloc : octet par
            // octet, la lecture de Wycheproof (des centaines de Kio de
            // chaînes hexadécimales) dominait la durée des tests sous Miri.
            let rest = self.s.get(self.i..).unwrap_or_default();
            let run = plain_run(rest);
            out.extend_from_slice(&rest[..run]);
            self.i += run;
            match self.next() {
                b'"' => return String::from_utf8(out).expect("chaîne non UTF-8"),
                b'\\' => {
                    let c = match self.next() {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'b' => '\u{8}',
                        b'f' => '\u{c}',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => {
                            let high = self.hex4();
                            let code = if (0xd800..0xdc00).contains(&high) {
                                self.word(b"\\u");
                                let low = self.hex4();
                                assert!((0xdc00..0xe000).contains(&low), "demi-code isolé");
                                0x10000 + ((high - 0xd800) << 10) + (low - 0xdc00)
                            } else {
                                high
                            };
                            char::from_u32(code).expect("point de code invalide")
                        }
                        _ => panic!("échappement inconnu"),
                    };
                    let mut buf = [0u8; 4];
                    out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
                }
                _ => panic!("caractère de contrôle dans une chaîne"),
            }
        }
    }
}

#[test]
fn plain_run_stops_at_the_first_special_byte_anywhere() {
    for len in 0..40 {
        for special in [b'"', b'\\', 0x00, 0x1f] {
            let mut text = vec![b'a'; len];
            text.push(special);
            text.extend_from_slice(b"zz\"");
            assert_eq!(plain_run(&text), len, "longueur {len}, octet {special:#x}");
        }
        // Octets voisins des spéciaux, et au-dessus de 0x7f : pas spéciaux.
        let mut text: Vec<u8> = (0..len)
            .map(|i| [b'!', b'#', b']', 0x20, 0xff][i % 5])
            .collect();
        text.push(b'"');
        assert_eq!(plain_run(&text), len);
    }
}

#[test]
fn json_reader_reads_what_wycheproof_writes() {
    let v =
        parse(r#" {"a": [1, 22, -3e2], "b": "x\"é😀\n", "c": {}, "d": [], "e": true, "f": null} "#);
    assert_eq!(v.get("a").array().len(), 3);
    assert_eq!(v.get("a").array()[1].u64(), 22);
    assert_eq!(v.get("b").str(), "x\"é😀\n");
    assert!(matches!(v.get("e"), Value::Bool(true)));
    assert!(matches!(v.get("f"), Value::Null));
}

#[test]
#[should_panic(expected = "texte après le document JSON")]
fn json_reader_refuses_trailing_text() {
    parse("[] x");
}
