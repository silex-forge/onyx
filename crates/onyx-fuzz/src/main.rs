//! Fuzzing maison, déterministe, d'Onyx.
//!
//! Usage :
//! ```text
//! onyx-fuzz <cible> [--seconds N | --iterations N] [--seed S]
//! onyx-fuzz <cible> --case GRAINE      (rejoue un seul cas)
//! onyx-fuzz --list                     (noms des cibles)
//! ```
//! Cibles : voir `onyx_fuzz::targets::TARGETS`. Le cas `i` d'une
//! campagne de graine `S` a pour graine `S + i` : tout échec affiche la
//! sienne, et `--case` le rejoue. Code de sortie 1 au premier échec
//! (propriété violée ou panique). En fin de campagne, le nombre de cas
//! par issue (acceptés, puis chaque variante de refus) mesure ce que la
//! cible atteint.

use std::collections::BTreeMap;
use std::panic;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use onyx_fuzz::rng::Rng;
use onyx_fuzz::targets::{TARGETS, Target, Verdict};

/// Graine par défaut d'une campagne (« onyx » en ASCII, puis 1).
const DEFAULT_SEED: u64 = 0x006f_6e79_7800_0001;

struct Options {
    target: Target,
    name: String,
    seconds: Option<u64>,
    iterations: Option<u64>,
    seed: u64,
    case: Option<u64>,
}

fn usage() -> String {
    let names: Vec<&str> = TARGETS.iter().map(|(name, _)| *name).collect();
    format!(
        "usage : onyx-fuzz <{}> [--seconds N | --iterations N] [--seed S] [--case GRAINE]",
        names.join(" | ")
    )
}

/// Rend `None` pour `--list` (les noms des cibles, un par ligne, sont alors
/// écrits).
fn parse() -> Result<Option<Options>, String> {
    let mut args = std::env::args().skip(1);
    let name = args.next().ok_or_else(usage)?;
    if name == "--list" {
        for (known, _) in TARGETS {
            println!("{known}");
        }
        return Ok(None);
    }
    let target = TARGETS
        .iter()
        .find(|(known, _)| *known == name)
        .map(|(_, target)| *target)
        .ok_or_else(|| format!("cible inconnue : {name}\n{}", usage()))?;
    let mut options = Options {
        target,
        name,
        seconds: None,
        iterations: None,
        seed: DEFAULT_SEED,
        case: None,
    };
    while let Some(flag) = args.next() {
        let value = args
            .next()
            .and_then(|v| v.parse::<u64>().ok())
            .ok_or_else(|| format!("{flag} attend un entier\n{}", usage()))?;
        match flag.as_str() {
            "--seconds" => options.seconds = Some(value),
            "--iterations" => options.iterations = Some(value),
            "--seed" => options.seed = value,
            "--case" => options.case = Some(value),
            _ => return Err(format!("option inconnue : {flag}\n{}", usage())),
        }
    }
    Ok(Some(options))
}

/// Exécute le cas de graine `seed` ; rend la description d'un échec.
fn run_case(target: Target, seed: u64) -> Result<Verdict, String> {
    match panic::catch_unwind(|| target(&mut Rng::new(seed))) {
        Ok(result) => result,
        Err(payload) => {
            let message = payload
                .downcast_ref::<&str>()
                .map(|s| (*s).to_owned())
                .or_else(|| payload.downcast_ref::<String>().cloned())
                .unwrap_or_default();
            Err(format!("panique : {message}"))
        }
    }
}

fn main() -> ExitCode {
    let options = match parse() {
        Ok(Some(options)) => options,
        Ok(None) => return ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("{message}");
            return ExitCode::from(2);
        }
    };
    if let Some(seed) = options.case {
        return match run_case(options.target, seed) {
            Ok(verdict) => {
                println!("{} : cas {seed:#x} : {verdict:?}", options.name);
                ExitCode::SUCCESS
            }
            Err(message) => {
                eprintln!("{} : cas {seed:#x} : ÉCHEC : {message}", options.name);
                ExitCode::FAILURE
            }
        };
    }
    let budget = Duration::from_secs(options.seconds.unwrap_or(10));
    let max_iterations = options.iterations.unwrap_or(u64::MAX);
    let start = Instant::now();
    let mut done = 0u64;
    let mut outcomes: BTreeMap<Verdict, u64> = BTreeMap::new();
    while done < max_iterations && (options.iterations.is_some() || start.elapsed() < budget) {
        let seed = options.seed.wrapping_add(done);
        match run_case(options.target, seed) {
            Ok(verdict) => {
                let count = outcomes.entry(verdict).or_default();
                *count = count.saturating_add(1);
            }
            Err(message) => {
                eprintln!(
                    "{} : cas {seed:#x} : ÉCHEC : {message}\nrejouer : onyx-fuzz {} --case {seed}",
                    options.name, options.name
                );
                return ExitCode::FAILURE;
            }
        }
        done = done.saturating_add(1);
    }
    let accepted = outcomes.get(&Verdict::Accepted).copied().unwrap_or(0);
    println!(
        "{} : {done} cas en {:.1} s, {accepted} acceptés, {} refusés, aucun échec (graine {:#x})",
        options.name,
        start.elapsed().as_secs_f64(),
        done.saturating_sub(accepted),
        options.seed
    );
    for (verdict, count) in &outcomes {
        let name = match verdict {
            Verdict::Accepted => "accepté",
            Verdict::Refused(kind) => kind.as_str(),
        };
        println!("  {count:>12}  {name}");
    }
    ExitCode::SUCCESS
}
