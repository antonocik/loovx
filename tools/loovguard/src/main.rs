//! loovguard — signature scanner, quarantine and folder watcher.

mod quarantine;
mod rules;
mod scan;
mod sha256;
mod watch;

use std::collections::HashMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use quarantine::Vault;
use rules::RuleSet;
use scan::{scan_path, Options};

const USAGE: &str = "\
loovguard - signature scanner, quarantine and folder watcher

USAGE:
    loovguard scan <path>...          [--rules FILE] [--quarantine] [--vault DIR] [--json] [--max-read N]
    loovguard watch [--path DIR]...   [--rules FILE] [--vault DIR] [--interval SECS] [--quiet]
    loovguard quarantine list         [--vault DIR] [--json]
    loovguard quarantine restore <id> [--vault DIR] [--to FILE]
    loovguard quarantine delete <id>  [--vault DIR]
    loovguard rules check <FILE>
    loovguard rules init              [--rules FILE]
    loovguard version | help

`scan` exits 1 when it finds something, 2 on a usage or IO error.
";

#[derive(Default)]
struct Flags {
    positional: Vec<String>,
    values: HashMap<String, String>,
    switches: Vec<String>,
}

impl Flags {
    fn parse(args: &[String]) -> Result<Flags, String> {
        let mut flags = Flags::default();
        let mut index = 0;
        while index < args.len() {
            let arg = &args[index];
            if let Some(name) = arg.strip_prefix("--") {
                if matches!(name, "json" | "quarantine" | "quiet") {
                    flags.switches.push(name.to_string());
                    index += 1;
                    continue;
                }
                let (key, value) = match name.split_once('=') {
                    Some((key, value)) => (key.to_string(), value.to_string()),
                    None => {
                        let value = args
                            .get(index + 1)
                            .ok_or_else(|| format!("--{name} needs a value"))?
                            .clone();
                        index += 1;
                        (name.to_string(), value)
                    }
                };
                if !matches!(
                    key.as_str(),
                    "rules" | "vault" | "max-read" | "interval" | "path" | "to"
                ) {
                    return Err(format!("unknown option --{key}"));
                }
                flags.values.insert(key, value);
                index += 1;
                continue;
            }
            flags.positional.push(arg.clone());
            index += 1;
        }
        Ok(flags)
    }

    fn value(&self, key: &str) -> Option<&str> {
        self.values.get(key).map(String::as_str)
    }

    fn flag(&self, key: &str) -> bool {
        self.switches.iter().any(|name| name == key)
    }
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let result = match args.first().map(String::as_str) {
        Some("scan") => command_scan(&args[1..]),
        Some("watch") => command_watch(&args[1..]),
        Some("quarantine") => command_quarantine(&args[1..]),
        Some("rules") => command_rules(&args[1..]),
        Some("version") | Some("--version") | Some("-V") => {
            println!("loovguard {}", env!("CARGO_PKG_VERSION"));
            Ok(0)
        }
        Some("help") | Some("--help") | Some("-h") | None => {
            print!("{USAGE}");
            Ok(0)
        }
        Some(other) => Err(format!("unknown command {other:?}; try `loovguard help`")),
    };
    match result {
        Ok(code) => std::process::exit(code),
        Err(message) => {
            eprintln!("loovguard: {message}");
            std::process::exit(2);
        }
    }
}

fn command_scan(args: &[String]) -> Result<i32, String> {
    let flags = Flags::parse(args)?;
    if flags.positional.is_empty() {
        return Err("scan needs at least one path".into());
    }
    let rules = load_rules(flags.value("rules"))?;
    if rules.is_empty() {
        return Err(format!(
            "no rules loaded; create {} with `loovguard rules init` or pass --rules",
            default_rules().display()
        ));
    }
    let vault = match flags.flag("quarantine") {
        true => Some(open_vault(flags.value("vault"))?),
        false => None,
    };
    let options = Options {
        max_read: flags
            .value("max-read")
            .map(parse_size)
            .transpose()?
            .unwrap_or(scan::DEFAULT_MAX_READ),
        skip: vault
            .iter()
            .map(|vault| vault.root().to_path_buf())
            .collect(),
        quarantine: flags.flag("quarantine"),
    };

    let mut report = scan::Report::default();
    for target in &flags.positional {
        report.extend(scan_path(
            Path::new(target),
            &rules,
            &options,
            vault.as_ref(),
        ));
    }

    if flags.flag("json") {
        println!("{}", report_json(&report));
    } else {
        for finding in &report.findings {
            println!(
                "INFECTED {}  rule {}  size {}  sha256 {}  quarantined {}",
                finding.path.display(),
                finding.rule,
                finding.size,
                finding.sha256,
                finding.quarantined.clone().unwrap_or_else(|| "-".into())
            );
        }
        for error in &report.errors {
            eprintln!("warning {error}");
        }
        println!(
            "scanned {} file(s), {} byte(s), {} skipped, {} finding(s)",
            report.scanned,
            report.bytes,
            report.skipped,
            report.findings.len()
        );
    }
    Ok(if report.findings.is_empty() { 0 } else { 1 })
}

fn command_watch(args: &[String]) -> Result<i32, String> {
    let flags = Flags::parse(args)?;
    let rules = load_rules(flags.value("rules"))?;
    if rules.is_empty() {
        return Err("no rules loaded; run `loovguard rules init` first".into());
    }
    let vault = open_vault(flags.value("vault"))?;
    let interval = match flags.value("interval") {
        Some(value) => Duration::from_secs(
            value
                .parse()
                .map_err(|_| "--interval wants whole seconds".to_string())?,
        ),
        None => Duration::from_secs(2),
    };
    let roots: Vec<PathBuf> = match flags.value("path") {
        Some(path) => vec![PathBuf::from(path)],
        None => default_watch_roots(),
    };
    let roots: Vec<PathBuf> = roots.into_iter().filter(|path| path.is_dir()).collect();
    if roots.is_empty() {
        return Err("nothing to watch; pass --path DIR".into());
    }

    let settings = watch::Settings {
        options: Options {
            max_read: flags
                .value("max-read")
                .map(parse_size)
                .transpose()?
                .unwrap_or(scan::DEFAULT_MAX_READ),
            skip: Vec::new(),
            quarantine: true,
        },
        quiet: flags.flag("quiet"),
    };
    if !settings.quiet {
        println!("watching {} location(s) every {:?}", roots.len(), interval);
        for root in &roots {
            println!("  {}", root.display());
        }
    }
    let mut seen = HashMap::new();
    loop {
        watch::sweep(&roots, &rules, &vault, &settings, &mut seen);
        std::thread::sleep(interval);
    }
}

fn command_quarantine(args: &[String]) -> Result<i32, String> {
    let flags = Flags::parse(args)?;
    let Some(action) = flags.positional.first().map(String::as_str) else {
        return Err("quarantine needs list, restore or delete".into());
    };
    let vault = open_vault(flags.value("vault"))?;
    match action {
        "list" => {
            let entries = vault.list().map_err(|error| error.to_string())?;
            if flags.flag("json") {
                let body: Vec<String> = entries.iter().map(entry_json).collect();
                println!("[{}]", body.join(","));
            } else if entries.is_empty() {
                println!("quarantine is empty ({})", vault.root().display());
            } else {
                for entry in &entries {
                    println!(
                        "{}  {}  {}  {}  {}",
                        entry.id,
                        entry.rule,
                        entry.size,
                        entry.sha256,
                        entry.original.display()
                    );
                }
            }
            Ok(0)
        }
        "restore" => {
            let Some(id) = flags.positional.get(1) else {
                return Err("restore needs an entry id".into());
            };
            let target = flags.value("to").map(PathBuf::from);
            let restored = vault
                .restore(id, target.as_deref())
                .map_err(|error| error.to_string())?;
            println!("restored {}", restored.display());
            Ok(0)
        }
        "delete" => {
            let Some(id) = flags.positional.get(1) else {
                return Err("delete needs an entry id".into());
            };
            vault.delete(id).map_err(|error| error.to_string())?;
            println!("deleted {id}");
            Ok(0)
        }
        other => Err(format!("unknown quarantine action {other:?}")),
    }
}

fn command_rules(args: &[String]) -> Result<i32, String> {
    let flags = Flags::parse(args)?;
    let Some(action) = flags.positional.first().map(String::as_str) else {
        return Err("rules needs check or init".into());
    };
    match action {
        "check" => {
            let Some(path) = flags.positional.get(1) else {
                return Err("rules check needs a file".into());
            };
            let text = fs::read_to_string(path).map_err(|error| format!("{path}: {error}"))?;
            match RuleSet::parse(&text) {
                Ok(set) => {
                    println!("{}: {} rule(s)", path, set.rules.len());
                    for rule in &set.rules {
                        let mut parts = Vec::new();
                        if rule.sha256.is_some() {
                            parts.push("sha256".to_string());
                        }
                        if let Some(pattern) = &rule.pattern {
                            parts.push(format!("pattern {} byte(s)", pattern.len()));
                        }
                        if let Some(list) = &rule.extensions {
                            parts.push(format!("ext {}", list.join(",")));
                        }
                        println!("  {} ({})", rule.name, parts.join(", "));
                    }
                    Ok(0)
                }
                Err(error) => Err(format!("{path}: {error}")),
            }
        }
        "init" => {
            let path = flags
                .value("rules")
                .map(PathBuf::from)
                .unwrap_or_else(default_rules);
            if path.exists() {
                return Err(format!("{} already exists", path.display()));
            }
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)
                    .map_err(|error| format!("{}: {error}", parent.display()))?;
            }
            fs::write(&path, starter_rules())
                .map_err(|error| format!("{}: {error}", path.display()))?;
            println!("wrote {}", path.display());
            println!("the file holds one inert test pattern; add your own rules next to it");
            Ok(0)
        }
        other => Err(format!("unknown rules action {other:?}")),
    }
}

fn load_rules(explicit: Option<&str>) -> Result<RuleSet, String> {
    let path = explicit.map(PathBuf::from).unwrap_or_else(default_rules);
    if !path.exists() {
        if explicit.is_some() {
            return Err(format!("{}: not found", path.display()));
        }
        return Ok(RuleSet::default());
    }
    let text = fs::read_to_string(&path).map_err(|error| format!("{}: {error}", path.display()))?;
    RuleSet::parse(&text).map_err(|error| format!("{}: {error}", path.display()))
}

fn open_vault(explicit: Option<&str>) -> Result<Vault, String> {
    let root = explicit.map(PathBuf::from).unwrap_or_else(default_vault);
    Vault::open(root).map_err(|error| error.to_string())
}

fn parse_size(value: &str) -> Result<u64, String> {
    let lower = value.trim().to_ascii_lowercase();
    let (digits, scale) = match lower.strip_suffix("kb") {
        Some(digits) => (digits, 1024),
        None => match lower.strip_suffix("mb") {
            Some(digits) => (digits, 1024 * 1024),
            None => (lower.as_str(), 1),
        },
    };
    digits
        .trim()
        .parse::<u64>()
        .map(|number| number * scale)
        .map_err(|_| format!("{value:?} is not a size"))
}

fn report_json(report: &scan::Report) -> String {
    let findings: Vec<String> = report
        .findings
        .iter()
        .map(|finding| {
            format!(
                "{{\"path\":{},\"rule\":{},\"size\":{},\"sha256\":{},\"quarantined\":{}}}",
                json_string(&finding.path.to_string_lossy()),
                json_string(&finding.rule),
                finding.size,
                json_string(&finding.sha256),
                match &finding.quarantined {
                    Some(id) => json_string(id),
                    None => "null".to_string(),
                }
            )
        })
        .collect();
    let errors: Vec<String> = report
        .errors
        .iter()
        .map(|error| json_string(error))
        .collect();
    format!(
        "{{\"scanned\":{},\"bytes\":{},\"skipped\":{},\"findings\":[{}],\"errors\":[{}]}}",
        report.scanned,
        report.bytes,
        report.skipped,
        findings.join(","),
        errors.join(",")
    )
}

fn entry_json(entry: &quarantine::Entry) -> String {
    format!(
        "{{\"id\":{},\"rule\":{},\"size\":{},\"sha256\":{},\"original\":{}}}",
        json_string(&entry.id),
        json_string(&entry.rule),
        entry.size,
        json_string(&entry.sha256),
        json_string(&entry.original.to_string_lossy())
    )
}

fn json_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for character in value.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            control if (control as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", control as u32))
            }
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

/// The EICAR test file: an inert string every scanner is meant to detect.
fn eicar_bytes() -> Vec<u8> {
    let head = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$";
    let tail = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
    [head, tail].concat().into_bytes()
}

fn starter_rules() -> String {
    let pattern = eicar_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(" ");
    let mut text = String::new();
    for line in [
        "# loovguard rules",
        "#",
        "# Each block is a rule. A file is flagged when any criterion matches.",
        "#   pattern   hex bytes, ?? matches any single byte",
        "#   sha256    full file digest",
        "#   ext       only these extensions",
        "#   max_size  skip files larger than this many bytes",
        "#",
        "# The rule below matches the EICAR test file, which is inert and exists",
        "# only so a scanner can prove that detection works.",
        "",
        "[EICAR.Test.File]",
    ] {
        text.push_str(line);
        text.push('\n');
    }
    text.push_str(&format!("pattern = {pattern}\n"));
    text.push_str("ext = com, exe, txt\n");
    text
}

fn default_rules() -> PathBuf {
    program_data().join("rules.lg")
}

fn default_vault() -> PathBuf {
    program_data().join("quarantine")
}

fn program_data() -> PathBuf {
    #[cfg(windows)]
    {
        if let Ok(base) = env::var("PROGRAMDATA") {
            return PathBuf::from(base).join("loovguard");
        }
        PathBuf::from("C:\\ProgramData\\loovguard")
    }
    #[cfg(not(windows))]
    {
        if let Ok(base) = env::var("XDG_DATA_HOME") {
            return PathBuf::from(base).join("loovguard");
        }
        if let Ok(home) = env::var("HOME") {
            return PathBuf::from(home).join(".local/share/loovguard");
        }
        PathBuf::from("loovguard-data")
    }
}

fn default_watch_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    #[cfg(windows)]
    {
        if let Ok(profile) = env::var("USERPROFILE") {
            roots.push(PathBuf::from(&profile).join("Downloads"));
            roots.push(PathBuf::from(&profile).join("Desktop"));
        }
        if let Ok(temp) = env::var("TEMP") {
            roots.push(PathBuf::from(temp));
        }
    }
    #[cfg(not(windows))]
    {
        if let Ok(home) = env::var("HOME") {
            roots.push(PathBuf::from(&home).join("Downloads"));
            roots.push(PathBuf::from(&home).join("Desktop"));
        }
    }
    roots
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn size_parsing_accepts_suffixes() {
        assert_eq!(parse_size("1024").unwrap(), 1024);
        assert_eq!(parse_size("2kb").unwrap(), 2048);
        assert_eq!(parse_size("3MB").unwrap(), 3 * 1024 * 1024);
        assert!(parse_size("abc").is_err());
    }

    #[test]
    fn json_strings_escape_quotes_and_controls() {
        assert_eq!(json_string("a\"b"), "\"a\\\"b\"");
        assert_eq!(json_string("a\nb"), "\"a\\nb\"");
        assert_eq!(json_string("a\u{1}b"), "\"a\\u0001b\"");
    }

    #[test]
    fn starter_rules_detect_the_eicar_string() {
        let set = RuleSet::parse(&starter_rules()).expect("starter rules parse");
        assert_eq!(set.rules.len(), 1);
        let payload = eicar_bytes();
        let digest = sha256::digest(&payload);
        assert!(set
            .verdict("eicar.com", payload.len() as u64, &digest, &payload)
            .is_some());
    }

    #[test]
    fn flags_parse_values_and_switches() {
        let args: Vec<String> = ["a", "--json", "--rules", "x.lg", "--max-read=2048"]
            .iter()
            .map(|value| value.to_string())
            .collect();
        let flags = Flags::parse(&args).expect("parse");
        assert_eq!(flags.positional, vec!["a".to_string()]);
        assert!(flags.flag("json"));
        assert_eq!(flags.value("rules"), Some("x.lg"));
        assert_eq!(flags.value("max-read"), Some("2048"));
    }
}
