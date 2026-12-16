//! `loovx` — inspect, diff and unpack `.loov` definition databases.

use loovx::json::{self, Value};
use loovx::loov::{self, Database};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const USAGE: &str = "\
loovx - reader for .loov virus-definition databases

USAGE:
    loovx header  <file> [--json]
    loovx verify  <file> [--strict] [--json]
    loovx entries <file> [--limit N] [--json]
    loovx names   <file> [--min-len N] [--json]
    loovx lookup  <file> (--term T | <term>) [--json]
    loovx diff    <old> <new> [--json]
    loovx dump    <file> [--out PATH]
";

const EXAMPLES: usize = 20;

struct Flags {
    json: bool,
    strict: bool,
    limit: Option<usize>,
    min_len: usize,
    out: Option<PathBuf>,
    term: Option<String>,
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("loovx: {message}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let mut args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        return Err(USAGE.trim_end().to_string());
    }
    let command = args.remove(0);
    if matches!(command.as_str(), "-h" | "--help" | "help") {
        print!("{USAGE}");
        return Ok(());
    }
    let (flags, positional) = split_args(args)?;
    let first = positional
        .first()
        .cloned()
        .ok_or_else(|| format!("missing <file>\n\n{USAGE}"))?;

    match command.as_str() {
        "header" => header(&first, flags.json),
        "verify" => verify(&first, &flags),
        "entries" => entries(&first, &flags),
        "names" => names(&first, &flags),
        "dump" => dump(&first, flags.out.clone()),
        "lookup" => {
            let term = match flags.term.clone() {
                Some(term) => term,
                None => positional
                    .get(1)
                    .map(|path| path.display().to_string())
                    .ok_or("lookup needs a term or --term")?,
            };
            lookup(&first, &term, flags.json)
        }
        "diff" => {
            let second = positional.get(1).cloned().ok_or("diff needs <old> <new>")?;
            diff(&first, &second, flags.json)
        }
        other => Err(format!("unknown command {other}\n\n{USAGE}")),
    }
}

fn split_args(args: Vec<String>) -> Result<(Flags, Vec<PathBuf>), String> {
    let mut flags = Flags {
        json: false,
        strict: false,
        limit: None,
        min_len: 4,
        out: None,
        term: None,
    };
    let mut positional = Vec::new();
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--json" => flags.json = true,
            "--strict" => flags.strict = true,
            "--limit" => flags.limit = Some(number(args.next(), "--limit")?),
            "--min-len" => flags.min_len = number(args.next(), "--min-len")?,
            "--term" => flags.term = Some(args.next().ok_or("--term needs a value")?),
            "-o" | "--out" => {
                let value = args.next().ok_or("--out needs a path")?;
                flags.out = Some(PathBuf::from(value));
            }
            other if other.starts_with('-') => {
                return Err(format!("unknown option {other}\n\n{USAGE}"));
            }
            other => positional.push(PathBuf::from(other)),
        }
    }
    Ok((flags, positional))
}

fn number(value: Option<String>, flag: &str) -> Result<usize, String> {
    let value = value.ok_or_else(|| format!("{flag} needs a number"))?;
    value
        .parse()
        .map_err(|_| format!("{flag} expects a number, got {value:?}"))
}

fn read(path: &Path) -> Result<Vec<u8>, String> {
    fs::read(path).map_err(|err| format!("{}: {err}", path.display()))
}

fn decrypt(path: &Path) -> Result<Vec<u8>, String> {
    let mut data = read(path)?;
    loov::decrypt(&mut data).map_err(|err| format!("{}: {err}", path.display()))?;
    Ok(data)
}

fn header(path: &Path, as_json: bool) -> Result<(), String> {
    let data = read(path)?;
    let header = loov::Header::parse(&data).map_err(|err| format!("{}: {err}", path.display()))?;
    if as_json {
        let doc = json::obj(vec![
            ("file", json::string(path.display().to_string())),
            ("size", json::num(data.len())),
            ("magic", json::bytes(&data[..loov::MAGIC.len()])),
            ("xor_key", json::int(loov::keystream_key(data.len()) as u64)),
            ("records", json::num(header.records as usize)),
            ("array_a", json::num(header.array_a as usize)),
            ("array_b", json::num(header.array_b as usize)),
            ("labels", json::num(header.labels as usize)),
            ("string_table", json::num(header.string_table as usize)),
            ("hash_records", json::num(header.hash_records as usize)),
            ("blobs", json::num(header.blobs as usize)),
            ("index", json::num(header.index as usize)),
            (
                "tail",
                json::arr(header.tail.iter().map(|&n| json::num(n as usize)).collect()),
            ),
        ]);
        println!("{}", doc.render());
        return Ok(());
    }
    println!("file            {} ({} bytes)", path.display(), data.len());
    println!("magic           {}", String::from_utf8_lossy(&data[..5]));
    println!("xor key         0x{:02x}", loov::keystream_key(data.len()));
    println!("records         {}", header.records);
    println!("array_a         {}", header.array_a);
    println!("array_b         {}", header.array_b);
    println!("labels          {}", header.labels);
    println!("string_table    {}", header.string_table);
    println!("hash_records    {}", header.hash_records);
    println!("blobs           {}", header.blobs);
    println!("index           {}", header.index);
    for (index, count) in header.tail.iter().enumerate() {
        println!("tail[{index}]         {count}");
    }
    Ok(())
}

fn verify(path: &Path, flags: &Flags) -> Result<(), String> {
    let data = decrypt(path)?;
    let db = loov::parse(&data).map_err(|err| format!("{}: {err}", path.display()))?;
    let trailing = data.len().saturating_sub(db.consumed);
    let area = Area::scan(&data[db.consumed..]);
    let classes = class_histogram(&db);

    if flags.json {
        let extra = match &db.extra {
            Some(extra) => json::obj(vec![
                ("count", json::num(extra.count as usize)),
                ("values_a", json::num(extra.values_a.len())),
                ("values_b", json::num(extra.values_b.len())),
            ]),
            None => Value::Bool(false),
        };
        let doc = json::obj(vec![
            ("file", json::string(path.display().to_string())),
            ("size", json::num(data.len())),
            ("records", json::num(db.records.len())),
            (
                "classes",
                json::arr(
                    classes
                        .iter()
                        .map(|(class, count)| {
                            json::obj(vec![
                                ("class", json::num(*class as usize)),
                                ("count", json::num(*count)),
                            ])
                        })
                        .collect(),
                ),
            ),
            ("offsets_a", json::num(db.offsets_a.len())),
            ("offsets_b", json::num(db.offsets_b.len())),
            ("array_a", json::num(db.array_a.len())),
            ("array_b", json::num(db.array_b.len())),
            ("labels", json::num(db.labels.len())),
            (
                "labels_split",
                match db.labels_split {
                    Some(index) => json::num(index),
                    None => Value::Bool(false),
                },
            ),
            (
                "strings",
                json::arr(vec![
                    json::num(db.strings[0].len()),
                    json::num(db.strings[1].len()),
                ]),
            ),
            ("hashes", json::num(db.hashes.len())),
            ("blobs", json::num(db.blobs.len())),
            ("index", json::num(db.index.len())),
            (
                "tail",
                json::arr(
                    db.tail
                        .iter()
                        .map(|values| json::num(values.len()))
                        .collect(),
                ),
            ),
            ("extra", extra),
            ("consumed", json::num(db.consumed)),
            ("data_area", area.to_json()),
        ]);
        println!("{}", doc.render());
    } else {
        println!(
            "file                {} ({} bytes)",
            path.display(),
            data.len()
        );
        println!("records             {}", db.records.len());
        println!(
            "record classes      {}",
            classes
                .iter()
                .map(|(class, count)| format!("{class}:{count}"))
                .collect::<Vec<_>>()
                .join(" ")
        );
        println!("offsets_a           {}", db.offsets_a.len());
        println!("offsets_b           {}", db.offsets_b.len());
        println!("array_a             {}", db.array_a.len());
        println!("array_b             {}", db.array_b.len());
        match db.labels_split {
            Some(index) => println!("labels              {} (split at {index})", db.labels.len()),
            None => println!("labels              {}", db.labels.len()),
        }
        println!(
            "string tables       {} + {}",
            db.strings[0].len(),
            db.strings[1].len()
        );
        println!("hash records        {}", db.hashes.len());
        for (index, hash) in db.hashes.iter().enumerate() {
            println!(
                "  hash[{index}]         class {} value 0x{:06x} {}",
                hash.class,
                hash.value,
                hash.text_lossy()
            );
        }
        println!("blobs               {}", db.blobs.len());
        println!("index               {}", db.index.len());
        println!(
            "tail arrays         {:?}",
            db.tail.iter().map(Vec::len).collect::<Vec<_>>()
        );
        match &db.extra {
            Some(extra) => println!(
                "trailing stage      count {} ({} + {} values)",
                extra.count,
                extra.values_a.len(),
                extra.values_b.len()
            ),
            None => println!("trailing stage      absent"),
        }
        println!("consumed            0x{:x}", db.consumed);
        println!(
            "header records      {} ({})",
            db.header.records,
            if db.header.records as usize == db.records.len() {
                "consistent with table"
            } else {
                "MISMATCH against table"
            }
        );
        println!(
            "data area           {} byte(s): {}",
            trailing,
            area.describe()
        );
    }

    if trailing != 0 && flags.strict {
        return Err(format!(
            "layout consumed 0x{:x} of 0x{:x} bytes",
            db.consumed,
            data.len()
        ));
    }
    Ok(())
}

/// Shape of the bytes the recovered loader does not walk.
struct Area {
    bytes: usize,
    groups: usize,
    high_byte_zero: usize,
}

impl Area {
    fn scan(data: &[u8]) -> Area {
        let groups = data.len() / 4;
        let high_byte_zero = data.chunks_exact(4).filter(|group| group[0] == 0).count();
        Area {
            bytes: data.len(),
            groups,
            high_byte_zero,
        }
    }

    fn describe(&self) -> String {
        if self.groups == 0 {
            return "empty".to_string();
        }
        format!(
            "{}/{} 4-byte groups lead with 0x00 ({:.1}%)",
            self.high_byte_zero,
            self.groups,
            100.0 * self.high_byte_zero as f64 / self.groups as f64
        )
    }

    fn to_json(&self) -> Value {
        json::obj(vec![
            ("bytes", json::num(self.bytes)),
            ("groups", json::num(self.groups)),
            ("high_byte_zero", json::num(self.high_byte_zero)),
        ])
    }
}

fn class_histogram(db: &Database<'_>) -> Vec<(u8, usize)> {
    let mut counts: BTreeMap<u8, usize> = BTreeMap::new();
    for record in &db.records {
        *counts.entry(record.class).or_default() += 1;
    }
    counts.into_iter().collect()
}

fn entries(path: &Path, flags: &Flags) -> Result<(), String> {
    let data = decrypt(path)?;
    let db = loov::parse(&data).map_err(|err| format!("{}: {err}", path.display()))?;
    let limit = flags.limit.unwrap_or(usize::MAX);
    if flags.json {
        let items = db
            .records
            .iter()
            .take(limit)
            .enumerate()
            .map(|(index, record)| {
                json::obj(vec![
                    ("index", json::num(index)),
                    ("class", json::num(record.class as usize)),
                    ("text", json::bytes(record.text)),
                ])
            })
            .collect();
        println!(
            "{}",
            json::obj(vec![
                ("total", json::num(db.records.len())),
                ("entries", json::arr(items)),
            ])
            .render()
        );
        return Ok(());
    }
    for (index, record) in db.records.iter().take(limit).enumerate() {
        println!("{index:6}  class {}  {}", record.class, record.text_lossy());
    }
    println!("{} record(s) total", db.records.len());
    Ok(())
}

fn names(path: &Path, flags: &Flags) -> Result<(), String> {
    let data = decrypt(path)?;
    let tokens: BTreeSet<&[u8]> = loov::name_tokens(&data, flags.min_len)
        .into_iter()
        .collect();
    if flags.json {
        println!(
            "{}",
            json::obj(vec![
                ("min_len", json::num(flags.min_len)),
                ("count", json::num(tokens.len())),
                (
                    "names",
                    json::arr(tokens.iter().map(|token| json::bytes(token)).collect()),
                ),
            ])
            .render()
        );
        return Ok(());
    }
    for token in &tokens {
        println!("{}", String::from_utf8_lossy(token));
    }
    eprintln!("{} distinct name(s)", tokens.len());
    Ok(())
}

fn dump(path: &Path, out: Option<PathBuf>) -> Result<(), String> {
    let data = decrypt(path)?;
    let target = out.unwrap_or_else(|| PathBuf::from(format!("{}.dec", path.display())));
    fs::write(&target, &data).map_err(|err| format!("{}: {err}", target.display()))?;
    println!("wrote {} byte(s) to {}", data.len(), target.display());
    Ok(())
}

fn lookup(path: &Path, term: &str, as_json: bool) -> Result<(), String> {
    let data = decrypt(path)?;
    let db = loov::parse(&data).map_err(|err| format!("{}: {err}", path.display()))?;
    let mut hits: Vec<(String, usize, String)> = Vec::new();

    if let Some(needle) = parse_number(term) {
        check_table(&mut hits, "offsets_a", &db.offsets_a, needle);
        check_table(&mut hits, "offsets_b", &db.offsets_b, needle);
        check_table(&mut hits, "array_a", &db.array_a, needle);
        check_table(&mut hits, "array_b", &db.array_b, needle);
        check_table(&mut hits, "index", &db.index, needle);
        for (index, values) in db.tail.iter().enumerate() {
            check_table(&mut hits, &format!("tail[{index}]"), values, needle);
        }
        if let Some(extra) = &db.extra {
            check_table(&mut hits, "extra.values_a", &extra.values_a, needle);
            check_table(&mut hits, "extra.values_b", &extra.values_b, needle);
        }
        for (index, hash) in db.hashes.iter().enumerate() {
            if hash.value == needle {
                hits.push((
                    "hashes".to_string(),
                    index,
                    format!("value 0x{:06x} {}", hash.value, hash.text_lossy()),
                ));
            }
        }
    }

    let needle = term.to_lowercase();
    for (index, record) in db.records.iter().enumerate() {
        if record.text_lossy().to_lowercase().contains(&needle) {
            hits.push(("records".to_string(), index, record.text_lossy()));
        }
    }
    for (index, hash) in db.hashes.iter().enumerate() {
        if hash.text_lossy().to_lowercase().contains(&needle) {
            hits.push(("hashes".to_string(), index, hash.text_lossy()));
        }
    }

    if as_json {
        let items = hits
            .iter()
            .map(|(table, index, detail)| {
                json::obj(vec![
                    ("table", json::string(table.clone())),
                    ("index", json::num(*index)),
                    ("detail", json::string(detail.clone())),
                ])
            })
            .collect();
        println!(
            "{}",
            json::obj(vec![
                ("term", json::string(term)),
                ("hits", json::arr(items)),
            ])
            .render()
        );
        return Ok(());
    }
    for (table, index, detail) in &hits {
        println!("{table}[{index}]  {detail}");
    }
    println!("{} hit(s) for {term:?}", hits.len());
    Ok(())
}

fn check_table(hits: &mut Vec<(String, usize, String)>, table: &str, values: &[u32], needle: u32) {
    for (index, value) in values.iter().enumerate() {
        if *value == needle {
            hits.push((table.to_string(), index, format!("0x{value:08x}")));
        }
    }
}

fn parse_number(term: &str) -> Option<u32> {
    let trimmed = term.trim();
    match trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        Some(hex) => u32::from_str_radix(hex, 16).ok(),
        None => trimmed.parse::<u32>().ok(),
    }
}

fn diff(old_path: &Path, new_path: &Path, as_json: bool) -> Result<(), String> {
    let old_data = decrypt(old_path)?;
    let new_data = decrypt(new_path)?;
    let old = loov::parse(&old_data).map_err(|err| format!("{}: {err}", old_path.display()))?;
    let new = loov::parse(&new_data).map_err(|err| format!("{}: {err}", new_path.display()))?;

    let records = compare(&record_keys(&old), &record_keys(&new));
    let names = compare(&name_keys(&old_data), &name_keys(&new_data));
    let hashes = compare(&hash_keys(&old), &hash_keys(&new));

    if as_json {
        println!(
            "{}",
            json::obj(vec![
                ("old", json::string(old_path.display().to_string())),
                ("new", json::string(new_path.display().to_string())),
                ("records", records.to_json()),
                ("names", names.to_json()),
                ("hashes", hashes.to_json()),
            ])
            .render()
        );
        return Ok(());
    }

    for (label, delta) in [
        ("records", &records),
        ("names", &names),
        ("hashes", &hashes),
    ] {
        println!(
            "{label:<8} +{} -{} ({} -> {})",
            delta.added.len(),
            delta.removed.len(),
            delta.old_total,
            delta.new_total
        );
        for item in delta.added.iter().take(EXAMPLES) {
            println!("  + {item}");
        }
        for item in delta.removed.iter().take(EXAMPLES) {
            println!("  - {item}");
        }
    }
    Ok(())
}

struct Delta {
    old_total: usize,
    new_total: usize,
    added: Vec<String>,
    removed: Vec<String>,
}

impl Delta {
    fn to_json(&self) -> Value {
        json::obj(vec![
            ("old_total", json::num(self.old_total)),
            ("new_total", json::num(self.new_total)),
            ("added", json::num(self.added.len())),
            ("removed", json::num(self.removed.len())),
            (
                "examples_added",
                json::arr(
                    self.added
                        .iter()
                        .take(EXAMPLES)
                        .map(|item| json::string(item.clone()))
                        .collect(),
                ),
            ),
            (
                "examples_removed",
                json::arr(
                    self.removed
                        .iter()
                        .take(EXAMPLES)
                        .map(|item| json::string(item.clone()))
                        .collect(),
                ),
            ),
        ])
    }
}

fn compare(old: &BTreeMap<String, usize>, new: &BTreeMap<String, usize>) -> Delta {
    let mut added = Vec::new();
    for (key, count) in new {
        let previous = old.get(key).copied().unwrap_or(0);
        for _ in previous..*count {
            added.push(key.clone());
        }
    }
    let mut removed = Vec::new();
    for (key, count) in old {
        let current = new.get(key).copied().unwrap_or(0);
        for _ in current..*count {
            removed.push(key.clone());
        }
    }
    added.sort();
    removed.sort();
    Delta {
        old_total: old.values().sum(),
        new_total: new.values().sum(),
        added,
        removed,
    }
}

fn record_keys(db: &Database<'_>) -> BTreeMap<String, usize> {
    let mut counts = BTreeMap::new();
    for record in &db.records {
        *counts
            .entry(format!("{}:{}", record.class, record.text_lossy()))
            .or_insert(0) += 1;
    }
    counts
}

fn hash_keys(db: &Database<'_>) -> BTreeMap<String, usize> {
    let mut counts = BTreeMap::new();
    for hash in &db.hashes {
        *counts
            .entry(format!("0x{:06x} {}", hash.value, hash.text_lossy()))
            .or_insert(0) += 1;
    }
    counts
}

fn name_keys(data: &[u8]) -> BTreeMap<String, usize> {
    let mut counts = BTreeMap::new();
    for token in loov::name_tokens(data, 4) {
        *counts
            .entry(String::from_utf8_lossy(token).into_owned())
            .or_insert(0) += 1;
    }
    counts
}
