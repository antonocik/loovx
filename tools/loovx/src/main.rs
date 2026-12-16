//! `loovx` — inspect and unpack `.loov` virus-definition databases.

mod loov;

use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const USAGE: &str = "\
loovx - reader for .loov virus-definition databases

USAGE:
    loovx header  <file>              print the 32-byte header
    loovx verify  <file> [--strict]   decrypt, parse every table, report coverage
    loovx entries <file> [--limit N]  list the primary record table
    loovx names   <file> [--min-len N]
                                      list NUL-delimited printable names
    loovx dump    <file> [--out PATH] write the decrypted database
";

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

    let mut path: Option<PathBuf> = None;
    let mut limit: Option<usize> = None;
    let mut min_len = 4usize;
    let mut out: Option<PathBuf> = None;
    let mut strict = false;

    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--limit" => limit = Some(number(args.next(), "--limit")?),
            "--min-len" => min_len = number(args.next(), "--min-len")?,
            "--strict" => strict = true,
            "-o" | "--out" => {
                let value = args.next().ok_or("--out needs a path")?;
                out = Some(PathBuf::from(value));
            }
            other if other.starts_with('-') => {
                return Err(format!("unknown option {other}\n\n{USAGE}"));
            }
            other => path = Some(PathBuf::from(other)),
        }
    }

    let path = path.ok_or_else(|| format!("missing <file>\n\n{USAGE}"))?;
    match command.as_str() {
        "header" => header(&path),
        "verify" => verify(&path, strict),
        "entries" => entries(&path, limit),
        "names" => names(&path, min_len),
        "dump" => dump(&path, out),
        other => Err(format!("unknown command {other}\n\n{USAGE}")),
    }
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

fn header(path: &Path) -> Result<(), String> {
    let data = read(path)?;
    let header = loov::Header::parse(&data).map_err(|err| format!("{}: {err}", path.display()))?;
    println!("file            {} ({} bytes)", path.display(), data.len());
    println!("magic           {}", String::from_utf8_lossy(&data[..5]));
    println!("xor key        0x{:02x}", loov::keystream_key(data.len()));
    println!("records        {}", header.records);
    println!("array_a        {}", header.array_a);
    println!("array_b        {}", header.array_b);
    println!("labels         {}", header.labels);
    println!("string_table   {}", header.string_table);
    println!("hash_records   {}", header.hash_records);
    println!("blobs          {}", header.blobs);
    println!("index          {}", header.index);
    for (i, count) in header.tail.iter().enumerate() {
        println!("tail[{i}]        {count}");
    }
    Ok(())
}

fn verify(path: &Path, strict: bool) -> Result<(), String> {
    let data = decrypt(path)?;
    let db = loov::parse(&data).map_err(|err| format!("{}: {err}", path.display()))?;

    let mut classes = BTreeSet::new();
    for record in &db.records {
        classes.insert(record.class);
    }

    println!("file                {} ({} bytes)", path.display(), data.len());
    println!("records             {}", db.records.len());
    println!(
        "record classes      {}",
        classes
            .iter()
            .map(|class| {
                let count = db.records.iter().filter(|r| r.class == *class).count();
                format!("{class}:{count}")
            })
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
    println!(
        "hash records        {} ({} byte digests)",
        db.hashes.len(),
        loov_digest_len(&db)
    );
    println!("blobs               {}", db.blobs.len());
    println!("index               {}", db.index.len());
    println!(
        "tail arrays         {:?}",
        db.tail.iter().map(Vec::len).collect::<Vec<_>>()
    );
    println!(
        "header records      {} ({})",
        db.header.records,
        if db.header.records as usize == db.records.len() {
            "consistent with table"
        } else {
            "MISMATCH against table"
        }
    );
    for (index, hash) in db.hashes.iter().enumerate() {
        println!(
            "hash[{index}]           class {} value 0x{:06x} {}",
            hash.class,
            hash.value,
            hash.text_lossy()
        );
    }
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
    let trailing = data.len().saturating_sub(db.consumed);
    println!("data area           {trailing} byte(s) after the last table");
    if trailing != 0 && strict {
        return Err(format!(
            "layout consumed 0x{:x} of 0x{:x} bytes",
            db.consumed,
            data.len()
        ));
    }
    Ok(())
}

fn loov_digest_len(db: &loov::Database<'_>) -> usize {
    db.hashes.first().map(|hash| hash.digest.len()).unwrap_or(0)
}

fn entries(path: &Path, limit: Option<usize>) -> Result<(), String> {
    let data = decrypt(path)?;
    let db = loov::parse(&data).map_err(|err| format!("{}: {err}", path.display()))?;
    for (index, record) in db.records.iter().enumerate() {
        if limit.is_some_and(|limit| index >= limit) {
            break;
        }
        println!("{index:6}  class {}  {}", record.class, record.text_lossy());
    }
    println!("{} record(s) total", db.records.len());
    Ok(())
}

fn names(path: &Path, min_len: usize) -> Result<(), String> {
    let data = decrypt(path)?;
    let tokens: BTreeSet<&[u8]> = loov::name_tokens(&data, min_len).into_iter().collect();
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
