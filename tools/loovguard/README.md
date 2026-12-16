# loovguard

Signature scanner, quarantine and folder watcher for Windows. One binary, no
runtime, no dependencies.

```
loovguard scan <path>...          [--rules FILE] [--quarantine] [--json]
loovguard watch [--path DIR]...   [--rules FILE] [--interval SECS]
loovguard quarantine list | restore <id> | delete <id>
loovguard rules check <FILE> | init
```

## First run

```bat
loovguard rules init
loovguard scan "%USERPROFILE%\Downloads" --quarantine
loovguard quarantine list
```

`rules init` writes `%PROGRAMDATA%\loovguard\rules.lg`, which starts with one
rule for the EICAR test file. Create that file and the scanner reports it:

```bat
echo X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H* > eicar.com
loovguard scan . --quarantine
loovguard quarantine list
```

`scan` exits `1` when it finds something, so it drops straight into a scheduled
task or a script.

## Rules

One block per rule, keys on the lines below it. A file is flagged when any
criterion matches.

```ini
[My.Marker]
pattern  = 4c 4f 4f 56 ?? 47 55 41 52 44
ext      = exe, dll
max_size = 4194304

[My.KnownBad]
sha256 = 275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f
```

| Key | Meaning |
|---|---|
| `pattern` | hex bytes, `??` matches any byte |
| `sha256` | full file digest |
| `ext` | only these extensions |
| `max_size` | ignore larger files |

Files above 32 MB are counted as skipped rather than read; raise the limit with
`--max-read`.

## Quarantine

`--quarantine` moves a match into `%PROGRAMDATA%\loovguard\quarantine`, XORed with
a keystream derived from a local key (`key.bin`, created on first use). The header
keeps the original path, the rule and the digest, so `restore` puts the file back
where it was or wherever `--to` points. `delete` drops it for good.

## Watching

`loovguard watch` sweeps `Downloads`, `Desktop` and `%TEMP%` (or the `--path` you
give) every interval and quarantines anything a rule claims.

## What this is not

Be clear about the boundary, because the difference matters:

- **No filesystem filter driver.** A real-time antivirus hooks file opens in the
  kernel so a file is judged before it is used. This is a userspace watcher: it
  notices a new file within one interval, which is long enough for a dropped file
  to have already run. Installing a real filter needs a driver signed with an EV
  certificate and attested by Microsoft; that is out of scope here.
- **No signature feed.** The tool ships one inert test pattern. Everything it
  detects comes from rules you write.
- **No unpacking.** Packed or scripted payloads are not emulated, so a pattern
  inside a compressed archive will not be seen.
- **No self-protection.** Nothing stops a user or a program from editing the
  rules, the vault or the binary.

What it does well: a fast, dependency-free on-demand scanner with a quarantine
that actually round-trips, and a watcher that catches files landing in the usual
drop folders.

## Layout

```
src/sha256.rs      SHA-256, tested against published vectors
src/rules.rs       rule parsing and matching
src/scan.rs        directory walk, verdicts, optional quarantine
src/quarantine.rs  encrypted vault: store, list, restore, delete
src/watch.rs       interval sweep over the watched roots
src/main.rs        CLI
```

`cargo test` covers hashing, rule parsing, wildcard matching, scanning,
quarantining and the JSON escaping.
