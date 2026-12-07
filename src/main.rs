//! `fourfold` command-line tool. See README.md.

#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use fourfold::Error;
use fourfold::format::{self, Argon2Params, DecryptOptions, EncryptOptions};
use fourfold::keys::{PublicKey, SecretKey, fingerprint_hex};
use fourfold::sig::{SigPublic, SigSecret};
use zeroize::Zeroizing;

const ABOUT: &str = "Paranoid hybrid encryption: X448 + ML-KEM-1024 + FrodoKEM-1344 + HQC-256 (+ passphrase); signatures Ed448 + ML-DSA-87 + SLH-DSA. UNAUDITED.";

enum Cmd {
    Keygen {
        output: PathBuf,
        public: Option<PathBuf>,
    },
    Pubkey {
        identity: PathBuf,
        output: Option<PathBuf>,
    },
    Import {
        file: PathBuf,
    },
    List,
    Encrypt {
        recipients: Vec<String>,
        passphrase: bool,
        passphrase_file: Option<PathBuf>,
        sign: Option<PathBuf>,
        anonymous: bool,
        output: Option<PathBuf>,
        input: Option<PathBuf>,
    },
    Decrypt {
        identity: PathBuf,
        passphrase_file: Option<PathBuf>,
        verify_key: Option<String>,
        output: Option<PathBuf>,
        input: Option<PathBuf>,
    },
    SigKeygen {
        output: PathBuf,
        public: Option<PathBuf>,
    },
    Sign {
        identity: PathBuf,
        output: Option<PathBuf>,
        input: Option<PathBuf>,
    },
    Verify {
        key: String,
        signature: PathBuf,
        input: Option<PathBuf>,
    },
}

/// One command-line option: short letter, long name, whether it takes a value, help text.
struct Opt(Option<char>, &'static str, bool, &'static str);

/// Command name, positional argument (name, required), options, help text.
struct Spec(
    &'static str,
    Option<(&'static str, bool)>,
    &'static [Opt],
    &'static str,
);

const SPECS: &[Spec] = &[
    Spec(
        "keygen",
        None,
        &[
            Opt(
                Some('o'),
                "output",
                true,
                "Secret key file to create [default: fourfold.key]",
            ),
            Opt(
                None,
                "public",
                true,
                "Public key file (default: <output>.pub)",
            ),
        ],
        "Generate an FF1 encryption key pair: secret file (0600) and .pub file",
    ),
    Spec(
        "pubkey",
        None,
        &[
            Opt(Some('i'), "identity", true, "Secret key file (required)"),
            Opt(
                Some('o'),
                "output",
                true,
                "Public key file (default: stdout)",
            ),
        ],
        "Write the public key of a secret key file",
    ),
    Spec(
        "import",
        Some(("FILE", true)),
        &[],
        "Copy a public key (.pub, FF1 or FS1) into the keyring ($FOURFOLD_HOME or ~/.config/fourfold/keys)",
    ),
    Spec(
        "list",
        None,
        &[],
        "List keys in the keyring with fingerprints",
    ),
    Spec(
        "encrypt",
        Some(("INPUT", false)),
        &[
            Opt(
                Some('r'),
                "recipient",
                true,
                "Path to a .pub file or a fingerprint (unique prefix, >= 16 hex) from the keyring; repeatable, at least one",
            ),
            Opt(
                Some('p'),
                "passphrase",
                false,
                "Add a passphrase layer (Argon2id); prompted unless --passphrase-file is given",
            ),
            Opt(
                None,
                "passphrase-file",
                true,
                "Read the passphrase (first line) from this file, e.g. /dev/fd/3 or a FIFO; implies --passphrase",
            ),
            Opt(
                Some('s'),
                "sign",
                true,
                "FS1 signing secret key file (sign-then-encrypt, bound to header)",
            ),
            Opt(
                Some('a'),
                "anonymous",
                false,
                "Hide recipient fingerprints in the header (anonymous stanzas)",
            ),
            Opt(
                Some('o'),
                "output",
                true,
                "Output file, created only on success (default: stdout)",
            ),
        ],
        "Encrypt to one or more recipients",
    ),
    Spec(
        "decrypt",
        Some(("INPUT", false)),
        &[
            Opt(Some('i'), "identity", true, "Secret key file (required)"),
            Opt(
                None,
                "passphrase-file",
                true,
                "Read the passphrase (first line) from this file instead of prompting",
            ),
            Opt(
                Some('k'),
                "verify-key",
                true,
                "Expected signer: path to an FS1 .pub file or a fingerprint from the keyring (required for signed files)",
            ),
            Opt(
                Some('o'),
                "output",
                true,
                "Output file, created only on success (default: stdout; check the exit status)",
            ),
        ],
        "Decrypt with a secret key file",
    ),
    Spec(
        "sig-keygen",
        None,
        &[
            Opt(
                Some('o'),
                "output",
                true,
                "Secret key file to create [default: fourfold-sign.key]",
            ),
            Opt(
                None,
                "public",
                true,
                "Public key file (default: <output>.pub)",
            ),
        ],
        "Generate an FS1 signing key pair",
    ),
    Spec(
        "sign",
        Some(("INPUT", false)),
        &[
            Opt(
                Some('i'),
                "identity",
                true,
                "Signing secret key file (required)",
            ),
            Opt(
                Some('o'),
                "output",
                true,
                "Signature file (default: <input>.sig, or stdout for stdin input)",
            ),
        ],
        "Sign a file (writes a detached binary signature)",
    ),
    Spec(
        "verify",
        Some(("INPUT", false)),
        &[
            Opt(
                Some('k'),
                "key",
                true,
                "Signer: path to an FS1 .pub file or a fingerprint from the keyring (required)",
            ),
            Opt(Some('s'), "signature", true, "Signature file (required)"),
        ],
        "Verify a detached signature: all three component signatures must verify",
    ),
];

fn usage() -> String {
    let mut s = format!("{ABOUT}\n\nUsage: fourfold <COMMAND> [OPTIONS]\n\nCommands:\n");
    for Spec(name, _, _, help) in SPECS {
        s.push_str(&format!("  {name:<11} {help}\n"));
    }
    s.push_str("\nRun `fourfold <COMMAND> --help` for the options of a command.\n");
    s
}

fn command_usage(spec: &Spec) -> String {
    let Spec(name, pos, opts, help) = spec;
    let pos = match pos {
        Some((p, true)) => format!(" <{p}>"),
        Some((p, false)) => format!(" [{p}]"),
        None => String::new(),
    };
    let mut s = format!("{help}\n\nUsage: fourfold {name} [OPTIONS]{pos}\n\nOptions:\n");
    for Opt(short, long, value, help) in opts.iter() {
        let short = short.map(|c| format!("-{c}, ")).unwrap_or_default();
        let value = if *value { " <VALUE>" } else { "" };
        s.push_str(&format!(
            "  {:<30} {help}\n",
            format!("{short}--{long}{value}")
        ));
    }
    s.push_str(&format!("  {:<30} Print help\n", "-h, --help"));
    s
}

/// Parsed command line: option values by long name, in order, and positional arguments.
struct Parsed {
    values: Vec<(&'static str, OsString)>,
    positional: Vec<OsString>,
}

impl Parsed {
    fn all(&self, long: &str) -> Vec<&OsString> {
        self.values
            .iter()
            .filter(|(l, _)| *l == long)
            .map(|(_, v)| v)
            .collect()
    }
    fn last(&self, long: &str) -> Option<PathBuf> {
        self.all(long).last().map(PathBuf::from)
    }
    fn flag(&self, long: &str) -> bool {
        !self.all(long).is_empty()
    }
    fn need(&self, long: &str) -> Result<PathBuf, String> {
        self.last(long)
            .ok_or_else(|| format!("missing required option --{long}"))
    }
    fn text(&self, long: &str) -> Result<String, String> {
        self.need(long)?
            .into_os_string()
            .into_string()
            .map_err(|_| format!("--{long}: not valid UTF-8"))
    }
}

enum Parse {
    Run(Cmd),
    Print(String),
}

fn parse_args(args: Vec<OsString>) -> Result<Parse, String> {
    let mut it = args.into_iter();
    let Some(name) = it.next() else {
        return Err(format!("missing command\n\n{}", usage()));
    };
    let name = name.to_string_lossy().into_owned();
    match name.as_str() {
        "-h" | "--help" | "help" => return Ok(Parse::Print(usage())),
        "-V" | "--version" => {
            return Ok(Parse::Print(format!(
                "fourfold {}\n",
                env!("CARGO_PKG_VERSION")
            )));
        }
        _ => {}
    }
    let spec = SPECS
        .iter()
        .find(|s| s.0 == name)
        .ok_or_else(|| format!("unknown command '{name}'\n\n{}", usage()))?;
    let opts = spec.2;
    let mut p = Parsed {
        values: Vec::new(),
        positional: Vec::new(),
    };
    let mut only_positional = false;
    while let Some(arg) = it.next() {
        let text = arg.to_str().unwrap_or("");
        if only_positional || text == "-" || !text.starts_with('-') {
            p.positional.push(arg);
            continue;
        }
        if text == "--" {
            only_positional = true;
            continue;
        }
        if text == "-h" || text == "--help" {
            return Ok(Parse::Print(command_usage(spec)));
        }
        let (opt, inline) = if let Some(rest) = text.strip_prefix("--") {
            let (key, val) = match rest.split_once('=') {
                Some((k, v)) => (k, Some(OsString::from(v))),
                None => (rest, None),
            };
            (opts.iter().find(|o| o.1 == key), val)
        } else {
            let mut chars = text[1..].chars();
            let c = chars.next();
            let rest = chars.as_str();
            let val = (!rest.is_empty()).then(|| OsString::from(rest));
            (opts.iter().find(|o| o.0 == c), val)
        };
        let Some(Opt(_, long, takes_value, _)) = opt else {
            return Err(format!(
                "{name}: unknown option '{text}'\n\n{}",
                command_usage(spec)
            ));
        };
        let value = match (takes_value, inline) {
            (true, Some(v)) => v,
            (true, None) => it
                .next()
                .ok_or_else(|| format!("{name}: option --{long} needs a value"))?,
            (false, None) => OsString::new(),
            (false, Some(_)) => return Err(format!("{name}: option --{long} takes no value")),
        };
        p.values.push((long, value));
    }
    let max_pos = usize::from(spec.1.is_some());
    if p.positional.len() > max_pos {
        return Err(format!(
            "{name}: unexpected argument {:?}",
            p.positional[max_pos]
        ));
    }
    if let Some((pos, true)) = spec.1
        && p.positional.is_empty()
    {
        return Err(format!("{name}: missing <{pos}>"));
    }
    let input = p
        .positional
        .first()
        .filter(|a| *a != "-")
        .map(PathBuf::from);
    let cmd = match name.as_str() {
        "keygen" => Cmd::Keygen {
            output: p.last("output").unwrap_or_else(|| "fourfold.key".into()),
            public: p.last("public"),
        },
        "pubkey" => Cmd::Pubkey {
            identity: p.need("identity")?,
            output: p.last("output"),
        },
        "import" => Cmd::Import {
            file: input.expect("required positional"),
        },
        "list" => Cmd::List,
        "encrypt" => {
            let recipients = p
                .all("recipient")
                .into_iter()
                .map(|r| {
                    r.to_str()
                        .map(str::to_owned)
                        .ok_or_else(|| "--recipient: not valid UTF-8".to_string())
                })
                .collect::<Result<Vec<_>, _>>()?;
            if recipients.is_empty() {
                return Err("encrypt: at least one --recipient is required".into());
            }
            Cmd::Encrypt {
                recipients,
                passphrase: p.flag("passphrase"),
                passphrase_file: p.last("passphrase-file"),
                sign: p.last("sign"),
                anonymous: p.flag("anonymous"),
                output: p.last("output"),
                input,
            }
        }
        "decrypt" => {
            let verify_key = match p.last("verify-key") {
                Some(v) => Some(
                    v.into_os_string()
                        .into_string()
                        .map_err(|_| "--verify-key: not valid UTF-8".to_string())?,
                ),
                None => None,
            };
            Cmd::Decrypt {
                identity: p.need("identity")?,
                passphrase_file: p.last("passphrase-file"),
                verify_key,
                output: p.last("output"),
                input,
            }
        }
        "sig-keygen" => Cmd::SigKeygen {
            output: p
                .last("output")
                .unwrap_or_else(|| "fourfold-sign.key".into()),
            public: p.last("public"),
        },
        "sign" => Cmd::Sign {
            identity: p.need("identity")?,
            output: p.last("output"),
            input,
        },
        "verify" => Cmd::Verify {
            key: p.text("key")?,
            signature: p.need("signature")?,
            input,
        },
        _ => unreachable!("every spec has a branch"),
    };
    Ok(Parse::Run(cmd))
}

/// Read one line from the controlling terminal with echo turned off; the terminal mode is restored afterwards.
fn prompt_hidden(prompt: &str) -> Result<Zeroizing<String>, String> {
    use rustix::termios::{LocalModes, OptionalActions, tcgetattr, tcsetattr};
    let tty = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .map_err(|e| format!("/dev/tty: {e} (use --passphrase-file)"))?;
    let saved = tcgetattr(&tty).map_err(|e| format!("/dev/tty: {e}"))?;
    let mut quiet = saved.clone();
    quiet.local_modes.remove(LocalModes::ECHO);
    quiet.local_modes.insert(LocalModes::ECHONL);
    (&tty)
        .write_all(prompt.as_bytes())
        .map_err(|e| e.to_string())?;
    tcsetattr(&tty, OptionalActions::Flush, &quiet).map_err(|e| format!("/dev/tty: {e}"))?;
    let mut line = Zeroizing::new(Vec::new());
    let mut byte = Zeroizing::new([0u8; 1]);
    let res = loop {
        match (&tty).read(&mut byte[..]) {
            Ok(0) => break Ok(()),
            Ok(_) if byte[0] == b'\n' => break Ok(()),
            Ok(_) if line.len() < 64 * 1024 => line.push(byte[0]),
            Ok(_) => break Err("passphrase too long".to_string()),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => break Err(e.to_string()),
        }
    };
    let restored = tcsetattr(&tty, OptionalActions::Now, &saved);
    res?;
    restored.map_err(|e| format!("/dev/tty: {e}"))?;
    let text = line.strip_suffix(b"\r").unwrap_or(&line);
    Ok(Zeroizing::new(
        std::str::from_utf8(text)
            .map_err(|_| "passphrase is not UTF-8".to_string())?
            .to_owned(),
    ))
}

fn keyring_dir() -> PathBuf {
    if let Some(d) = std::env::var_os("FOURFOLD_HOME") {
        return PathBuf::from(d);
    }
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    home.join(".config/fourfold/keys")
}

fn fail<T>(msg: impl Into<String>) -> Result<T, String> {
    Err(msg.into())
}

fn err(e: Error) -> String {
    e.to_string()
}

fn write_new(path: &Path, data: &[u8], secret: bool) -> Result<(), String> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(if secret { 0o600 } else { 0o644 });
    }
    let mut f = opts
        .open(path)
        .map_err(|e| format!("{}: {e} (refusing to overwrite)", path.display()))?;
    f.write_all(data).map_err(|e| e.to_string())?;
    f.sync_all().map_err(|e| e.to_string())
}

/// Write a key pair: both files must be new; if the public file fails, the secret file is removed again.
fn write_pair(secret: &Path, sk: &[u8], public: &Path, pk: &[u8]) -> Result<(), String> {
    for p in [secret, public] {
        if p.exists() {
            return fail(format!("{}: exists (refusing to overwrite)", p.display()));
        }
    }
    write_new(secret, sk, true)?;
    write_new(public, pk, false).inspect_err(|_| {
        let _ = fs::remove_file(secret);
    })
}

fn read_secret_text(path: &Path) -> Result<Zeroizing<String>, String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(path)
            .map_err(|e| format!("{}: {e}", path.display()))?
            .permissions()
            .mode();
        if mode & 0o077 != 0 && std::env::var("FOURFOLD_ALLOW_OPEN_KEY").as_deref() != Ok("1") {
            return fail(format!(
                "{}: secret key is accessible by other users (mode {:o}); run: chmod 600 {}",
                path.display(),
                mode & 0o777,
                path.display()
            ));
        }
    }
    let s = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(Zeroizing::new(s))
}

fn open_input(p: &Option<PathBuf>) -> Result<Box<dyn Read>, String> {
    Ok(match p {
        Some(p) => Box::new(BufReader::new(
            File::open(p).map_err(|e| format!("{}: {e}", p.display()))?,
        )),
        None => Box::new(io::stdin().lock()),
    })
}

fn fpr_matches(fpr: &[u8; 32], query: &str) -> bool {
    let q: String = query
        .chars()
        .filter(|c| !c.is_whitespace() && *c != ':')
        .collect::<String>()
        .to_ascii_lowercase();
    q.len() >= 16 && base16ct::lower::encode_string(fpr).starts_with(&q)
}

/// Resolve a recipient/signer argument: a file path, else a unique fingerprint prefix in the keyring.
fn resolve<T>(
    arg: &str,
    parse: impl Fn(&str) -> Result<T, Error>,
    fpr: impl Fn(&T) -> [u8; 32],
) -> Result<T, String> {
    // A path must look like one (contains '/' or ends with .pub); otherwise the argument is a fingerprint prefix —
    // a stray file named like a fingerprint in the current directory cannot hijack the recipient (review).
    let p = Path::new(arg);
    if arg.contains('/') || arg.ends_with(".pub") {
        let text = fs::read_to_string(p).map_err(|e| format!("{arg}: {e}"))?;
        return parse(&text).map_err(|e| format!("{arg}: {e}"));
    }
    let dir = keyring_dir();
    let mut found = Vec::new();
    if let Ok(rd) = fs::read_dir(&dir) {
        for ent in rd.flatten() {
            if let Ok(text) = fs::read_to_string(ent.path())
                && let Ok(k) = parse(&text)
                && fpr_matches(&fpr(&k), arg)
            {
                found.push(k);
            }
        }
    }
    match found.len() {
        1 => Ok(found.pop().expect("one")),
        0 => fail(format!(
            "{arg}: not a file and no key with this fingerprint (≥16 hex chars) in {}",
            dir.display()
        )),
        _ => fail(format!(
            "{arg}: fingerprint prefix is ambiguous in {}",
            dir.display()
        )),
    }
}

fn passphrase(confirm: bool, file: &Option<PathBuf>) -> Result<Zeroizing<String>, String> {
    if let Some(f) = file {
        let mut raw = Zeroizing::new(Vec::new());
        File::open(f)
            .and_then(|h| h.take(64 * 1024).read_to_end(&mut raw))
            .map_err(|e| format!("{}: {e}", f.display()))?;
        let line = raw.split(|&b| b == b'\n').next().unwrap_or_default();
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let p = Zeroizing::new(
            std::str::from_utf8(line)
                .map_err(|_| "passphrase file is not UTF-8".to_string())?
                .to_owned(),
        );
        if p.is_empty() {
            return fail("empty passphrase");
        }
        return Ok(p);
    }
    if let Ok(p) = std::env::var("FOURFOLD_PASSPHRASE") {
        // For tests and automation only: the environment is readable via /proc/<pid>/environ by the same user.
        if p.is_empty() {
            return fail("empty passphrase");
        }
        return Ok(Zeroizing::new(p));
    }
    let p = prompt_hidden("Passphrase: ")?;
    if confirm {
        let q = prompt_hidden("Repeat passphrase: ")?;
        if *p != *q {
            return fail("passphrases do not match");
        }
    }
    if p.is_empty() {
        return fail("empty passphrase");
    }
    Ok(p)
}

/// Argon2 parameters: defaults (m = 1 GiB, t = 4, p = 1); FOURFOLD_ARGON2_M_KIB / FOURFOLD_ARGON2_T override
/// (meant for tests and small machines; bounded by the format limits).
fn argon2_params() -> Argon2Params {
    let mut p = Argon2Params::default();
    if let Some(m) = std::env::var("FOURFOLD_ARGON2_M_KIB")
        .ok()
        .and_then(|v| v.parse().ok())
    {
        p.m_kib = m;
    }
    if let Some(t) = std::env::var("FOURFOLD_ARGON2_T")
        .ok()
        .and_then(|v| v.parse().ok())
    {
        p.t = t;
    }
    let insecure = std::env::var("FOURFOLD_INSECURE_KDF").is_ok_and(|v| v == "1");
    if p.m_kib < Argon2Params::MIN_SECURE_M_KIB && !insecure {
        eprintln!(
            "fourfold: Argon2 memory {} KiB is below the {} KiB floor; raising it (set FOURFOLD_INSECURE_KDF=1 to force)",
            p.m_kib,
            Argon2Params::MIN_SECURE_M_KIB
        );
        p.m_kib = Argon2Params::MIN_SECURE_M_KIB;
    }
    eprintln!("fourfold: Argon2id m={} KiB t={} p={}", p.m_kib, p.t, p.p);
    p
}

/// Write to `out` through a 0600 temporary file `<name>.<random>.partial` in the same directory; on success the
/// data is fsynced, then published with `link` (fails if `out` already exists — no silent overwrite, no race) and
/// the temporary name is unlinked; the directory is fsynced. On error the temporary file is removed. A process
/// killed mid-way (SIGKILL, power loss) can leave the `.partial` file with authenticated plaintext chunks — it
/// never becomes `out`. With stdout, authenticated chunks are written as they verify; truncation of the input is
/// reported only at the end (exit code ≠ 0), so a consumer must check the exit status (SPEC §6).
fn with_output(
    out: &Option<PathBuf>,
    f: impl FnOnce(&mut dyn Write) -> Result<(), Error>,
) -> Result<(), String> {
    use std::os::unix::fs::OpenOptionsExt;
    match out {
        None => {
            let stdout = io::stdout();
            let mut w = BufWriter::new(stdout.lock());
            f(&mut w).map_err(err)?;
            w.flush().map_err(|e| e.to_string())
        }
        Some(path) => {
            if path.exists() {
                return fail(format!(
                    "{}: exists (refusing to overwrite)",
                    path.display()
                ));
            }
            let dir = match path.parent() {
                Some(d) if !d.as_os_str().is_empty() => d.to_path_buf(),
                _ => PathBuf::from("."),
            };
            let name = path.file_name().ok_or("output path has no file name")?;
            let rnd = base16ct::lower::encode_string(&fourfold::xof::os_random::<8>()[..]);
            let mut tmp_name = name.to_os_string();
            tmp_name.push(format!(".{rnd}.partial"));
            let tmp = dir.join(tmp_name);
            let file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp)
                .map_err(|e| format!("{}: {e}", tmp.display()))?;
            let mut w = BufWriter::new(file);
            let res = f(&mut w)
                .map_err(err)
                .and_then(|_| w.flush().map_err(|e| e.to_string()))
                .and_then(|_| w.get_ref().sync_all().map_err(|e| e.to_string()));
            drop(w);
            let res = res.and_then(|_| {
                fs::hard_link(&tmp, path).map_err(|e| format!("{}: {e}", path.display()))
            });
            let _ = fs::remove_file(&tmp);
            res?;
            if let Ok(d) = fs::File::open(&dir) {
                let _ = d.sync_all();
            }
            Ok(())
        }
    }
}

fn run(cmd: Cmd) -> Result<(), String> {
    match cmd {
        Cmd::Keygen { output, public } => {
            let pub_path =
                public.unwrap_or_else(|| PathBuf::from(format!("{}.pub", output.display())));
            let sk = SecretKey::generate();
            let pk = sk.public();
            write_pair(
                &output,
                sk.to_pem().as_bytes(),
                &pub_path,
                pk.to_pem().as_bytes(),
            )?;
            println!(
                "secret: {}\npublic: {}\nfingerprint: {}",
                output.display(),
                pub_path.display(),
                fingerprint_hex(&pk.fingerprint())
            );
        }
        Cmd::Pubkey { identity, output } => {
            let sk = SecretKey::from_pem(&read_secret_text(&identity)?).map_err(err)?;
            let pem = sk.public().to_pem();
            match output {
                Some(p) => write_new(&p, pem.as_bytes(), false)?,
                None => print!("{pem}"),
            }
        }
        Cmd::Import { file } => {
            let text = fs::read_to_string(&file).map_err(|e| format!("{}: {e}", file.display()))?;
            let (fpr, kind, pem) = if let Ok(k) = PublicKey::from_pem(&text) {
                (k.fingerprint(), "ff1", k.to_pem())
            } else if let Ok(k) = SigPublic::from_pem(&text) {
                (k.fingerprint(), "fs1", k.to_pem())
            } else {
                return fail(format!(
                    "{}: not a FOURFOLD FF1/FS1 public key",
                    file.display()
                ));
            };
            let dir = keyring_dir();
            fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
            let dst = dir.join(format!(
                "{}.{kind}.pub",
                base16ct::lower::encode_string(&fpr)
            ));
            if !dst.exists() {
                write_new(&dst, pem.as_bytes(), false)?;
            }
            println!("{kind} {}", fingerprint_hex(&fpr));
        }
        Cmd::List => {
            let dir = keyring_dir();
            let mut rows = Vec::new();
            for ent in fs::read_dir(&dir)
                .map_err(|e| format!("{}: {e}", dir.display()))?
                .flatten()
            {
                let Ok(text) = fs::read_to_string(ent.path()) else {
                    continue;
                };
                if let Ok(k) = PublicKey::from_pem(&text) {
                    rows.push(format!("ff1 {}", fingerprint_hex(&k.fingerprint())));
                } else if let Ok(k) = SigPublic::from_pem(&text) {
                    rows.push(format!("fs1 {}", fingerprint_hex(&k.fingerprint())));
                }
            }
            rows.sort();
            for r in rows {
                println!("{r}");
            }
        }
        Cmd::Encrypt {
            recipients,
            passphrase: use_pass,
            passphrase_file,
            sign,
            anonymous,
            output,
            input,
        } => {
            let rcpts = recipients
                .iter()
                .map(|r| resolve(r, PublicKey::from_pem, PublicKey::fingerprint))
                .collect::<Result<Vec<_>, _>>()?;
            for r in &rcpts {
                eprintln!("fourfold: recipient {}", fingerprint_hex(&r.fingerprint()));
            }
            let signer = match sign {
                Some(path) => {
                    let sk = SigSecret::from_pem(&read_secret_text(&path)?).map_err(err)?;
                    Some(sk)
                }
                None => None,
            };
            let pass = if use_pass || passphrase_file.is_some() {
                let p = passphrase(passphrase_file.is_none(), &passphrase_file)?;
                Some((p, argon2_params()))
            } else {
                None
            };
            let mut inp = open_input(&input)?;
            with_output(&output, |w| {
                format::encrypt_opts(
                    &rcpts,
                    &EncryptOptions {
                        passphrase: pass.as_ref().map(|(p, params)| (p.as_bytes(), *params)),
                        signer: signer.as_ref(),
                        anonymous,
                    },
                    &mut inp,
                    w,
                )
            })?;
        }
        Cmd::Decrypt {
            identity,
            passphrase_file,
            verify_key,
            output,
            input,
        } => {
            let expected_signer = match verify_key {
                Some(k) => Some(resolve(&k, SigPublic::from_pem, SigPublic::fingerprint)?),
                None => None,
            };
            let sk = SecretKey::from_pem(&read_secret_text(&identity)?).map_err(err)?;
            let kem = sk.expand();
            if !kem.memory_locked() {
                eprintln!(
                    "fourfold: warning: could not lock key memory (RLIMIT_MEMLOCK); keys may be swapped to disk"
                );
            }
            let mut inp = open_input(&input)?;
            let mut prefix = vec![0u8; 12];
            let n = read_up_to(&mut inp, &mut prefix)?;
            prefix.truncate(n);
            if format::is_signed(&prefix) && expected_signer.is_none() {
                return fail(Error::NeedSigner.to_string());
            }
            let pass = if format::needs_passphrase(&prefix) {
                Some(passphrase(false, &passphrase_file)?)
            } else {
                None
            };
            let mut chained = Cursor::new(prefix).chain(inp);
            with_output(&output, |w| {
                format::decrypt_opts(
                    &kem,
                    &DecryptOptions {
                        passphrase: pass.as_ref().map(|p| p.as_bytes()),
                        signer: expected_signer.as_ref(),
                    },
                    &mut chained,
                    w,
                )
            })?;
            if let Some(pk) = &expected_signer {
                eprintln!(
                    "fourfold: verified signature ({})",
                    fingerprint_hex(&pk.fingerprint())
                );
            }
        }
        Cmd::SigKeygen { output, public } => {
            let pub_path =
                public.unwrap_or_else(|| PathBuf::from(format!("{}.pub", output.display())));
            let sk = SigSecret::generate();
            let pk = sk.public();
            write_pair(
                &output,
                sk.to_pem().as_bytes(),
                &pub_path,
                pk.to_pem().as_bytes(),
            )?;
            println!(
                "secret: {}\npublic: {}\nfingerprint: {}",
                output.display(),
                pub_path.display(),
                fingerprint_hex(&pk.fingerprint())
            );
        }
        Cmd::Sign {
            identity,
            output,
            input,
        } => {
            let sk = SigSecret::from_pem(&read_secret_text(&identity)?).map_err(err)?;
            let mut inp = open_input(&input)?;
            let sig = sk.sign(&mut inp).map_err(err)?;
            let out = output.or_else(|| {
                input
                    .as_ref()
                    .map(|p| PathBuf::from(format!("{}.sig", p.display())))
            });
            match out {
                Some(p) => write_new(&p, &sig, false)?,
                None => io::stdout().write_all(&sig).map_err(|e| e.to_string())?,
            }
        }
        Cmd::Verify {
            key,
            signature,
            input,
        } => {
            let pk = resolve(&key, SigPublic::from_pem, SigPublic::fingerprint)?;
            let sig = fs::read(&signature).map_err(|e| format!("{}: {e}", signature.display()))?;
            let mut inp = open_input(&input)?;
            pk.verify(&mut inp, &sig).map_err(err)?;
            println!(
                "OK: Ed448, ML-DSA-87 and SLH-DSA-SHAKE-256s all verify ({})",
                fingerprint_hex(&pk.fingerprint())
            );
        }
    }
    Ok(())
}

fn read_up_to(r: &mut dyn Read, buf: &mut [u8]) -> Result<usize, String> {
    let mut n = 0;
    while n < buf.len() {
        match r.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.to_string()),
        }
    }
    Ok(n)
}

fn main() -> ExitCode {
    // No core dumps, not ptrace-able by other same-user processes (SPEC §8.5). Fail-open with a warning.
    if !fourfold::mem::harden_process() {
        eprintln!("fourfold: warning: could not disable core dumps for this process");
    }
    let cmd = match parse_args(std::env::args_os().skip(1).collect()) {
        Ok(Parse::Run(cmd)) => cmd,
        Ok(Parse::Print(text)) => {
            print!("{text}");
            return ExitCode::SUCCESS;
        }
        Err(e) => {
            eprintln!("fourfold: {e}");
            return ExitCode::from(2);
        }
    };
    match run(cmd) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("fourfold: {e}");
            ExitCode::FAILURE
        }
    }
}
