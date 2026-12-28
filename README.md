# Defensive Security Lab

> A reversible ransomware and keylogger study in Python — built to be understood, detected and defended against.
>
> **English** · [Português](README_PT.md) · [中文](README_ZH.md)

**Type:** Educational portfolio lab · **Maintainer:** Brenda Tavares · **Last update:** 2026-12-27

> **Isolated lab only.** Every script here is meant for an isolated VM or sandbox, against fictional data. Do not run it on a device, account or network that you do not own or are not explicitly authorized to test.

---

## 1. The problem

Ransomware and keyloggers are usually taught from one of two unhelpful angles: a demo that treats "it encrypts files" or "it reads keystrokes" as the finish line, or a warning that never shows the mechanic at all. Neither produces a defender who can reason from telemetry.

This lab closes that gap for two classic threats. It implements readable, minimal Python simulations of a file-encrypting ransomware and a keystroke logger, keeps both reversible or observable, and pairs every behavior with detection notes, countermeasures and the legal boundary. It was built as the practical deliverable of a DIO cybersecurity challenge.

## 2. How it was thought about

Three commitments shaped the repository:

1. **Reversibility is the point, not destruction.** The ransomware encrypts files in place with Fernet and writes the key to a local `key.key`, so every run can be undone. There is no payment flow, no real extortion (only a clearly marked simulated note), no key exfiltration and no backup destruction — a lab that loses its own files teaches nothing.
2. **Every behavior is described from the defender's side.** For each script, [`DEFENSE.md`](DEFENSE.md) maps what the code does to MITRE ATT&CK, lists the telemetry the behavior produces and separates detection hypotheses from tested rules.
3. **The boundary is explicit, not decorative.** Fictional data, isolated execution, placeholder mail settings and a written analysis of LGPD, GDPR and Brazilian Penal Code Art. 154-A are part of the project, not a footnote.

## 3. The solution

Two simulations and one trilingual defense report.

### Ransomware simulation — `ransomware-simulation/`

- **`ransomware.py`** — the encryptor only. It is a menu-driven CLI: option 1 finds files under `test_files/`, loads an existing `key.key` or generates a new Fernet key, encrypts each file in place, reports the count and key path, and points to `ransom_note.txt`; option 2 exits. There is no decryption routine in this script.
- **`decrypt.py`** — a standalone recovery script. It prompts for the path to `key.key`, resolves `test_files/` relative to its own location, and decrypts regular files, skipping symlinks, `.key` files and ciphertext that does not match the key.
- **`ransom_note.txt`** — a static, clearly labeled simulated ransom note. It explains the fictional encryption event and how to recover with the local key; it requests no payment. `ransomware.py` prints its path at the end of an encryption run.
- **`test_files/`** — two fictional samples, `confidential_data.txt` and `passwords.txt`. They are **committed as Fernet ciphertext** from the demo run so the encryptor's output is visible in the repository; in plaintext both carry an explicit "FICTIONAL SAMPLE ONLY / DO NOT USE IN PRODUCTION" disclaimer. The matching key is local and gitignored, not published — see [Decrypting the committed samples](#decrypting-the-committed-samples).

The activity brief also mentions a ransom message. `ransom_note.txt` fulfils that item as a static, non-extortive educational artifact: the script does not drop it into the target folder, and the note explicitly asks for no payment. The CLI prints its path after encryption ("Read the simulated ransom note: ransom_note.txt").

### Keylogger simulation — `keylogger-simulation/`

- **`keylogger.py`** — a `pynput.keyboard.Listener` appends typed characters to `log.txt` in the current working directory. Space, Enter, Tab, Backspace and Esc are mapped to readable tokens; modifier keys are ignored. It has no persistence and stops when the process stops.
- **`keylogger.pyw`** — the same code saved as `.pyw`. On Windows, launching it with `pythonw` or by double-clicking suppresses the console window. It is not a separate implementation and has no effect on Linux or macOS.
- **`keylogger_email.py`** — the same capture idea, but keys go into an in-memory string instead of a file, and a recursive `threading.Timer` calls `send_email()` every 60 seconds. A non-empty buffer is sent with `smtplib.SMTP("smtp.dominio.com", 587)` + `starttls()` + `login()`, then cleared. Host, addresses and password are placeholders; the script cannot exfiltrate anything until someone edits it.
- **`keylogger_email.pyw`** — the `.pyw` copy of the email variant.

### Technical defense report — `DEFENSE.md`

A companion document (also in [Português](DEFENSE_PT.md) and [中文](DEFENSE_ZH.md)) organised in four pillars:

1. **Context and educational purpose** — objective, isolated execution environment, ethics.
2. **MITRE ATT&CK mapping** — T1056.001, T1048.003, T1486, T1083 and T1059.006.
3. **Attack vectors and countermeasures (Blue Team)** — capture, exfiltration, concealment and encryption vectors with telemetry and defense-in-depth controls.
4. **Risk analysis and legal compliance** — LGPD / GDPR and Brazilian Penal Code Art. 154-A.

### Scope coverage

| Activity item | In this repository | Where |
|---|---|---|
| Simulated ransomware — test files | Two fictional samples, committed encrypted from the demo run | `ransomware-simulation/test_files/` |
| Simulated ransomware — encrypt | Fernet, in place, local key, CLI menu | `ransomware-simulation/ransomware.py` |
| Simulated ransomware — decrypt | Standalone recovery script, separate from the encryptor | `ransomware-simulation/decrypt.py` |
| Simulated ransomware — "ransom" message | Static simulated note with recovery steps and no payment request; path shown after encryption | `ransomware-simulation/ransom_note.txt`, `ransomware.py` |
| Simulated keylogger — capture to `.txt` | `pynput` listener appending to `log.txt` | `keylogger-simulation/keylogger.py` |
| Simulated keylogger — stealthier | `.pyw` copies (windowless on Windows); memory-only buffer in the email variant | `keylogger.pyw`, `keylogger_email.py`, `keylogger_email.pyw` |
| Simulated keylogger — automatic email | `threading.Timer` every 60 s → SMTP 587 with STARTTLS (placeholders) | `keylogger-simulation/keylogger_email.py` |
| Defense reflection | MITRE ATT&CK, Blue Team controls, legal analysis | `DEFENSE.md` (+ PT / ZH) |
| Public repo with README / optional `/images` | Trilingual README; no `/images` folder | `README.md`, `README_PT.md`, `README_ZH.md` |

### What the exercise demonstrates

- **Offensive mechanics, defensively framed** — file encryption and key handling, keyboard event capture and timed exfiltration; enough code to understand the mechanism, not a weaponised sample.
- **Detection thinking** — every mechanism is tied to ATT&CK and to telemetry a Blue Team could actually query.
- **Legal literacy** — data protection and computer-crime boundaries are treated as part of the engineering deliverable.
- **Documentation discipline** — claims are checked against source, gaps are named, and the material is published in three languages.

## 4. Tech stack

| Layer | Technology | Notes |
|---|---|---|
| Language | Python 3 | Exercised locally with Python 3.14.2; no runtime pin is committed |
| Encryption | `cryptography` — `Fernet` | Authenticated symmetric encryption (AES-128-CBC + HMAC-SHA256 per the Fernet spec); key stored in `key.key` |
| Keyboard capture | `pynput` | Userland listener; backend chosen per OS |
| Email | `smtplib`, `email.mime.text` | Stdlib; SMTP on port 587 with `starttls()`; placeholder settings |
| Scheduling | `threading.Timer` | Recursive 60-second timer; no async framework |
| Filesystem | `os`, `pathlib` | `os.walk` in `ransomware.py`; `Path.rglob` in `decrypt.py` |
| Documentation | Markdown, 3 languages | English (primary), Portuguese, Chinese |
| Version control | Git + GitHub | No CI workflow, no packaging metadata |

### At a glance

| Item | Value |
|---|---|
| Python files in the two primary simulation folders | **6** — 4 behaviors + 2 `.pyw` mirrors |
| Fictional test files | **2** |
| Ransomware key file | `key.key` — generated locally, gitignored |
| Keylogger text output | `log.txt` in the current working directory |
| Email send interval | **60 s** (`Timer(60, ...)`) |
| SMTP endpoint in source | `smtp.dominio.com:587` + STARTTLS — placeholder |
| Documentation languages | **3** |

Versions seen in the author's local `.venv` on 2026-12-27 were `cryptography` 51.0.1 and `pynput` 1.8.2. The repository has no `requirements.txt` pinning them.

## 5. How the two simulations work

### Ransomware path

1. `ransomware.py` starts from its own directory and shows two options.
2. Option 1 checks that `test_files/` exists, then loads `key.key` if present or generates a new Fernet key with `Fernet.generate_key()` and writes it to `key.key`.
3. `locate_files("test_files")` walks the directory recursively and skips files named `ransomware.py` or `key.key`.
4. Each remaining file is read as bytes, encrypted with `fernet.encrypt(...)`, and written back to the same path. The original name and extension are kept; the content is replaced by a Fernet token.
5. The script prints each path, the total count, the key location and (when present) the path to `ransom_note.txt`.
6. Encryption and decryption are deliberately separated: `ransomware.py` has no decrypt routine. Recovery is handled only by `python3 decrypt.py`, which asks for the key path, uses `Path.rglob("*")` on its own `test_files/` directory, ignores symlinks and `.key` files, and treats `InvalidToken` as "not encrypted with this key" rather than a crash.

The repository ships `test_files/` already encrypted. Running option 1 on that tree encrypts the ciphertext again; to start from scratch, replace both files with your own fictional plaintext first (see section 8).

Because the paths in `ransomware.py` are relative, that script must be run from `ransomware-simulation/`. `decrypt.py` resolves the target directory from `__file__` and accepts the key path from the prompt (relative paths resolve against the current directory).

### Keylogger path

1. `keylogger.py` starts `pynput.keyboard.Listener(on_press=on_press)` and blocks on `listener.join()`.
2. `on_press` opens `log.txt` in append mode and writes the key immediately: printable characters through `key.char`, named tokens for special keys.
3. `keylogger.pyw` is the same listener in a file with the `.pyw` extension. On Windows this changes how the interpreter is launched (no console window with `pythonw`); the code is otherwise unchanged.
4. `keylogger_email.py` keeps captured keys in a global string. At startup it calls `send_email()`, which schedules itself with `Timer(60, send_email)` every minute. If the buffer is non-empty, it builds a `MIMEText`, connects to `smtp.dominio.com:587`, upgrades with STARTTLS, logs in, sends and quits; after the attempt the buffer is cleared and the timer rescheduled.
5. Where `pynput` sits depends on the OS: Win32 low-level keyboard hook (`WH_KEYBOARD_LL`) on Windows, a Quartz event tap (`CGEventTapCreate`) on macOS, and XRecord (X11) or uinput/evdev on Linux, depending on the backend. On macOS, Input Monitoring / Accessibility permissions apply.

### What this is — and what it is not

- **It is a teaching lab**, not a malware sample: minimal code, readable structure, deliberate limits.
- **It is not real ransomware.** The only ransom note is the static, clearly marked `ransom_note.txt`; there is no payment mechanism, key exfiltration, persistence, propagation, anti-analysis, shadow-copy deletion or secure deletion. During a run, the decryption key sits in the same folder as the script (gitignored and not published). The encryptor has no decryption option; recovery lives in `decrypt.py`. It is a reversible bulk-encryption demonstration.
- **It is not a stealth keylogger.** `.pyw` only hides the console window on Windows. There is no persistence, obfuscation, packing, privilege escalation, rootkit or kernel hook. The hook is a userland listener inside a normal Python process.
- **Nothing is exfiltrated by default.** SMTP host, addresses and password are placeholders. Once configured, the script uses SMTP with STARTTLS — an alternative protocol to HTTP(S) C2, not a covert channel.
- **It is not OS-neutral in practice.** Platform behavior comes from `pynput`'s backends; this repository contains no Windows/macOS test matrix.

## 6. Security, ethics and legal boundary

This is dual-use knowledge. The lab is lawful only while it stays inside a machine and dataset the author controls.

- **Run it only in a VM or sandbox.** Use snapshots, a host-only or NAT-only network, no shared folders or clipboard, no corporate network and no real accounts.
- **Keep data fictional.** The sample files are invented and marked as such; never point the scripts at real documents, credentials or mailboxes.
- **Do not configure a real inbox.** If you adapt `keylogger_email.py`, use a disposable lab mailbox you control, never a personal or corporate account.
- **Keep secrets and captured data out of Git.** `key.key` and `log.txt` are gitignored and must stay local. Delete `log.txt` if it contains real text and never force-add it.
- **If real data is captured by accident:** stop the process, delete the artifacts, rotate any exposed credentials and follow your incident-response process.

Legally, unsolicited keylogging can violate the LGPD (Lei 13.709/2018) and the GDPR, and unauthorized access to a device is addressed by Brazilian Penal Code Art. 154-A (Lei 12.737/2012, with penalties increased by Lei 14.155/2021). The full analysis, including the distinction between the isolated lab and misuse, is in [`DEFENSE.md`](DEFENSE.md). It is an educational summary, not legal advice.

## 7. Project structure

```
defensive-security-lab/
├── ransomware-simulation/
│   ├── ransomware.py              # Encryptor menu: 1 encrypt, 2 exit
│   ├── decrypt.py                 # Standalone recovery; prompts for key.key
│   ├── ransom_note.txt            # Simulated ransom note (static, no payment)
│   └── test_files/
│       ├── confidential_data.txt  # Fictional personal/financial sample (Fernet ciphertext)
│       └── passwords.txt          # Fictional credential sample (Fernet ciphertext)
├── keylogger-simulation/
│   ├── keylogger.py               # pynput listener → log.txt
│   ├── keylogger.pyw              # Same code, no console on Windows
│   ├── keylogger_email.py         # Memory buffer → SMTP every 60 s
│   └── keylogger_email.pyw        # Same code, no console on Windows
├── README.md                      # English (primary)
├── README_PT.md                   # Portuguese
├── README_ZH.md                   # Chinese
├── DEFENSE.md                     # Technical defense report (English)
├── DEFENSE_PT.md                  # Technical defense report (Portuguese)
├── DEFENSE_ZH.md                  # Technical defense report (Chinese)
├── LICENSE                        # MIT License — code and documentation
└── .gitignore                     # key.key, log.txt, local backups and .venv
```

`key.key` is generated at runtime and is not part of the tracked tree. `log.txt` is gitignored runtime output from `keylogger.py`; treat it as captured data, not as source.

## 8. Getting started

No build step, no server and no external service are required for the file-based demos. Everything below happens **inside the isolated VM**, after taking a snapshot.

```bash
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install cryptography pynput
```

### Run the ransomware simulation

```bash
cd ransomware-simulation
python3 ransomware.py
# 1 → encrypt test_files/ and point to ransom_note.txt
# 2 → exit
```

Decryption is intentionally not in this menu; use the separate `decrypt.py` below.

Standalone recovery, from any directory:

```bash
python3 decrypt.py
# prompts: Enter the path to key.key:
```

Relative paths for the key are resolved against the current working directory; the target directory is always `test_files/` next to `decrypt.py`.

### Decrypting the committed samples

The two `.txt` files under `ransomware-simulation/test_files/` are Fernet tokens, not readable text. That is deliberate: the repository keeps the output of a completed encryption run.

- **With the original local key:** if you still have the `key.key` produced by that run (same directory, gitignored), run from `ransomware-simulation/`:

  ```bash
  python3 decrypt.py
  # Enter the path to key.key: key.key
  ```

  Expected lines are `Decrypted: ...` for both files and `Decryption complete. Decrypted 2 file(s); skipped 0.` Decryption rewrites the files in place to readable fictional text. A different key is handled as `InvalidToken`: the script prints `Skipped: ...` and exits without crashing.
- **Without the key (fresh clone):** the matching key is intentionally not published, so the committed ciphertext cannot be decrypted from the repository alone. To exercise the full cycle, replace both files with your own fictional plaintext, run `python3 ransomware.py` → option 1 (this loads an existing `key.key` or generates a new one), then run `python3 decrypt.py`. Never use real data.
- **Restore the published state:** after experimenting, `git restore ransomware-simulation/test_files/` brings the committed ciphertext back. Any local `key.key` stays ignored by Git.

### What a fresh clone shows

Use these read-only checks to confirm the published state:

```bash
head -c 21 ransomware-simulation/test_files/confidential_data.txt; echo
head -c 21 ransomware-simulation/test_files/passwords.txt; echo
```

Both start with the Fernet token prefix `gAAAAA` and are not readable text.

### Run the keylogger simulation

```bash
cd keylogger-simulation
python3 keylogger.py
# type inside the VM; keystrokes are appended to ./log.txt
```

The email variant is a template. Configure it only with a disposable lab mailbox you control:

```bash
# after replacing the placeholders in keylogger_email.py
python3 keylogger_email.py
```

On Windows, the windowless variants run as:

```powershell
pythonw keylogger.pyw
pythonw keylogger_email.pyw
```

### Platform notes

- **Linux:** `pynput` on X11 uses the Xorg backend; the uinput backend needs access to `/dev/uinput`. A headless server or a pure Wayland session may not expose keyboard events to it.
- **macOS:** the process needs Input Monitoring / Accessibility permission before the listener receives keys.
- **Windows:** `.py` files normally open a console; `.pyw` files run without one when launched through `pythonw` or by double-clicking. The Python process is still visible to the OS and to EDR.

## 9. Honest limits

- **No real payment flow.** `ransom_note.txt` is a static, clearly marked simulation note with recovery instructions; it is not dropped into `test_files/` by the script, has no payment instructions and is not real extortion.
- **No automated tests or CI.** There is no test suite, linter configuration, `requirements.txt` or workflow. The checks in section 10 are manual commands; no claim here is backed by a failing test.
- **The committed samples are ciphertext without the published key.** `test_files/` is intentionally stored encrypted to show a completed run, while the matching `key.key` is local and gitignored. A fresh clone can inspect the ciphertext but cannot decrypt it until you supply the original key or replace the files with fictional plaintext for a new run (see section 8). Running option 1 directly on the committed ciphertext would encrypt it a second time.
- **Cross-platform behavior is not tested here.** The API and backend descriptions come from the library and from standard OS telemetry; no Windows, macOS or Wayland test matrix is included.
- **Stealth is narrow.** `.pyw` only suppresses the console window on Windows; `keylogger_email.py` keeps text in memory instead of writing `log.txt`. There is no persistence, obfuscation, packing, privilege escalation or kernel hook.
- **The email path is a template with failure behavior.** Placeholders prevent sending out of the box. After the send attempt, the buffer is cleared even when SMTP raises, so failed sends lose that batch; that is a limitation of the sample, not a pattern to reuse.
- **The T1048.003 mapping is approximate.** The code calls `starttls()`, which encrypts the SMTP session in transit, while T1048.003's title refers to unencrypted non-C2 protocols. See the mapping note in `DEFENSE.md`.
- **Detection ideas are untested hypotheses.** No EDR query, IDS rule or alert was written, run or tuned.
- **No `/images` folder.** Screenshots were optional in the brief; none are included.

## 10. Verification

There is no automated check in this repository yet, so the structural claims in these docs were verified by hand from the source on 2026-12-27. Run these from the repository root to re-check them:

```bash
# 6 Python files in the two primary simulation folders (4 behaviors + 2 .pyw mirrors)
find ransomware-simulation keylogger-simulation -maxdepth 1 -type f \
  \( -name '*.py' -o -name '*.pyw' \) | wc -l

# Recursive 60-second timer (two call sites)
grep -c 'Timer(60' keylogger-simulation/keylogger_email.py

# SMTP on port 587 with STARTTLS
grep -c 'smtplib.SMTP(' keylogger-simulation/keylogger_email.py
grep -c 'starttls()' keylogger-simulation/keylogger_email.py

# key.key is excluded from Git
grep -c 'key.key' .gitignore

# Committed test files are Fernet tokens (prefix gAAAAA)
head -c 6 ransomware-simulation/test_files/confidential_data.txt; echo
head -c 6 ransomware-simulation/test_files/passwords.txt; echo

# Simulated ransom note exists
test -f ransomware-simulation/ransom_note.txt && echo NOTE_OK

# The encryptor contains no decryption routine
if grep -qi 'decrypt' ransomware-simulation/ransomware.py; then echo UNEXPECTED; else echo NO_DECRYPT_OK; fi
```

Expected output: `6`, `2`, `1`, `1`, `1`, `gAAAAA`, `gAAAAA`, `NOTE_OK`, `NO_DECRYPT_OK`.

These commands confirm structure, not runtime behavior. Behavioral claims come from reading the code and from local runs in the author's environment; no end-to-end or cross-platform test results are published. The defense report's detection notes are explicitly proposals, not verified rules.

## 11. Further reading

- [`DEFENSE.md`](DEFENSE.md) — the technical defense report (MITRE ATT&CK mapping, Blue Team countermeasures, LGPD/GDPR and Art. 154-A) · also in [Português](DEFENSE_PT.md) and [中文](DEFENSE_ZH.md)
- [MITRE ATT&CK T1056.001 — Input Capture: Keylogging](https://attack.mitre.org/techniques/T1056/001/)
- [MITRE ATT&CK T1048.003 — Exfiltration Over Unencrypted Non-C2 Protocol](https://attack.mitre.org/techniques/T1048/003/)
- [MITRE ATT&CK T1486 — Data Encrypted for Impact](https://attack.mitre.org/techniques/T1486/)
- [MITRE ATT&CK T1059.006 — Command and Scripting Interpreter: Python](https://attack.mitre.org/techniques/T1059/006/)
- [pynput documentation](https://pynput.readthedocs.io/) · [cryptography — Fernet](https://cryptography.io/en/latest/fernet/)
- [Lei 12.737/2012](https://www.planalto.gov.br/ccivil_03/_ato2011-2014/2012/lei/l12737.htm) · [Lei 14.155/2021](https://www.planalto.gov.br/ccivil_03/_ato2019-2022/2021/lei/l14155.htm) · [LGPD](https://www.planalto.gov.br/ccivil_03/_ato2015-2018/2018/lei/l13709.htm) · [GDPR](https://eur-lex.europa.eu/eli/reg/2016/679/oj)

## Author

**Brenda Tavares** — Full-Stack Developer

- B.A. in Humanities, Federal University of Bahia (UFBA)
- Backend Development, Pitágoras Unopar Anhanguera University
- GitHub: <https://github.com/Brenda-Tavares>
- LinkedIn: <https://www.linkedin.com/in/brenda-campos-tavares/>

## License

Released under the [MIT License](LICENSE). Copyright (c) 2026 Brenda Tavares.

The license permits reuse of the code and documentation; it does not replace the safe-use boundary in section 6 or the legal analysis in [`DEFENSE.md`](DEFENSE.md).
