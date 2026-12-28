# Technical Defense Report

> Defensive Security Lab · MITRE ATT&CK mapping, Blue Team countermeasures and legal risk analysis for the ransomware and keylogger simulations.
>
> **English** · [Português](DEFENSE_PT.md) · [中文](DEFENSE_ZH.md)

**Maintainer:** Brenda Tavares · **Last update:** 2026-12-27 · **Back to:** [README](README.md)

> **Isolated lab only.** This report analyzes scripts written for an isolated VM/sandbox, with fictional data and no real credentials. The detection ideas below are study hypotheses, not production rules. This is not legal advice.

---

## 1. Context and educational purpose

**Objective.** Understand the mechanics of spyware/stalkerware — represented here by a userland keylogger — and of ransomware, for reverse-engineering study, behavioral analysis and the design of detection signatures. The goal is to recognize the behavior in telemetry, not to operate an undetected tool.

**Execution environment.** Restricted to an isolated environment (VM/sandbox), with no interaction with corporate networks, real data or production systems. In this repository:

- `ransomware-simulation/test_files/` holds two fictional samples stored as Fernet ciphertext from the demo run; their plaintext carried an explicit non-production disclaimer, and the matching key is local and gitignored.
- `keylogger-simulation/` writes captured keys to a local `log.txt` or keeps them in memory; the email fields are placeholders (`smtp.dominio.com`, `your_email@domain.com`, `your_password`).
- Neither simulation implements persistence, privilege escalation, propagation, C2 or anti-analysis.

**Ethics.** Knowledge is applied strictly to defensive purposes: threat hunting, malware analysis, detection engineering and user protection. Never run these scripts on devices, accounts or networks you do not own or are not explicitly authorized to test. If real data is captured by accident, stop, delete the artifacts, rotate any exposed credentials and follow incident response.

### What the lab includes and what it does not

| Included in this repository | Not included |
|---|---|
| File encryption and decryption with a local Fernet key; static simulated ransom note (`ransom_note.txt`) | Payment flow, real extortion or key exfiltration |
| Recursive file discovery limited to `test_files/` | Persistence, privilege escalation or lateral movement |
| Userland keystroke capture to file or memory | Kernel/driver keylogger, obfuscation or packing |
| 60-second timer + SMTP sender with STARTTLS (placeholders) | HTTP(S) C2, real mailbox or real credentials |
| Trilingual defense report | Tested detection rules or a cross-platform test matrix |

## 2. MITRE ATT&CK mapping

The table maps behavior that exists in the code to Enterprise ATT&CK techniques. IDs and titles were checked against `attack.mitre.org` on 2026-12-27.

| ID | Technique | Code / artifact | Behavior in the lab |
|---|---|---|---|
| T1059.006 | Command and Scripting Interpreter: Python | all simulation scripts | Execution through the Python interpreter; `.pyw` is the same code launched with a windowless interpreter on Windows. |
| T1056.001 | Input Capture: Keylogging | `keylogger.py`, `keylogger_email.py` | A `pynput.keyboard.Listener` receives key press events; `on_press` records the characters and special keys in `log.txt` or in an in-memory buffer. |
| T1048.003 | Exfiltration Over Alternative Protocol: Exfiltration Over Unencrypted Non-C2 Protocol | `keylogger_email.py` | A non-empty buffer is sent through SMTP (`smtp.dominio.com:587`, `starttls()`, `login()`) by a recursive 60-second timer. |
| T1083 | File and Directory Discovery | `ransomware.py` (`os.walk`), `decrypt.py` (`Path.rglob`) | Recursive listing of files under `test_files/`; `ransomware.py` skips `ransomware.py` and `key.key`. |
| T1486 | Data Encrypted for Impact | `ransomware.py`, `test_files/` | Each located file is encrypted with Fernet and overwritten in place; `key.key` is written locally. Recovery reverses the operation. |

**Attack chains.**

- **Keylogger:** `T1059.006` execution → `T1056.001` input capture → `log.txt` or memory buffer → `T1048.003` exfiltration over SMTP (only after the placeholders are replaced with working settings).
- **Ransomware:** `T1059.006` execution → `T1083` discovery inside `test_files/` → `T1486` in-place encryption; recovery reverses the encryption with the local key.

**Mapping note on T1048.003.** The sub-technique title refers to *unencrypted* non-C2 protocols. The code calls `starttls()` on port 587, so in a working configuration the SMTP session is encrypted in transit when the server supports STARTTLS. The mapping follows the activity's framing and the broader behavior: exfiltration over an alternative, non-C2 protocol. Where strict fidelity matters, cite the parent **T1048 (Exfiltration Over Alternative Protocol)** alongside T1048.003, and note that payload inspection at the network layer is limited by STARTTLS.

**What this mapping does not mean.** It is not an exhaustive ATT&CK profile, nor evidence that these scripts are operationally equivalent to malware used by threat actors. There is no initial access, persistence, privilege escalation, credential dumping, lateral movement or defense evasion in this repository.

## 3. Attack vectors and countermeasures (Blue Team)

Each mechanism is treated as a vector: what the behavior looks like in telemetry, and which controls interrupt it.

### 3.1 Capture vector — userland keyboard hook

**Vector.** `keylogger.py` and `keylogger_email.py` call `pynput.keyboard.Listener`. The repository does not call an OS API directly; `pynput` selects a backend:

- **Windows:** low-level keyboard hook (`WH_KEYBOARD_LL`, installed through `SetWindowsHookEx`).
- **macOS:** Quartz event tap (`CGEventTapCreate`).
- **Linux:** XRecord on X11 through the Xorg backend, or the uinput/evdev backend using `/dev/uinput`.

The listener sits in a normal Python process at user level, before keystrokes reach the focused application. There is no kernel driver, rootkit or privilege escalation.

**Detection.**

- EDR telemetry for hook installation or usage by unsigned or interpreted processes: `SetWindowsHookEx` / `WH_KEYBOARD_LL` on Windows; `CGEventTapCreate` plus Accessibility/Input Monitoring grants on macOS; XRecord clients or `/dev/uinput` access on Linux.
- Process anomalies: `python`/`pythonw` running for a long time without a console or parent shell, launched from a user-writable path, or spawned by document viewers, installers or archive tools.
- File telemetry for `keylogger.py`: repeated small appends to the same `log.txt` at human typing cadence.
- Memory-only variant: `keylogger_email.py` does not touch `log.txt`, so endpoint file signals are absent; process, hook and network telemetry carry the detection.

**Countermeasures.** EDR/antivirus with behavioural rules; application allowlisting and controlled Python environments; least privilege; restricting `/dev/uinput` access on Linux; reviewing macOS Accessibility/Input Monitoring grants; monitoring for suspicious process lineage; phishing and fake-extension awareness. MFA and a password manager reduce the value of reused captured passwords, though they do not prevent keystrokes from being captured.

### 3.2 Exfiltration vector — direct SMTP on port 587

**Vector.** `keylogger_email.py` sends its in-memory buffer as a `MIMEText` message through `smtplib.SMTP("smtp.dominio.com", 587)`, calls `starttls()`, authenticates with `login()`, and reschedules itself every 60 seconds via `threading.Timer`. Direct SMTP is an alternative to HTTP(S) command-and-control and commonly bypasses proxies that only inspect web traffic. In this repository the host, addresses and password are placeholders; nothing leaves the machine until someone configures it.

**Detection.**

- Network flow / IDS / IPS / NGFW telemetry: outbound SMTP (587, 25 or 465) from hosts or segments that do not normally send mail; connections to SMTP hosts outside the approved relay list; periodic ~60-second connections; small repeated transfers; DNS queries for unexpected mail hosts.
- Endpoint: EDR network events attributing SMTP connections to a Python process instead of an approved mail client; a Python process with keyboard-hook activity plus outbound port 587.
- Destination mail logs: authentication attempts from unexpected IPs.
- Because STARTTLS encrypts the session, network inspection generally sees connection metadata and ciphertext, not the captured text. Host telemetry and mail-server logs are the stronger sources.

MITRE ATT&CK mitigations that align with this vector include **M1037 (Filter Network Traffic)**, **M1030 (Network Segmentation)**, **M1031 (Network Intrusion Prevention)** and **M1057 (Data Loss Prevention)**.

**Countermeasures.** Default-deny egress; allow SMTP only from approved mail relays; block direct workstation SMTP; force authenticated mail through a gateway; log DNS and flows; DLP where appropriate; alert on recurring outbound SMTP from non-mail hosts.

### 3.3 Concealment vector — background timer and `.pyw`

**Vector.** `threading.Timer` keeps the email cycle running in a background thread. `keylogger.pyw` and `keylogger_email.pyw` are copies with the `.pyw` extension, which suppresses the console window on Windows when launched with `pythonw` or by double-clicking. `keylogger_email.py` keeps captured text in memory only.

There is **no persistence in this repository**: no Registry Run key, Startup folder entry, Scheduled Task, cron job, systemd unit, LaunchAgent/LaunchDaemon or service. The vector here is concealment while the process runs, not persistence.

**Detection.** Hunt for windowless or orphaned Python processes, long-running `pythonw.exe`/`python` without a console or parent shell, scripts launched from temporary or download directories, and processes that both listen for keyboard input and open outbound SMTP connections. For real persistence, the relevant sources would be Task Scheduler operational logs, cron/systemd changes, Run-key changes and LaunchAgent/LaunchDaemon creation; the repository does not implement those mechanisms.

**Countermeasures.** EDR process-tree visibility; allowlisting; limiting interactive interpreter use to approved environments; monitoring and restricting new autostart entries; host firewall and egress policy.

### 3.4 Ransomware vector — recursive discovery and in-place encryption

**Vector.** `ransomware.py` enumerates files under `test_files/` with `os.walk`, reads each file, encrypts the bytes with Fernet and overwrites the same path. It writes `key.key` in the working directory. It does not rename files, append an extension, delete backups or drop a note into the target folder; `ransom_note.txt` is a separate static artifact referenced in the terminal.

**Detection.**

- FIM / canary files and entropy monitoring: a burst of file writes in a short window, content becoming high-entropy, with names and extensions preserved.
- Endpoint process behavior: a Python process reading and writing many user files, creating a small key-like file near the target directory, running outside normal development workflows.
- Real ransomware adds indicators absent here (shadow-copy deletion, service stopping, extension changes, ransom notes dropped in target directories); these belong in the wider detection set.

**Countermeasures.** Offline/immutable backups with tested restores (3-2-1); least privilege — do not run the lab as root/administrator; EDR/antivirus; application allowlisting; patching; network segmentation; user awareness against phishing and pirated software; MFA on backup and admin consoles. In this lab specifically, snapshot the VM before encrypting so recovery is trivial.

### 3.5 Defense in depth mapped to the activity's reflection axes

| Axis | What it contributes against these simulations | Practical controls |
|---|---|---|
| Antivirus / EDR | Flags hook use, mass file writes by an interpreted process and Python→SMTP connections; blocks known tooling | Updated signatures and behavioural engines; alert review; keep EDR on the lab VM too |
| Firewall / network | Breaks direct SMTP exfiltration and constrains C2; segments the network | Default-deny egress; approved mail relay only; IDS/IPS; DNS and flow logging; host-only or NAT-only lab network |
| Sandboxing | Contains execution and makes the exercise reversible | Disposable VM, snapshots, no shared folders or clipboard, isolated user, fictional data, no real mailbox |
| User awareness | Reduces initial delivery (phishing, pirated software, fake extensions) and credential reuse | Training; MFA; password manager; report channel; avoid unknown software |
| Backups and least privilege | Restores availability after real ransomware; limits blast radius | 3-2-1 backups; restore tests; standard user; patching |

### 3.6 From code to telemetry: detection hypotheses

The table is a starting point for detection engineering, not a list of shipped rules. None of these analytics were tested in this repository.

| Artifact | Telemetry | Detection hypothesis to validate |
|---|---|---|
| `keylogger.py` | Process creation, hook API usage, file writes to `log.txt` | A Python process from an unexpected path installs a low-level keyboard hook or uses XRecord/uinput and appends to a local log |
| `keylogger.pyw` | Process creation (`pythonw` / double-click), no console window | Windowless Python process with keyboard-hook activity and no parent shell or signed-application context |
| `keylogger_email.py` | Hook usage, outbound TCP 587 connections from that PID, periodic interval | A non-mail Python process makes recurring outbound SMTP connections, especially to an unapproved host |
| `ransomware.py` | File writes to many files under one tree, entropy change, creation of `key.key` | One process rewrites a set of files in a short window while preserving names/extensions and drops a small local key file |
| `decrypt.py` | Reads a user-supplied key and decrypts files in bulk | Generally benign recovery; unexpected bulk decryption can also be a destructive step from other tooling |

**Signature ideas.** Detection signatures should combine behaviors, not just strings: a Python interpreter alone is normal; a Python process performing keyboard-hook registration, file-append cadence and SMTP egress is not. Common telemetry bases include Sysmon/EDR process trees, API-call telemetry, FIM, Zeek/NetFlow records and mail-server logs.

## 4. Risk analysis and legal compliance

These scripts are dual-use. The risk is not the use of Fernet or `pynput`; it is running them against devices or data that belong to someone else, or collecting data without a lawful basis.

### 4.1 Data protection — LGPD and GDPR

A keylogger can capture credentials, session tokens, private messages and financial data, and its timing data can be processed as behavioural biometrics depending on context. Under the **LGPD (Lei 13.709/2018)**, that is personal data (Art. 5º I); biometric data linked to a natural person can be sensitive personal data (Art. 5º II). Under the **GDPR**, it is personal data (Art. 4(1)), and biometric data used for unique identification falls under the special categories (Art. 9).

| Requirement | LGPD | GDPR |
|---|---|---|
| Lawful basis | Art. 7; consent for sensitive data, Art. 11 | Art. 6; special categories, Art. 9 |
| Purpose limitation / minimisation / transparency | Art. 6 | Art. 5(1) |
| Security | Art. 46 | Art. 32 |
| Breach communication | Art. 48 | Arts. 33–34 |
| Impact assessment | Art. 38 (RIPD) | Art. 35 (DPIA) |

Without a valid legal basis and transparency, keylogging a user's keystrokes is unlawful. The fictional sample files exist precisely so the lab never processes real personal data. The SMTP placeholders and the lack of any real mailbox keep the lab out of the exfiltration scenario. Ransomware adds availability and integrity harm and, on real data, can trigger breach-notification duties.

### 4.2 Brazilian criminal law — Código Penal Art. 154-A

Art. 154-A defines the offence of invading a third-party computer device (connected or not to a network) with the purpose of obtaining, tampering with or destroying data or information without the user's express or tacit authorization, or of installing vulnerabilities for illicit advantage. The penalty is reclusion of **1 to 4 years plus a fine** (wording given by Lei 14.155/2021; the offence was introduced by Lei 12.737/2012), increased by one third to two thirds when economic loss results (§ 2). Other provisions may apply depending on the conduct — for example, fraud, damage or extortion.

**Boundary for this project.** Running these scripts against the author's own VM, over fictional files in `test_files/`, inside an isolated environment, is a study exercise. Running the same code against a device, account, mailbox or dataset belonging to someone else — without express authorization — can characterize unauthorized access and related offences, in addition to civil liability and LGPD sanctions. Academic purpose is not a defense for unauthorized use.

### 4.3 Safe-lab checklist

- [ ] Disposable VM or sandbox with a snapshot taken before execution.
- [ ] Host-only or NAT-only network; no corporate network, shared folders or clipboard.
- [ ] Fictional data only; no real credentials, mailboxes or personal documents.
- [ ] SMTP fields kept as placeholders, or replaced only with a disposable lab mailbox that you control.
- [ ] `key.key` and any captured `log.txt` excluded from Git and from public sharing.
- [ ] No execution against third-party systems.
- [ ] If real data is captured: stop, delete, rotate credentials, follow incident response and applicable notification rules.

This checklist is educational and does not replace legal or security review for a specific context.

## 5. What this report does not claim

- **No detection was tested.** The hypotheses in section 3 come from reading the code and the referenced ATT&CK entries; no EDR query, IDS rule or alert was executed or tuned here.
- **No cross-platform validation.** The API names describe `pynput` backends and standard telemetry sources; the repository does not contain Windows, macOS or Linux test results.
- **The mapping is not exhaustive.** It covers the behavior present in this code; it is not a full profile of ransomware or keyloggers in the wild.
- **The T1048.003 mapping is approximate.** STARTTLS encrypts the transport, while the sub-technique title refers to unencrypted protocols. Cite T1048 alongside it when precision matters.
- **The code is deliberately limited.** No persistence, privilege escalation, C2, payment flow, obfuscation or kernel hooking exists in this repository.
- **The published samples are ciphertext without a published key.** A fresh clone can inspect the encrypted `test_files/`, but decrypting them requires the original local `key.key`; without it, start again from fictional plaintext.
- **This is not legal advice.** Data-protection and criminal rules depend on jurisdiction and facts; consult qualified counsel for real cases.

## 6. References

- [MITRE ATT&CK T1056.001 — Input Capture: Keylogging](https://attack.mitre.org/techniques/T1056/001/)
- [MITRE ATT&CK T1048 — Exfiltration Over Alternative Protocol](https://attack.mitre.org/techniques/T1048/)
- [MITRE ATT&CK T1048.003 — Exfiltration Over Unencrypted Non-C2 Protocol](https://attack.mitre.org/techniques/T1048/003/)
- [MITRE ATT&CK T1486 — Data Encrypted for Impact](https://attack.mitre.org/techniques/T1486/)
- [MITRE ATT&CK T1083 — File and Directory Discovery](https://attack.mitre.org/techniques/T1083/)
- [MITRE ATT&CK T1059.006 — Command and Scripting Interpreter: Python](https://attack.mitre.org/techniques/T1059/006/)
- ATT&CK mitigations: [M1037 Filter Network Traffic](https://attack.mitre.org/mitigations/M1037/), [M1030 Network Segmentation](https://attack.mitre.org/mitigations/M1030/), [M1031 Network Intrusion Prevention](https://attack.mitre.org/mitigations/M1031/), [M1057 Data Loss Prevention](https://attack.mitre.org/mitigations/M1057/)
- [pynput documentation](https://pynput.readthedocs.io/)
- [cryptography — Fernet](https://cryptography.io/en/latest/fernet/)
- [Lei 12.737/2012 (Planalto)](https://www.planalto.gov.br/ccivil_03/_ato2011-2014/2012/lei/l12737.htm)
- [Lei 14.155/2021 (Planalto)](https://www.planalto.gov.br/ccivil_03/_ato2019-2022/2021/lei/l14155.htm)
- [LGPD — Lei 13.709/2018 (Planalto)](https://www.planalto.gov.br/ccivil_03/_ato2015-2018/2018/lei/l13709.htm)
- [GDPR — Regulation (EU) 2016/679 (EUR-Lex)](https://eur-lex.europa.eu/eli/reg/2016/679/oj)
