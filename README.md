# SecureVis

**Interactive Linux Kernel-Level Sandbox & Non-Destructive Behavioral Containment Engine**

[![Python](https://img.shields.io/badge/Python-3.8%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Platform](https://img.shields.io/badge/Platform-Linux%20(Kernel%205.0%2B)-FCC624?logo=linux&logoColor=black)](https://www.kernel.org/)
[![cgroups](https://img.shields.io/badge/Containment-cgroups%20v2-0A66C2)](#4-non-destructive-containment-containmentcgrouppy)
[![License: MIT](https://img.shields.io/badge/License-MIT-2EA44F.svg)](LICENSE)

Traditional security tools force an all-or-nothing trade-off: **antivirus engines** immediately `kill -9` suspicious processes—destroying volatile RAM and hiding next-stage behavior—while **passive sandboxes** silently log events as the host gets compromised.

**SecureVis** takes the middle path. Using Linux `seccomp-notify`, `SCM_RIGHTS` file-descriptor passing, and `cgroups v2`, it keeps untrusted binaries alive, pauses them mid-syscall on sensitive operations to consult a 3-tier policy engine (or the analyst), and applies non-destructive brakes (**Tarpit** or **Freeze**) without erasing forensic evidence.

---

## Why SecureVis?

| Capability | Traditional Antivirus | Passive Sandbox | **SecureVis** |
| :--- | :--- | :--- | :--- |
| **Response to Threat** | Immediate `kill -9` | Silent logging only | **Mid-syscall pause** + Allow / Deny / Tarpit / Freeze |
| **Next-Stage Visibility** | Lost on termination | Captured, but damage occurs | **Preserved** via 1% CPU slow-motion Tarpit |
| **Volatile RAM Forensics** | Wiped when killed | Mutates during execution | **Intact** via `cgroups v2` Freeze (`0% CPU`) |
| **Alert Fatigue** | Low (opaque blocks) | High (post-hoc log dumps) | **Low** (3-tier policy + Verdict Cache + fail-closed timeout) |

---

## Architecture & Execution Flow

```mermaid
flowchart TD
    A["securevis.py / launcher.py<br/>os.fork()"] --> B["Child Process (Target)"]
    A --> C["Parent Process (Supervisor)"]

    B -->|"1. Install seccomp-notify BPF filter<br/>(returns notify_fd)"| D["ipc.py<br/>Unix Domain Socket + SCM_RIGHTS"]
    D -->|"2. Pass notify_fd to Parent"| C
    B -->|"3. os.execvp(target)<br/>(seccomp persists across exec)"| E["Untrusted Binary Running"]

    E -->|"4. Triggers openat syscall<br/>(Kernel pauses thread)"| F["supervisor.py<br/>ioctl on notify_fd"]
    F -->|"5. Read filepath pointer from<br/>/proc/&lt;pid&gt;/mem until \\x00"| G["engine.py + policies/default.toml<br/>3-Tier Policy Evaluation"]

    G -->|AUTO_ALLOW| H["CONTINUE"]
    G -->|AUTO_DENY| I["Deny (-EACCES)"]
    G -->|"ASK (15s fail-closed)"| J["Analyst Prompt<br/>Allow / Deny / Tarpit / Freeze"]

    J -->|"Tarpit / Freeze"| K["containment/cgroup.py<br/>cgroups v2 (/sys/fs/cgroup/securevis_&lt;pid&gt;)"]
    H & I & J & K --> L["forensics/logger.py<br/>Line-Flushed .jsonl Flight Recorder"]
```

---

## Core Modules

### 1. Process Isolation & FD Passing (`launcher.py`, `ipc.py`)
* **Privilege Separation (`os.fork`):** A process cannot safely police itself. `launcher.py` forks into a **Parent (Supervisor)** and a **Child (Target)** before any untrusted code runs.
* **Kernel Trap (`seccomp-notify`):** Prior to executing the target, the Child installs a Linux `seccomp-notify` BPF filter (e.g., intercepting `openat`), which returns a notification file descriptor (`notify_fd`).
* **Passing the Doorbell (`SCM_RIGHTS`):** Because file descriptor numbers are process-local, sending an integer over a standard pipe is meaningless to the Parent. `ipc.py` uses a **Unix Domain Socket with `SCM_RIGHTS`** ancillary data so the kernel duplicates the open file description directly into the Parent's FD table.
* **Immutable Enforcement (`os.execvp`):** Once `notify_fd` is transferred, the Child calls `os.execvp()` to become the untrusted binary. Linux guarantees that `seccomp` filters remain permanently attached across `exec` and cannot be removed by the target.

### 2. Live Interception & RAM Inspection (`supervisor.py`)
* The Supervisor waits on `notify_fd` via `ioctl`. When the target invokes `openat`, the Linux kernel suspends the thread mid-syscall and alerts the Supervisor.
* **Dereferencing User-Space Pointers:** The kernel notification supplies a memory address (pointer) to the filename string rather than the string itself. `supervisor.py` opens `/proc/<pid>/mem`, seeks to the pointer, and reads bytes up to the null terminator (`\x00`) to reconstruct the exact path.
* **Verdict Injection:** The Supervisor replies to the kernel with either **`CONTINUE`** (allow syscall) or **`-EACCES`** (block syscall and return `Permission denied`).

### 3. 3-Tier Policy Brain (`policies/default.toml`, `engine.py`)
Even benign utilities like `cat` open 20–30 shared libraries (`/lib/libc.so.6`) on startup. To prevent prompt fatigue, `PolicyEngine` classifies paths using `fnmatch` wildcards in strict precedence order:

1. **`AUTO_DENY` (Hard Guardrails — Evaluated First):** Immediately blocks critical credential and secret paths such as `/etc/shadow`, `/.ssh/`, and `*/.git-credentials`. Because `AUTO_DENY` always wins, a path like `/home/user/.git-credentials` is blocked even though it also matches `/home/*`.
2. **`AUTO_ALLOW` (Noise Filter):** Silently permits routine system paths (`/lib/`, `/usr/lib/`, `/proc/self/*`).
3. **`ASK` (Human-in-the-Loop):** Pauses execution for sensitive or unknown paths (`/etc/passwd`, `/home/*`, etc.), displays the **Risk Level (`HIGH`/`MEDIUM`)** and **Reason**, and enforces a **15-second Fail-Closed Timeout** (automatically denies if no input is received).
4. **Verdict Cache:** Caches analyst decisions per path so repeated accesses do not trigger redundant prompts.

### 4. Non-Destructive Containment (`containment/cgroup.py`)
When a sample spikes CPU usage (e.g., cryptominer or ransomware), `SecureVis` manages a dedicated **Linux cgroups v2** hierarchy at `/sys/fs/cgroup/securevis_<pid>`:
* **Tarpit (`cpu.max = "1000 100000"`):** Caps the process to 1,000 µs of CPU time per 100,000 µs window (**1% CPU**). The binary stays alive in slow motion so analysts can observe subsequent syscalls safely.
* **Freeze / Thaw (`cgroup.freeze = "1"` / `"0"`):** Halts execution at **0% CPU** while preserving process memory, `/proc/<pid>/maps`, and open file descriptors for live forensics. Write `"0"` to resume.

### 5. Crash-Proof Flight Recorder (`forensics/logger.py`)
* **Pre-Execution Fingerprinting:** Hashes the target binary using **SHA-256** (streamed in 64 KB chunks) and records its exact file size before execution starts.
* **Atomic Event Logging (`.jsonl`):** Every intercepted syscall, policy verdict, Tarpit/Freeze state change, and optional `analyst_note` is written as an independent JSON Line and immediately `.flush()`ed to disk—ensuring zero log corruption or data loss on crashes or `Ctrl+C`.

---

## Key Engineering Decisions

| Design Choice | Alternative Considered | Rationale |
| :--- | :--- | :--- |
| **`seccomp-notify`** | `ptrace` | `ptrace` traps *every* syscall (heavy overhead) and is trivially detected via `PTRACE_TRACEME` or `/proc/self/status` (`TracerPid`). `seccomp-notify` is a kernel-native BPF filter that triggers only on selected syscalls with low overhead and higher stealth. |
| **`SCM_RIGHTS` over UDS** | Standard `os.pipe()` | File descriptors are local to each process's FD table. `SCM_RIGHTS` is the POSIX mechanism that instructs the kernel to transfer the underlying open file description from Child to Parent. |
| **Tarpit & Freeze (`cgroups v2`)** | `SIGKILL` (`kill -9`) | `kill -9` destroys volatile RAM and hides post-initial behavior. Tarpit reveals next-stage targets safely; Freeze preserves `/proc/<pid>/maps` and open FDs for forensic inspection. |
| **JSON Lines (`.jsonl`)** | Standard JSON array (`.json`) | A crash mid-run leaves a JSON array missing its closing `]` and corrupts the file. Line-flushed `.jsonl` is crash-resilient and stream-friendly. |

---

## Repository Structure

```text
SecureVis/
├── securevis.py            # Main CLI entrypoint wiring all modules
├── launcher.py             # os.fork(), seccomp-notify installation, os.execvp()
├── ipc.py                  # Unix Domain Socket + SCM_RIGHTS notify_fd transfer
├── supervisor.py           # ioctl interception loop & /proc/<pid>/mem reader
├── engine.py               # 3-tier PolicyEngine (fnmatch precedence + Verdict Cache)
├── policies/
│   └── default.toml        # AUTO_DENY, AUTO_ALLOW, and ASK rule definitions
├── containment/
│   └── cgroup.py           # cgroups v2 Tarpit (cpu.max) & Freeze/Thaw controller
└── forensics/
    └── logger.py           # Pre-run SHA-256 hashing & line-flushed .jsonl logger
```

---

## Prerequisites & Installation

### Requirements
* **OS:** Linux with kernel **5.0+** (`SECCOMP_RET_USER_NOTIF` support)
* **cgroups:** Unified **cgroups v2** mounted at `/sys/fs/cgroup`
* **Python:** Python **3.8+**
* **Privileges:** Root (`sudo`) or delegated `CAP_SYS_ADMIN` / cgroup write permissions

### Setup

```bash
git clone [https://github.com/Adarsh-Saripaka/SecureVis.git](https://github.com/Adarsh-Saripaka/SecureVis.git)
cd SecureVis
```

---

## Usage

Run `SecureVis` with `sudo` to enable cgroups v2 containment and `/proc/<pid>/mem` inspection:

```bash
sudo python3 securevis.py
```

*(Pass your target binary/command as prompted or via CLI arguments depending on your local run configuration.)*

### Example Interactive Prompt

```text
[SecureVis] Target SHA-256: e3b0c44298fc1c149afbf4c8996fb924... (42,180 bytes)
[SecureVis] Intercepted syscall: openat
  ├─ PID    : 14822
  ├─ Path   : /etc/passwd
  ├─ Risk   : HIGH
  └─ Reason : Sensitive system account database access

Action [A]llow / [D]eny / [T]arpit (1% CPU) / [F]reeze (0% CPU) (auto-deny in 15s): D
[SecureVis] Verdict: DENY (-EACCES) | Logged to forensics/run_14822.jsonl
```

### Sample `.jsonl` Forensic Log Entry

```json
{"timestamp": "2026-12-09T17:45:12.408Z", "pid": 14822, "syscall": "openat", "path": "/etc/passwd", "tier": "ASK", "risk": "HIGH", "verdict": "DENY", "containment": "NONE", "analyst_note": "Blocked enumeration attempt"}
```

---

## Security Model & Known Limitations

`SecureVis` is built for **interactive dynamic analysis and behavioral containment**, not hard multi-tenant isolation. Two architectural limitations are documented by design:

1. **TOCTOU (Time-of-Check to Time-of-Use) Race Condition:** In a multi-threaded target, a second thread can modify the user-space memory buffer containing the filepath *after* `supervisor.py` reads `/proc/<pid>/mem` and *before* the kernel resumes the syscall on `CONTINUE`.
2. **Shared Host Kernel:** Because the target runs directly on the host Linux kernel, `SecureVis` does not protect against kernel-level privilege escalation or 0-day kernel exploits. For analyzing untrusted production malware samples, run `SecureVis` inside an isolated virtual machine (e.g., **KVM** or **Firecracker**).

---

## Contributors

* **Adarsh Saripaka** — [@Adarsh-Saripaka](https://github.com/Adarsh-Saripaka)
* **Surya Raikuni** — [@Surya-Raikuni](https://github.com/SuryaRaikuni)

---

## License

This project is licensed under the **MIT License** — see the [LICENSE](LICENSE) file for details.
