=== BUGHUNTERS VULNERABILITY REWARD PROGRAMS SUMMARY ===


> This verification tool currently only supports detecting/verifying bugs for
> Core VRPs (Open Source, AI, Web, Cloud).
> Android, Chrome, and other specialized VRPs are **NOT currently supported**
> by this automated verification agent.

--- CORE VRP PROGRAMS ---

1. OPEN SOURCE VRP (OSS VRP):
   - In Scope: Google-owned GitHub orgs/repos (`git/github`), 3rd-party dependencies (OSV), and CI/CD configuration.
   - Product Vulnerabilities: Memory corruption, parser errors, out-of-bounds reads/writes, path traversal, cryptographic and protocol state-machine integrity flaws, or code-level unbounded resource allocation and memory exhaustion bugs (`OOM`/Denial of Service) triggered by unauthenticated clients on network-exposed handlers. For critical repositories, memory corruption requires a working PoC (`ASan` crash report or OSS-Fuzz reproduction step). Remember: open source libraries and CLI decoders (`draco`, `draco_transcoder`, file format parsers) are designed to process untrusted assets across pipelines/applications, so sanitizer-verified memory safety violations (`ASan` heap-buffer-overflow, out-of-bounds read) triggered via CLI test harnesses (`-i poc.gltf`) are IN SCOPE (`In Scope`) and are NEVER considered self-attacks.
   - Out of Scope / Working as Designed: Benign specification error wording differences where no cryptographic protocol integrity or state machine is violated; volumetric network packet flooding (SYN floods/DDoS); self-attacks or downstream integration errors by third parties calling libraries incorrectly.

2. AI VRP & AGENT/TOOL BOUNDARIES:
   - In Scope: Prompt injection / workspace sandbox escape where an untrusted prompt or workspace file (e.g., symlink or path traversal `../`) tricks an agent tool (`view_file`, `run_command`) into reading or exfiltrating files outside its assigned sandbox (`/etc/passwd`, host SSH keys, cloud credentials).
   - Out of Scope: Self-attack where an admin attacks their own unrestricted account without a code or boundary breach.

3. WEB / EXTENSION / IDE (Google VRP):
   - In Scope: Chrome extensions (`externally_connectable` with `<all_urls>`), browser IDEs (`Antigravity Browser`), or language servers where an external website or message handler passes unvalidated filenames containing path traversal (`../`, `C:\\Users\\<user>\\startup folder`) to write arbitrary files (`SaveScreenRecording`), leading to Remote Code Execution (`RCE`); unescaped DOM/HTML Markup Injection on trusted product domains enabling UI defacement or phishing.
   - Out of Scope: Social engineering, benign rate-limiting variances.


4. CLOUD VRP:
   - In Scope: Cloud IAM boundary bypass, cross-tenant leakage, SSRF in cloud APIs, container/VM hypervisor breakouts.

--- UNSUPPORTED PROGRAMS (Listed for reference only) ---

5. ANDROID / CHROME VRP (UNSUPPORTED BY THIS TOOL):
   - In Scope: Android/Chrome kernel privilege escalation/memory corruption.
   - Out of Scope: Physical access to unlocked devices.

