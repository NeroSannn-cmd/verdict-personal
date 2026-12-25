// apps/web/app/(authed)/report/[id]/detection-explain.ts
//
// Client-side, read-only educational layer for the detection-pack cards.
//
// PURPOSE: turn each generated rule into a plain-English "what does this
// actually look for?" explanation, so a researcher (or a student on the free
// tier reading a public report) learns *why* the rule fires — not just that a
// download exists. This is presentation only: every input here is already in
// the DetectionRule the API returns (format, kind, techniques, coverage,
// content). NO new network calls, NO backend change, NO routing change.
//
// Everything is a pure function over static maps + defensive string parsing
// that can never throw — a malformed rule body degrades to "no extra detail",
// never an error.

export type RuleFormat = "yara" | "sigma" | "spl" | "kql" | "sentinel";

interface FormatExplainer {
  // One-line "what kind of thing is this rule".
  engine: string;
  // Where/how it runs in the analyst's stack.
  how: string;
}

// What each rule language IS and where it runs. Keyed by the API's `format`
// slug (build.py: yara | sigma | spl | kql | sentinel).
export const FORMAT_EXPLAIN: Record<string, FormatExplainer> = {
  yara: {
    engine:
      "A YARA rule — pattern-matches the raw bytes and strings of a file.",
    how: "Run it with the yara CLI or your EDR/mail-gateway/sandbox to scan files at rest or on upload.",
  },
  sigma: {
    engine:
      "A Sigma rule — a portable, vendor-neutral signature over log events.",
    how: "Convert it to your SIEM's query language with sigmac/pySigma, then deploy as a saved search or alert.",
  },
  spl: {
    engine: "A Splunk SPL search — runs over indexed events in Splunk.",
    how: "Paste it into Splunk search, then save as an alert or correlation search. Map the field names to your CIM data model first.",
  },
  kql: {
    engine: "An Elastic KQL query — runs over events in Elasticsearch / Kibana.",
    how: "Use it in Kibana Discover or as a detection rule in the Elastic Security app. Map fields to your ECS schema first.",
  },
  sentinel: {
    engine:
      "A Microsoft Sentinel KQL query — runs over tables in Log Analytics.",
    how: "Drop it into a Sentinel analytics rule. Map the field/table names to your ASIM/connector schema first.",
  },
};

interface TechniqueInfo {
  name: string;
  what: string;
}

// Plain-English explanations for every ATT&CK technique the detection corpus
// and analyzers can attach. Keyed by ATT&CK ID. Unknown IDs fall back to a
// generic message + the live MITRE link the card already renders.
export const TECHNIQUE_EXPLAIN: Record<string, TechniqueInfo> = {
  T1027: {
    name: "Obfuscated Files or Information",
    what: "The sample hides its real content — packing, encoding, or encryption — to slip past static scanners and human review.",
  },
  T1047: {
    name: "Windows Management Instrumentation",
    what: "Abuses WMI to execute commands or move laterally — a living-off-the-land path that looks like normal admin tooling.",
  },
  "T1053.005": {
    name: "Scheduled Task",
    what: "Creates or modifies a Windows Scheduled Task to run code later or survive a reboot (persistence / execution).",
  },
  T1055: {
    name: "Process Injection",
    what: "Runs its code inside another, trusted process to evade defenses and inherit that process's privileges.",
  },
  "T1055.001": {
    name: "DLL Injection",
    what: "Forces a legitimate process to load a malicious DLL so the code runs under that process's identity.",
  },
  "T1055.004": {
    name: "Asynchronous Procedure Call",
    what: "Injects code by queuing an APC onto a thread of another process — a stealthier injection variant.",
  },
  "T1055.012": {
    name: "Process Hollowing",
    what: "Starts a legitimate process suspended, carves out its memory, and replaces it with malicious code.",
  },
  "T1056.004": {
    name: "Credential API Hooking",
    what: "Hooks authentication APIs to intercept credentials as the user or system enters them.",
  },
  T1059: {
    name: "Command and Scripting Interpreter",
    what: "Executes commands or scripts through a built-in interpreter — the generic 'run arbitrary code' technique.",
  },
  "T1059.001": {
    name: "PowerShell",
    what: "Runs commands or scripts via PowerShell — often encoded, downloaded in-memory, or with execution policy bypassed.",
  },
  "T1059.003": {
    name: "Windows Command Shell",
    what: "Uses cmd.exe to chain commands, launch tools, or run batch scripts.",
  },
  "T1059.004": {
    name: "Unix Shell",
    what: "Executes commands through a Unix shell (bash/sh) — scripting on Linux/macOS hosts.",
  },
  "T1059.005": {
    name: "Visual Basic",
    what: "Runs VBScript / VBA — classic Office-macro and script-dropper territory.",
  },
  T1105: {
    name: "Ingress Tool Transfer",
    what: "Pulls additional tools or payloads from the network onto the host — the 'stage 2 download' step.",
  },
  T1106: {
    name: "Native API",
    what: "Calls low-level OS APIs directly to execute code, bypassing higher-level monitored interfaces.",
  },
  "T1110.001": {
    name: "Password Guessing",
    what: "Tries common or known passwords against an account to gain access.",
  },
  T1134: {
    name: "Access Token Manipulation",
    what: "Steals or forges Windows access tokens to act as another user or elevate privileges.",
  },
  T1140: {
    name: "Deobfuscate/Decode Files or Information",
    what: "Decodes or decrypts its own payload at runtime — a strong sign the static body was deliberately hidden.",
  },
  T1197: {
    name: "BITS Jobs",
    what: "Abuses the Background Intelligent Transfer Service to download/upload or persist while blending into normal Windows traffic.",
  },
  T1218: {
    name: "System Binary Proxy Execution",
    what: "Uses a trusted, signed Windows binary (a 'LOLBin') to proxy execution of malicious code past allow-lists.",
  },
  "T1218.005": {
    name: "Mshta",
    what: "Abuses mshta.exe to run HTA files or inline script — a signed-binary execution proxy.",
  },
  "T1218.010": {
    name: "Regsvr32",
    what: "Abuses regsvr32.exe to execute code (often a remote scriptlet) while looking like normal DLL registration.",
  },
  "T1218.011": {
    name: "Rundll32",
    what: "Abuses rundll32.exe to run exported DLL functions or scripts — a common signed-binary execution proxy.",
  },
  T1497: {
    name: "Virtualization/Sandbox Evasion",
    what: "Checks whether it's running in a VM or sandbox and changes behavior to dodge automated analysis.",
  },
  "T1547.001": {
    name: "Registry Run Keys / Startup Folder",
    what: "Writes a Run key or Startup-folder entry so it relaunches automatically at logon (persistence).",
  },
  T1555: {
    name: "Credentials from Password Stores",
    what: "Extracts saved credentials from browsers, the OS credential store, or password managers.",
  },
  "T1564.004": {
    name: "NTFS File Attributes",
    what: "Hides data in NTFS alternate data streams or extended attributes to evade file-based inspection.",
  },
  "T1574.001": {
    name: "DLL Search Order Hijacking",
    what: "Plants a malicious DLL where a trusted program will load it first — execution under a legitimate process.",
  },
  T1622: {
    name: "Debugger Evasion",
    what: "Detects an attached debugger and alters behavior to frustrate reverse engineering.",
  },
  // --- Linux / Unix / syscall techniques (advisory corpus) ---
  "T1059.006": {
    name: "Python / Perl",
    what: "Executes code through an interpreted scripting language (python/perl) — a portable 'run arbitrary code' path on Unix hosts.",
  },
  "T1003.008": {
    name: "/etc/passwd and /etc/shadow",
    what: "Reads the local Unix credential files to harvest password hashes for offline cracking.",
  },
  "T1053.003": {
    name: "Cron",
    what: "Installs a cron job (crontab or /etc/cron.*) to run code on a schedule or survive a reboot (persistence).",
  },
  "T1543.002": {
    name: "Systemd Service",
    what: "Creates or modifies a systemd unit so the payload starts as a managed service and persists across reboots.",
  },
  "T1037.004": {
    name: "RC Scripts",
    what: "Adds commands to /etc/rc.local (or rc scripts) so they run at boot — a classic Unix persistence path.",
  },
  "T1547.006": {
    name: "Kernel Modules and Extensions",
    what: "Loads a kernel module (insmod/modprobe/init_module) — full ring-0 code execution, the building block of a Linux rootkit.",
  },
  "T1574.006": {
    name: "Dynamic Linker Hijacking",
    what: "Abuses LD_PRELOAD / ld.so.preload to force a malicious shared object into legitimate processes — userland rootkit territory.",
  },
  "T1548.001": {
    name: "Setuid and Setgid",
    what: "Sets the setuid/setgid bit (or calls setuid(0)) to run with elevated privileges — a privilege-escalation primitive.",
  },
  "T1055.008": {
    name: "Ptrace System Call Injection",
    what: "Uses ptrace / process_vm_writev to inject code into another running process on Linux.",
  },
  "T1055.009": {
    name: "Proc Memory",
    what: "Writes to /proc/<pid>/mem to inject or patch code in a live process, bypassing higher-level controls.",
  },
  T1611: {
    name: "Escape to Host",
    what: "Breaks out of a container or namespace (unshare/setns, or abusing the Docker socket) to reach the underlying host.",
  },
  T1068: {
    name: "Exploitation for Privilege Escalation",
    what: "Exploits a kernel or software vulnerability to gain higher privileges — primitives like vmsplice, userfaultfd, io_uring, or keyctl are strong exploit signals.",
  },
  "T1070.003": {
    name: "Clear Command History",
    what: "Wipes shell history (history -c / unset HISTFILE) to remove traces of what was run (defense evasion).",
  },
  "T1222.002": {
    name: "Linux and Mac File and Directory Permissions Modification",
    what: "Changes file attributes/permissions (chattr -i, chmod 777) to unlock, tamper with, or expose files (indicator removal / defense evasion).",
  },
};

/** Plain-English info for an ATT&CK ID, or a graceful generic fallback. */
export function explainTechnique(id: string): TechniqueInfo {
  const hit = TECHNIQUE_EXPLAIN[id];
  if (hit) return hit;
  return {
    name: `ATT&CK ${id}`,
    what: "A MITRE ATT&CK technique this sample exhibits — open the linked ID for the full description.",
  };
}

/**
 * Best-effort, defensive extraction of the concrete things a rule triggers on,
 * for the "Triggers when…" line. Pure string parsing over content that is
 * already escaped + capped server-side; never throws, always returns a small
 * capped list (possibly empty → caller hides the section).
 */
export function summarizeTriggers(format: string, content: string): string[] {
  if (!content) return [];
  const out: string[] = [];
  try {
    if (format === "yara") {
      // A YARA hash rule pins hash.sha256(...) == "<hex>"; string rules list
      // $x = "literal". Surface a couple of each so the reader sees the anchor.
      const firstHash = (content.match(/\b[a-fA-F0-9]{64}\b/) ?? [])[0];
      if (firstHash) {
        out.push(`File whose SHA-256 is ${shorten(firstHash)}`);
      }
      const strings = [...content.matchAll(/\$\w+\s*=\s*"([^"]{3,})"/g)]
        .map((m) => m[1])
        .filter((s): s is string => Boolean(s));
      for (const s of strings.slice(0, 4)) {
        out.push(`Contains the string “${truncate(s, 48)}”`);
      }
    } else if (format === "sigma") {
      // Sigma selections are `field: value` (or a list) under detection:.
      const fields = [
        ...content.matchAll(/^\s{2,}([A-Za-z][\w.|]*)\s*:\s*(.+)$/gm),
      ]
        .map((m) => [m[1] ?? "", (m[2] ?? "").trim()] as const)
        .filter(([k]) => k !== "" && !RESERVED_SIGMA.has(k.split("|")[0] ?? ""));
      for (const [k, v] of fields.slice(0, 5)) {
        out.push(`${humanField(k)} ${matchVerb(k)} ${truncate(stripQuotes(v), 40)}`);
      }
    } else {
      // SPL / KQL / Sentinel: surface field comparisons and contains() probes.
      const eqs = [
        ...content.matchAll(/([A-Za-z][\w.]*)\s*(?:=|:|==)\s*"([^"]{1,60})"/g),
      ].map((m) => `${humanField(m[1] ?? "")} = ${truncate(m[2] ?? "", 40)}`);
      const contains = [
        ...content.matchAll(/([A-Za-z][\w.]*)\s*contains\s*"([^"]{1,60})"/gi),
      ].map(
        (m) => `${humanField(m[1] ?? "")} contains “${truncate(m[2] ?? "", 40)}”`,
      );
      for (const line of [...eqs, ...contains].slice(0, 5)) out.push(line);
    }
  } catch {
    return out;
  }
  // De-dupe + hard cap.
  return [...new Set(out)].slice(0, 6);
}

const RESERVED_SIGMA = new Set([
  "title",
  "id",
  "status",
  "description",
  "references",
  "author",
  "date",
  "modified",
  "tags",
  "logsource",
  "detection",
  "condition",
  "falsepositives",
  "level",
  "fields",
  "category",
  "product",
  "service",
  "selection",
]);

function matchVerb(field: string): string {
  const mod = field.includes("|") ? field.split("|")[1] : "";
  if (mod === "contains") return "contains";
  if (mod === "startswith") return "starts with";
  if (mod === "endswith") return "ends with";
  if (mod === "re") return "matches regex";
  return "is";
}

function humanField(field: string): string {
  const base = field.split("|")[0] ?? field;
  return base
    .replace(/([a-z])([A-Z])/g, "$1 $2")
    .replace(/[._]/g, " ")
    .toLowerCase()
    .replace(/^\w/, (c) => c.toUpperCase());
}

function stripQuotes(v: string): string {
  return v.replace(/^['"]|['"]$/g, "").trim();
}

function truncate(s: string, n: number): string {
  return s.length > n ? `${s.slice(0, n - 1)}…` : s;
}

function shorten(hash: string): string {
  return `${hash.slice(0, 12)}…${hash.slice(-6)}`;
}
