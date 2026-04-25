#!/usr/bin/env python3
"""
vulnscan.py — Simple Source Code Vulnerability Scanner
Usage:  python3 vulnscan.py <file_or_directory>
        python3 vulnscan.py myapp.py
        python3 vulnscan.py ./project/
"""

import os
import re
import sys
import argparse
from pathlib import Path
from datetime import datetime

# ── ANSI colours ────────────────────────────────────────────────────────────
RED     = "\033[91m"
YELLOW  = "\033[93m"
BLUE    = "\033[94m"
CYAN    = "\033[96m"
GREEN   = "\033[92m"
BOLD    = "\033[1m"
DIM     = "\033[2m"
RESET   = "\033[0m"

SEV_COLOR = {
    "CRITICAL": RED,
    "HIGH":     YELLOW,
    "MEDIUM":   BLUE,
    "LOW":      CYAN,
    "INFO":     DIM,
}

# ── Vulnerability rules ──────────────────────────────────────────────────────
# Each rule: (id, severity, title, regex_pattern, cwe, description, fix)

RULES = {
    # ── Python ──────────────────────────────────────────────────────────────
    ".py": [
        ("PY001", "CRITICAL", "SQL Injection (string concat)",
         r'(execute|cursor\.execute)\s*\(\s*["\'].*?\+|\.format\s*\(.*?SELECT|f["\'].*?SELECT.*?\{',
         "CWE-89",
         "User input concatenated into SQL query — allows data theft or DB destruction.",
         "Use parameterised queries: cursor.execute('SELECT * FROM t WHERE id=%s', (uid,))"),

        ("PY002", "CRITICAL", "Command Injection (os.system / shell=True)",
         r'os\.system\s*\(|subprocess\.(call|run|Popen)\s*\(.*?shell\s*=\s*True',
         "CWE-78",
         "Shell commands built from user input allow arbitrary OS command execution.",
         "Pass args as a list and set shell=False: subprocess.run(['ls', path], shell=False)"),

        ("PY003", "HIGH", "Use of eval() on untrusted data",
         r'\beval\s*\(',
         "CWE-95",
         "eval() executes arbitrary Python code — remote code execution if input is user-controlled.",
         "Use ast.literal_eval() for literals, json.loads() for data."),

        ("PY004", "HIGH", "Hardcoded credential / secret",
         r'(?i)(password|passwd|secret|api_key|token|auth)\s*=\s*["\'][^"\']{4,}',
         "CWE-798",
         "Secrets embedded in source are exposed via repo access and git history.",
         "Read from environment: os.environ.get('DB_PASSWORD')"),

        ("PY005", "HIGH", "Insecure pickle deserialization",
         r'pickle\.loads?\s*\(',
         "CWE-502",
         "pickle.load() on untrusted data leads to arbitrary code execution.",
         "Use json.loads() or a schema-validated format instead of pickle."),

        ("PY006", "MEDIUM", "Weak hash (MD5 / SHA-1) for passwords",
         r'hashlib\.(md5|sha1)\s*\(',
         "CWE-327",
         "MD5/SHA-1 are broken for password storage — rainbow-table crackable.",
         "Use bcrypt or hashlib.pbkdf2_hmac('sha256', pwd, salt, 200000)."),

        ("PY007", "MEDIUM", "Insecure random for security purposes",
         r'\brandom\.(random|randint|choice|token)\s*\(',
         "CWE-338",
         "random module is a PRNG — predictable, not suitable for tokens/keys.",
         "Use the secrets module: secrets.token_hex(32)"),

        ("PY008", "MEDIUM", "Debug mode enabled in production",
         r'(?i)app\.run\s*\(.*?debug\s*=\s*True|DEBUG\s*=\s*True',
         "CWE-94",
         "Debug mode exposes interactive consoles and stack traces to any user.",
         "Set debug via env var: debug=os.getenv('DEBUG','0')=='1'"),

        ("PY009", "LOW", "SSL certificate verification disabled",
         r'verify\s*=\s*False',
         "CWE-295",
         "Disabling TLS verification allows man-in-the-middle attacks.",
         "Keep verify=True (default); supply a CA bundle if using custom certs."),

        ("PY010", "LOW", "assert used for security / access control",
         r'\bassert\b',
         "CWE-617",
         "assert is stripped with python -O — security checks silently disappear.",
         "Use explicit if/raise: if not ok: raise PermissionError('denied')"),
    ],

    # ── JavaScript / Node.js ─────────────────────────────────────────────────
    ".js": [
        ("JS001", "CRITICAL", "XSS via innerHTML",
         r'\.innerHTML\s*=|document\.write\s*\(',
         "CWE-79",
         "Setting innerHTML with user data executes injected scripts.",
         "Use element.textContent or DOMPurify.sanitize(html)."),

        ("JS002", "CRITICAL", "eval() with user-controlled data",
         r'\beval\s*\(',
         "CWE-95",
         "eval() runs arbitrary JS — enables client or server-side code injection.",
         "Avoid eval; use JSON.parse() for data, bracket notation for dynamic keys."),

        ("JS003", "HIGH", "SQL Injection in Node.js query",
         r'query\s*\(\s*["\`].*?\+|db\.execute\s*\(.*?\+',
         "CWE-89",
         "String-concatenated SQL allows authentication bypass and data theft.",
         "Use parameterised queries: db.query('SELECT … WHERE id=?', [id])"),

        ("JS004", "HIGH", "Hardcoded secret",
         r'(?i)(password|secret|apiKey|api_key|token)\s*[:=]\s*["\'][^"\']{4,}',
         "CWE-798",
         "Hardcoded secrets are exposed in repos and compiled bundles.",
         "Use process.env.API_KEY and dotenv for local dev."),

        ("JS005", "MEDIUM", "Prototype pollution (Object.assign / __proto__)",
         r'__proto__|Object\.assign\s*\(',
         "CWE-1321",
         "Merging user objects can pollute Object.prototype application-wide.",
         "Use Object.create(null) for maps; validate keys before merging."),

        ("JS006", "LOW", "console.log may expose sensitive data",
         r'console\.(log|debug|info)\s*\(',
         "CWE-532",
         "Debug logs can print tokens, PII, or stack traces to server logs.",
         "Guard with: if (process.env.NODE_ENV !== 'production') console.log(…)"),
    ],

    # ── PHP ──────────────────────────────────────────────────────────────────
    ".php": [
        ("PHP001", "CRITICAL", "SQL Injection (direct interpolation)",
         r'mysql[i]?_(query|fetch).*?\$_(GET|POST|REQUEST)',
         "CWE-89",
         "User input interpolated directly into SQL — authentication bypass / data loss.",
         "Use PDO prepared statements: $stmt=$pdo->prepare(…); $stmt->execute([$id]);"),

        ("PHP002", "CRITICAL", "Remote File Inclusion",
         r'include\s*\(\s*\$_(GET|POST|REQUEST)',
         "CWE-98",
         "Including files from user-controlled paths allows server compromise.",
         "Whitelist allowed pages; never pass user input directly to include/require."),

        ("PHP003", "HIGH", "XSS via unescaped echo",
         r'echo\s+\$_(GET|POST|REQUEST|COOKIE)',
         "CWE-79",
         "Directly echoing user input into HTML allows script injection.",
         "Escape output: echo htmlspecialchars($_GET['x'], ENT_QUOTES, 'UTF-8');"),

        ("PHP004", "HIGH", "Hardcoded database password",
         r'(?i)(password|passwd)\s*=\s*["\'][^"\']+["\']',
         "CWE-798",
         "Credentials in source code are exposed via repo or misconfigured server.",
         "Use getenv('DB_PASSWORD') or read from a config file outside webroot."),

        ("PHP005", "MEDIUM", "Unrestricted file upload",
         r'move_uploaded_file\s*\(',
         "CWE-434",
         "Uploading without MIME/extension validation allows webshell upload.",
         "Validate MIME with finfo; whitelist extensions; store uploads outside webroot."),
    ],

    # ── Java ─────────────────────────────────────────────────────────────────
    ".java": [
        ("JV001", "CRITICAL", "SQL Injection (Statement instead of PreparedStatement)",
         r'createStatement\(\)|Statement.*?execute',
         "CWE-89",
         "Using Statement with concatenated input is the classic Java SQLi vector.",
         "Use PreparedStatement with setString/setInt for all parameters."),

        ("JV002", "CRITICAL", "Unsafe Java deserialization (ObjectInputStream)",
         r'ObjectInputStream|readObject\s*\(\)',
         "CWE-502",
         "Java deserialization gadget chains allow remote code execution.",
         "Use JSON/XML serialization; apply ObjectInputFilter if serialization is required."),

        ("JV003", "HIGH", "Hardcoded credential",
         r'(?i)(password|secret|key)\s*=\s*["\'][^"\']{3,}',
         "CWE-798",
         "Secrets in Java source are included in compiled JARs and easily extracted.",
         "Use System.getenv('DB_PASSWORD') or Spring @Value('${db.password}')."),

        ("JV004", "MEDIUM", "Path traversal (File/Paths.get with concatenation)",
         r'new File\s*\(.*?\+|Paths\.get\s*\(.*?\+',
         "CWE-22",
         "Constructing paths from user input allows ../../etc/passwd style traversal.",
         "Canonicalize and assert the resolved path starts with your base directory."),
    ],

    # ── C / C++ ──────────────────────────────────────────────────────────────
    ".c": [
        ("C001", "CRITICAL", "Buffer overflow via gets() / strcpy()",
         r'\bgets\s*\(|\bstrcpy\s*\(',
         "CWE-120",
         "No bounds checking — stack buffer overflow leads to code execution.",
         "Use fgets(buf, sizeof(buf), stdin) and strncpy with explicit size."),

        ("C002", "CRITICAL", "Format string vulnerability",
         r'printf\s*\(\s*\w+\s*\)|sprintf\s*\(\s*\w+\s*,\s*\w+\s*\)',
         "CWE-134",
         "User input as format string allows memory read/write via %n/%x.",
         'Always use a literal format: printf("%s", user_input);'),

        ("C003", "HIGH", "malloc() result not checked for NULL",
         r'\bmalloc\s*\(|\bcalloc\s*\(',
         "CWE-476",
         "Dereferencing NULL after failed malloc causes crash or exploitable UB.",
         "Check: if (!ptr) { perror('malloc'); exit(1); }"),

        ("C004", "HIGH", "Integer overflow in size calculation",
         r'malloc\s*\(\s*\w+\s*\*\s*\w+',
         "CWE-190",
         "Multiplying user-controlled ints can overflow, under-allocating memory.",
         "Validate: if (count > SIZE_MAX/sizeof(T)) handle_error(); before malloc."),

        ("C005", "MEDIUM", "Unsafe system() call",
         r'\bsystem\s*\(',
         "CWE-78",
         "system() invokes a shell — user input in the command = command injection.",
         "Use execve() with a fixed path and validated argument list instead."),
    ],

    # ── Bash / Shell ─────────────────────────────────────────────────────────
    ".sh": [
        ("SH001", "CRITICAL", "Unquoted variable in command (injection risk)",
         r'\$[A-Za-z_][A-Za-z0-9_]*[^"\')\s\n\\]',
         "CWE-78",
         "Unquoted variables allow word-splitting and glob attacks.",
         'Always quote variables: cmd "$var"  (use double quotes).'),

        ("SH002", "HIGH", "eval of external / user data",
         r'\beval\s+',
         "CWE-95",
         "eval executes arbitrary code — never feed user input to it.",
         "Avoid eval; use case/declare for dynamic lookups."),

        ("SH003", "HIGH", "Hardcoded password in script",
         r'(?i)(PASSWORD|PASS|SECRET|TOKEN)\s*=\s*[^\s\'"$]{4,}',
         "CWE-798",
         "Credentials in scripts are readable by any user with file access.",
         'Read from env: PASSWORD="${DB_PASSWORD:?not set}"'),

        ("SH004", "MEDIUM", "Predictable temp file in /tmp (TOCTOU risk)",
         r'/tmp/[A-Za-z0-9_.-]+[^(]',
         "CWE-377",
         "Fixed /tmp filenames allow symlink attacks redirecting writes to arbitrary files.",
         "Use: TMPFILE=$(mktemp /tmp/myapp.XXXXXX); trap 'rm -f $TMPFILE' EXIT"),

        ("SH005", "LOW", "Missing set -e / set -euo pipefail",
         r'^(?!.*set\s+-[eo])[\s\S]{30,}',
         "CWE-391",
         "Without set -e, failed commands are silently ignored — script runs in bad state.",
         "Add at top: set -euo pipefail"),
    ],
}

# Alias extensions
RULES[".jsx"]   = RULES[".js"]
RULES[".ts"]    = RULES[".js"]
RULES[".tsx"]   = RULES[".js"]
RULES[".cpp"]   = RULES[".c"]
RULES[".cc"]    = RULES[".c"]
RULES[".bash"]  = RULES[".sh"]

SUPPORTED_EXT = set(RULES.keys())

# ── Scanner ──────────────────────────────────────────────────────────────────

def scan_file(filepath: Path) -> list:
    ext = filepath.suffix.lower()
    if ext not in RULES:
        return []

    try:
        source = filepath.read_text(encoding="utf-8", errors="replace")
    except Exception as e:
        print(f"{YELLOW}  [!] Could not read {filepath}: {e}{RESET}")
        return []

    findings = []
    lines = source.splitlines()

    for (rid, sev, title, pattern, cwe, desc, fix) in RULES[ext]:
        for lineno, line in enumerate(lines, start=1):
            if re.search(pattern, line, re.IGNORECASE):
                findings.append({
                    "file":    str(filepath),
                    "line":    lineno,
                    "code":    line.strip(),
                    "id":      rid,
                    "sev":     sev,
                    "title":   title,
                    "cwe":     cwe,
                    "desc":    desc,
                    "fix":     fix,
                })
                break   # one hit per rule per file is enough

    return findings


def collect_files(target: str) -> list:
    p = Path(target)
    if p.is_file():
        return [p]
    elif p.is_dir():
        files = []
        for ext in SUPPORTED_EXT:
            files.extend(p.rglob(f"*{ext}"))
        return sorted(set(files))
    else:
        print(f"{RED}Error: '{target}' is not a file or directory.{RESET}")
        sys.exit(1)


# ── Output helpers ───────────────────────────────────────────────────────────

SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

def print_banner():
    print(f"""
{BOLD}{CYAN}╔══════════════════════════════════════════════════╗
║        vulnscan.py — Code Vulnerability Scanner  ║
║        Supports: Python · JS · PHP · Java · C    ║
╚══════════════════════════════════════════════════╝{RESET}
""")

def print_finding(f, idx):
    col = SEV_COLOR.get(f["sev"], RESET)
    print(f"  {BOLD}[{idx}] {col}{f['sev']:<8}{RESET}  {BOLD}{f['id']} — {f['title']}{RESET}")
    print(f"       {DIM}File:{RESET} {f['file']}  {DIM}Line:{RESET} {f['line']}")
    print(f"       {DIM}Code:{RESET} {CYAN}{f['code'][:80]}{RESET}")
    print(f"       {DIM}CWE :{RESET} {f['cwe']}")
    print(f"       {DIM}Why :{RESET} {f['desc']}")
    print(f"       {GREEN}Fix :{RESET} {f['fix']}")
    print()

def print_summary(all_findings, files_scanned, elapsed):
    counts = {}
    for f in all_findings:
        counts[f["sev"]] = counts.get(f["sev"], 0) + 1

    print(f"{BOLD}{'─'*52}{RESET}")
    print(f"{BOLD}  Scan Summary{RESET}")
    print(f"{'─'*52}")
    print(f"  Files scanned : {files_scanned}")
    print(f"  Total findings: {len(all_findings)}")
    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
        n = counts.get(sev, 0)
        if n:
            col = SEV_COLOR[sev]
            print(f"  {col}{sev:<10}{RESET}: {n}")
    print(f"  Time          : {elapsed:.2f}s")
    print(f"{'─'*52}\n")

def save_report(all_findings, target, output_path):
    lines = [
        "vulnscan.py — Vulnerability Report",
        f"Target  : {target}",
        f"Date    : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        f"Findings: {len(all_findings)}",
        "=" * 60,
        "",
    ]
    for i, f in enumerate(all_findings, 1):
        lines += [
            f"[{i}] {f['sev']} — {f['id']} {f['title']}",
            f"    File : {f['file']}",
            f"    Line : {f['line']}",
            f"    Code : {f['code']}",
            f"    CWE  : {f['cwe']}",
            f"    Why  : {f['desc']}",
            f"    Fix  : {f['fix']}",
            "",
        ]
    Path(output_path).write_text("\n".join(lines))
    print(f"{GREEN}  Report saved → {output_path}{RESET}\n")


# ── Main ─────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="vulnscan.py — simple source-code vulnerability scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 vulnscan.py app.py
  python3 vulnscan.py ./myproject/
  python3 vulnscan.py app.py --severity HIGH
  python3 vulnscan.py ./src/ --output report.txt
        """,
    )
    parser.add_argument("target", help="File or directory to scan")
    parser.add_argument(
        "--severity", "-s",
        choices=["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"],
        default=None,
        help="Show only findings at this severity or above",
    )
    parser.add_argument(
        "--output", "-o",
        default=None,
        metavar="FILE",
        help="Save findings to a text report file",
    )
    args = parser.parse_args()

    print_banner()

    import time
    t0 = time.time()

    files = collect_files(args.target)
    if not files:
        print(f"{YELLOW}No supported files found in '{args.target}'.{RESET}")
        print(f"Supported extensions: {', '.join(sorted(SUPPORTED_EXT))}")
        sys.exit(0)

    print(f"{DIM}  Scanning {len(files)} file(s)…{RESET}\n")

    all_findings = []
    for fp in files:
        hits = scan_file(fp)
        all_findings.extend(hits)

    # Sort: severity first, then file, then line
    all_findings.sort(key=lambda f: (SEV_ORDER.get(f["sev"], 9), f["file"], f["line"]))

    # Filter by severity if requested
    SEV_RANK = {s: i for i, s in enumerate(["CRITICAL","HIGH","MEDIUM","LOW","INFO"])}
    if args.severity:
        threshold = SEV_RANK[args.severity]
        all_findings = [f for f in all_findings if SEV_RANK.get(f["sev"], 9) <= threshold]

    elapsed = time.time() - t0

    if not all_findings:
        print(f"{GREEN}  ✓ No vulnerabilities detected.{RESET}\n")
    else:
        for i, f in enumerate(all_findings, 1):
            print_finding(f, i)

    print_summary(all_findings, len(files), elapsed)

    if args.output:
        save_report(all_findings, args.target, args.output)


if __name__ == "__main__":
    main()