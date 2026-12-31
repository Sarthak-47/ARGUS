"""Built-in deterministic code rules — Argus's offline scanner.

Semgrep is the heavyweight engine, but it does not run natively on Windows and is
optional. These regex/line rules give Argus a useful, zero-dependency static scan
on every platform: injection sinks, dangerous calls, weak crypto, and insecure
defaults. Each rule is scoped to relevant languages to cut false positives.

A rule is a dict: id, title, severity, category, langs, pattern, cwe, fix, [require],
[file_require]. ``require`` is an optional second pattern that must also be present
on the line (used to demand a tainted/variable argument rather than a constant).
``file_require`` must appear somewhere in the file (e.g. the library being imported).
"""

from __future__ import annotations

import ast
import os
import re
import warnings
from pathlib import Path

from argus.config.defaults import IGNORE_DIRS, LANGUAGE_BY_EXT
from argus.models import Finding, Severity
from argus.scanner.follow_input import follow
from argus.scanner.rules_server import SERVER_RULES, mybatis_raw, open_actuator

# Variable-ish argument: f-strings, concatenation, template literals, % / .format.
_TAINT = r"""(?:f['"]|['"]\s*\+|\+\s*[A-Za-z_]|`[^`]*\$\{|%\s*[A-Za-z(]|\.format\(|\$\{|\#\{)"""

RULES: list[dict] = [
    # ---------------- Injection ----------------
    {
        "id": "py-sql-fstring", "title": "Possible SQL injection (string-built query)",
        "severity": Severity.HIGH, "category": "injection", "langs": {"Python"},
        "pattern": re.compile(r"(?i)(?:execute|executemany|executescript|raw|cursor\.execute)\s*\(\s*(?:f['\"]|['\"].*['\"]\s*[+%]|.*\.format\()"),
        "cwe": "CWE-89",
        "fix": "Use parameterised queries (e.g. cursor.execute(sql, (params,))) instead of string interpolation.",
    },
    {
        # Catches a SQL string built into a variable first (concat / %-format /
        # f-string) and executed later — the py-sql-fstring rule only sees
        # building done *inside* the execute() call. Requires a real SQL shape
        # (SELECT…FROM, INSERT…INTO, UPDATE…SET, DELETE…FROM) so the English
        # words "select"/"update" in ordinary strings don't trip it.
        "id": "py-sql-build", "title": "Possible SQL injection (string-built query)",
        "severity": Severity.HIGH, "category": "injection", "langs": {"Python"},
        "pattern": re.compile(
            r"(?i)(?:"
            r"\b(?:select\b[^\n;'\"]*\bfrom|insert\b[^\n;'\"]*\binto|update\b[^\n;'\"]*\bset|delete\b[^\n;'\"]*\bfrom)\b[^\n;'\"]*['\"]{1,2}\s*[+%]"
            r"|f['\"][^'\"]*(?:select\b[^'\"]*\bfrom|insert\b[^'\"]*\binto|update\b[^'\"]*\bset|delete\b[^'\"]*\bfrom)\b[^'\"]*\{"
            r")"
        ),
        "cwe": "CWE-89",
        "fix": "Use parameterised queries (e.g. cursor.execute(sql, (params,))) instead of string interpolation.",
    },
    {
        "id": "js-sql-concat", "title": "Possible SQL injection (string-built query)",
        "severity": Severity.HIGH, "category": "injection", "langs": {"JavaScript", "TypeScript"},
        "pattern": re.compile(r"(?i)\.(?:query|execute|raw)\s*\(\s*(?:`[^`]*\$\{|['\"].*['\"]\s*\+)"),
        "cwe": "CWE-89",
        "fix": "Use parameterised queries / prepared statements or an ORM with bound parameters.",
    },
    {
        "id": "py-command-injection", "title": "Possible command injection",
        "severity": Severity.HIGH, "category": "injection", "langs": {"Python"},
        "pattern": re.compile(r"(?i)(?:os\.system|os\.popen|subprocess\.(?:call|run|Popen|check_output))\s*\(.*"),
        "require": re.compile(_TAINT),
        "extra_require_for": "shell=True",
        "cwe": "CWE-78",
        "fix": "Avoid shell=True; pass an argument list and never interpolate user input into a shell string.",
    },
    {
        "id": "py-eval-exec", "title": "Dangerous dynamic execution (eval/exec)",
        "severity": Severity.HIGH, "category": "injection", "langs": {"Python"},
        "pattern": re.compile(r"(?<![\w.])(?:eval|exec)\s*\("),
        "cwe": "CWE-95",
        "fix": "Remove eval/exec; use ast.literal_eval for data or a safe dispatch table.",
    },
    {
        "id": "js-eval", "title": "Dangerous dynamic execution (eval / Function)",
        "severity": Severity.HIGH, "category": "injection", "langs": {"JavaScript", "TypeScript"},
        "pattern": re.compile(r"(?<![\w.])(?:eval\s*\(|new\s+Function\s*\()"),
        "cwe": "CWE-95",
        "fix": "Avoid eval/new Function on dynamic input; use JSON.parse or explicit logic.",
    },
    {
        "id": "js-child-process", "title": "Possible command injection (child_process)",
        "severity": Severity.HIGH, "category": "injection", "langs": {"JavaScript", "TypeScript"},
        # pattern.exec(text) is a regular expression, and a project may have its own exec().
        "file_require": re.compile(r"child_process"),
        "pattern": re.compile(r"(?:(?:child_process|childProcess|\bcp)['\"]?\)?\.|(?<![\w.$]))exec(?:Sync)?\s*\(\s*"
                              r"(?:`[^`]*\$\{|['\"].*['\"]\s*\+|(?!function\b|async\b)[A-Za-z_]\w*)"),
        # A command that is only a variable may well be a fixed one.
        "unsure": re.compile(r"exec(?:Sync)?\s*\(\s*[A-Za-z_]\w*\s*[,)]"),
        "cwe": "CWE-78",
        "fix": "Use execFile/spawn with an argument array instead of exec with an interpolated string.",
    },
    # ---------------- XSS / template ----------------
    {
        "id": "react-dangerous-html", "title": "XSS sink: dangerouslySetInnerHTML",
        "severity": Severity.MEDIUM, "category": "xss", "langs": {"JavaScript", "TypeScript"},
        "pattern": re.compile(r"dangerouslySetInnerHTML"),
        "cwe": "CWE-79",
        "fix": "Sanitise HTML (e.g. DOMPurify) before rendering, or avoid raw HTML injection.",
    },
    {
        "id": "dom-innerhtml", "title": "XSS sink: assignment to innerHTML",
        "severity": Severity.MEDIUM, "category": "xss", "langs": {"JavaScript", "TypeScript"},
        "pattern": re.compile(r"\.innerHTML\s*=\s*(?:`[^`]*\$\{|[A-Za-z_]\w*|['\"].*\+)"),
        "cwe": "CWE-79",
        "fix": "Use textContent or sanitise input before assigning to innerHTML.",
    },
    {
        "id": "vue-vhtml", "title": "XSS sink: v-html",
        "severity": Severity.MEDIUM, "category": "xss", "langs": {"Vue"},
        "pattern": re.compile(r"v-html\s*="),
        "cwe": "CWE-79",
        "fix": "Avoid v-html with untrusted content; sanitise first.",
    },
    {
        "id": "js-document-write", "title": "XSS sink: document.write with dynamic input",
        "severity": Severity.MEDIUM, "category": "xss", "langs": {"JavaScript", "TypeScript"},
        "pattern": re.compile(r"document\.write(?:ln)?\s*\(\s*(?:`[^`]*\$\{|[A-Za-z_]\w*|['\"].*['\"]\s*\+)"),
        "cwe": "CWE-79",
        "fix": "Avoid document.write; build DOM nodes with textContent, or sanitise before injecting HTML.",
    },
    {
        "id": "py-django-mark-safe", "title": "XSS sink: mark_safe on dynamic input",
        "severity": Severity.MEDIUM, "category": "xss", "langs": {"Python"},
        "pattern": re.compile(r"mark_safe\s*\(\s*(?:f['\"]|[A-Za-z_]\w*|['\"].*['\"]\s*[+%]|.*\.format\()"),
        "cwe": "CWE-79",
        "fix": "Don't mark_safe() attacker-influenced strings; escape them, or sanitise HTML first.",
    },
    # ---------------- Open redirect / SSTI ----------------
    {
        "id": "js-open-redirect", "title": "Possible open redirect (user-controlled location)",
        "severity": Severity.MEDIUM, "category": "injection", "langs": {"JavaScript", "TypeScript"},
        "pattern": re.compile(r"(?i)\.redirect\s*\([^)]*\breq\.(?:query|params|body|headers)\b"),
        "cwe": "CWE-601",
        "fix": "Validate redirect targets against an allow-list; never redirect straight to a request-supplied URL.",
    },
    {
        "id": "py-ssti-render-string", "title": "Server-side template injection (render_template_string)",
        "severity": Severity.HIGH, "category": "injection", "langs": {"Python"},
        "pattern": re.compile(r"render_template_string\s*\(\s*(?:f['\"]|[A-Za-z_]\w*|['\"].*['\"]\s*[+%]|.*\.format\()"),
        "cwe": "CWE-94",
        "fix": "Never build a template from user input; render a fixed template and pass data as context variables.",
    },
    # ---------------- Crypto ----------------
    {
        "id": "weak-hash-md5-sha1", "title": "Weak hash algorithm (MD5/SHA1)",
        "severity": Severity.MEDIUM, "category": "crypto", "langs": {"Python", "JavaScript", "TypeScript", "Go", "Java", "PHP", "Ruby"},
        "pattern": re.compile(r"(?i)(?:hashlib\.(?:md5|sha1)|createHash\(\s*['\"](?:md5|sha1)|MessageDigest\.getInstance\(\s*['\"](?:MD5|SHA-1))"),
        "cwe": "CWE-327",
        "fix": "Use SHA-256+ for integrity, and bcrypt/scrypt/argon2 for passwords.",
    },
    {
        "id": "insecure-random", "title": "Insecure randomness for security context",
        "severity": Severity.LOW, "category": "crypto", "langs": {"Python", "JavaScript", "TypeScript"},
        "pattern": re.compile(r"(?i)(?:random\.(?:random|randint|choice)\s*\(|Math\.random\s*\()"),
        "require": re.compile(r"(?i)(?:token|secret|password|otp|nonce|session|key|salt)"),
        "cwe": "CWE-338",
        "fix": "Use secrets (Python) or crypto.randomBytes (Node) for security-sensitive values.",
    },
    {
        "id": "hashlib-new-weak", "title": "Weak hash algorithm (MD5/SHA1 via hashlib.new)",
        "severity": Severity.MEDIUM, "category": "crypto", "langs": {"Python"},
        "pattern": re.compile(r"(?i)hashlib\.new\s*\(\s*['\"](?:md5|sha1)['\"]"),
        "cwe": "CWE-327",
        "fix": "Use SHA-256+ for integrity, and bcrypt/scrypt/argon2 for passwords.",
    },
    {
        "id": "js-deprecated-cipher", "title": "Deprecated/insecure cipher (createCipher)",
        "severity": Severity.MEDIUM, "category": "crypto", "langs": {"JavaScript", "TypeScript"},
        "pattern": re.compile(r"crypto\.createCipher(?!iv)\s*\("),
        "cwe": "CWE-327",
        "fix": "createCipher derives a weak key with no IV — use createCipheriv with a random IV instead.",
    },
    {
        "id": "js-localstorage-secret", "title": "Sensitive value stored in web storage",
        "severity": Severity.LOW, "category": "crypto", "langs": {"JavaScript", "TypeScript"},
        "pattern": re.compile(r"(?i)(?:localStorage|sessionStorage)\.setItem\s*\("),
        "require": re.compile(r"(?i)(?:token|secret|password|jwt|api[_-]?key|session)"),
        "cwe": "CWE-522",
        "fix": "Don't keep tokens/secrets in localStorage (readable by any XSS); use httpOnly cookies.",
    },
    # ---------------- Login tokens ----------------
    {
        "id": "jwt-literal-secret", "skip_tests": True, "title": "Login tokens are signed with a secret written in the code",
        "severity": Severity.HIGH, "category": "secret", "langs": {"JavaScript", "TypeScript", "Python"},
        "pattern": re.compile(
            r"\bjwt\.(?:sign|verify|encode|decode)\s*\(\s*(?:\{[^{}]*\}|[\w.\[\]'\"]+(?:\([^()]*\))?)\s*,\s*(?:key\s*=\s*)?['\"][^'\"]+['\"]"),
        "cwe": "CWE-798",
        "fix": "Read the secret from an environment variable, make it long and random, and replace the old one: "
               "anyone who has seen it can sign in as any user.",
    },
    {
        "id": "secret-fallback", "skip_tests": True, "title": "A built-in secret is used when the real one is missing",
        "severity": Severity.MEDIUM, "category": "secret", "langs": {"JavaScript", "TypeScript", "Python"},
        "pattern": re.compile(
            r"process\.env(?:\.|\[['\"])\w*(?:SECRET|SIGNING_KEY|SECRET_KEY|JWT_KEY)(?:['\"]\])?\s*(?:\|\||\?\?)\s*['\"`][^'\"`]+['\"`]"
            r"|(?:getenv|environ\.get)\(\s*['\"]\w*(?:SECRET|SIGNING_KEY|SECRET_KEY|JWT_KEY)['\"]\s*,\s*['\"][^'\"]+['\"]"),
        "cwe": "CWE-798",
        "fix": "Stop at start-up when the variable isn't set. With a fallback, forgetting it in production means the "
               "app runs with a secret anyone can read in the code.",
    },
    {
        "id": "jwt-not-verified", "skip_tests": True, "title": "Login tokens are accepted without checking their signature",
        "severity": Severity.HIGH, "category": "auth", "langs": {"JavaScript", "TypeScript", "Python"},
        "pattern": re.compile(
            r"(?i)jwt\.decode\([^#]*verify(?:_signature)?['\"]?\s*[:=]\s*False|"
            r"(?:jwt|jose)\w*\..*algorithms?['\"]?\s*[:=]\s*\[?\s*['\"]none['\"]"),
        "cwe": "CWE-347",
        "fix": "Verify the signature and name the one algorithm you use, for example algorithms=[\"HS256\"]. Without "
               "it, anyone can write their own token.",
    },
    # ---------------- Misconfig / insecure defaults ----------------
    {
        "id": "debug-true", "title": "Debug mode enabled",
        "severity": Severity.MEDIUM, "category": "misconfig", "langs": {"Python"},
        "pattern": re.compile(r"(?i)DEBUG\s*=\s*True"),
        "cwe": "CWE-489",
        "fix": "Set DEBUG=False in production; drive it from an environment variable.",
    },
    {
        "id": "cors-wildcard", "title": "Permissive CORS (wildcard origin)",
        "severity": Severity.MEDIUM, "category": "misconfig", "langs": {"Python", "JavaScript", "TypeScript", "Go"},
        "pattern": re.compile(r"(?i)(?:Access-Control-Allow-Origin['\"]?\s*[:,]\s*['\"]\*|origin\s*[:=]\s*['\"]\*['\"]|cors\(\s*\{\s*origin\s*:\s*['\"]?\*)"),
        "cwe": "CWE-942",
        "fix": "Restrict CORS to an explicit allow-list of trusted origins.",
    },
    {
        "id": "verify-disabled", "title": "TLS certificate verification disabled",
        "severity": Severity.HIGH, "category": "misconfig", "langs": {"Python", "JavaScript", "TypeScript"},
        "pattern": re.compile(r"(?i)(?:(?<!\w)verify\s*=\s*False|rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0)"),
        "unless": re.compile(r"\bdecode\s*\("),  # jwt.decode(…, verify=False) is about the token
        "cwe": "CWE-295",
        "fix": "Never disable certificate verification; fix the underlying trust-store issue instead.",
    },
    {
        "id": "go-insecure-skip-verify", "title": "TLS certificate verification disabled",
        "severity": Severity.HIGH, "category": "misconfig", "langs": {"Go"},
        "pattern": re.compile(r"InsecureSkipVerify\s*:\s*true"),
        "cwe": "CWE-295",
        "fix": "Remove InsecureSkipVerify: true; configure a proper trust store instead.",
    },
    {
        "id": "go-shell-command", "title": "Possible command injection (shell via exec.Command)",
        "severity": Severity.HIGH, "category": "injection", "langs": {"Go"},
        "pattern": re.compile(r"exec\.Command\s*\(\s*['\"](?:/bin/)?(?:sh|bash|zsh|cmd|powershell)['\"]\s*,\s*['\"]-c"),
        "cwe": "CWE-78",
        "fix": "Pass the program and its args directly to exec.Command; don't route user input through a shell -c.",
    },
    {
        "id": "flask-host-all", "title": "Service bound to all interfaces with debug",
        "severity": Severity.LOW, "category": "misconfig", "langs": {"Python"},
        "pattern": re.compile(r"(?i)\.run\(.*host\s*=\s*['\"]0\.0\.0\.0['\"].*debug\s*=\s*True"),
        "cwe": "CWE-489",
        "fix": "Do not expose a debug server on 0.0.0.0; disable debug in production.",
    },
    # ---------------- Deserialisation / SSRF-ish ----------------
    {
        "id": "py-yaml-load", "title": "Unsafe YAML deserialisation (yaml.load)",
        "severity": Severity.HIGH, "category": "deserialization", "langs": {"Python"},
        "pattern": re.compile(r"yaml\.load\s*\((?!.*Loader\s*=\s*yaml\.SafeLoader)"),
        "cwe": "CWE-502",
        "fix": "Use yaml.safe_load() instead of yaml.load().",
    },
    {
        "id": "py-pickle-loads", "title": "Unsafe deserialisation (pickle)",
        "severity": Severity.MEDIUM, "category": "deserialization", "langs": {"Python"},
        "pattern": re.compile(r"pickle\.loads?\s*\("),
        "cwe": "CWE-502",
        "fix": "Never unpickle untrusted data; use JSON or a signed, safe format.",
    },
    # ---------------- Unsafe model loading (pickle family) ----------------
    # Model files are pickles: loading one runs whatever code it carries.
    {
        "id": "py-torch-load-unsafe", "title": "Unsafe model loading (torch.load without weights_only=True)",
        "severity": Severity.HIGH, "category": "deserialization", "langs": {"Python"},
        "pattern": re.compile(r"\btorch\.load\s*\((?!.*weights_only\s*=\s*True)"),
        "cwe": "CWE-502",
        "fix": "Pass weights_only=True (torch >= 2.6: earlier versions are bypassable, CVE-2025-32434), "
               "or load safetensors files instead of pickled checkpoints.",
    },
    {
        "id": "py-pickle-family-load", "title": "Unsafe deserialisation (pickle-based loader)",
        "severity": Severity.MEDIUM, "category": "deserialization", "langs": {"Python"},
        "pattern": re.compile(r"\b(?:joblib|dill|cloudpickle)\.loads?\s*\(|\b(?:pd|pandas)\.read_pickle\s*\("),
        "cwe": "CWE-502",
        "fix": "Only load files you produced and stored safely; for untrusted input use JSON, "
               "safetensors or skops instead of a pickle-based format.",
    },
    {
        "id": "py-numpy-allow-pickle", "title": "Unsafe deserialisation (numpy.load with allow_pickle=True)",
        "severity": Severity.MEDIUM, "category": "deserialization", "langs": {"Python"},
        "pattern": re.compile(r"\b(?:np|numpy)\.load\s*\(.*allow_pickle\s*=\s*True"),
        "cwe": "CWE-502",
        "fix": "Leave allow_pickle at its default (False) for any file that isn't fully trusted.",
    },
    {
        "id": "py-keras-unsafe-load", "title": "Unsafe model loading (Keras safe_mode=False)",
        "severity": Severity.HIGH, "category": "deserialization", "langs": {"Python"},
        "pattern": re.compile(r"\bload_model\s*\(.*safe_mode\s*=\s*False"),
        "cwe": "CWE-502",
        "fix": "Keep safe_mode=True; it blocks the Lambda-layer code execution a crafted model can carry.",
    },
    {
        "id": "py-trust-remote-code", "title": "Model hub code execution (trust_remote_code=True)",
        "severity": Severity.MEDIUM, "category": "supply-chain", "langs": {"Python"},
        "pattern": re.compile(r"\btrust_remote_code\s*=\s*True"),
        "cwe": "CWE-94",
        "fix": "Avoid trust_remote_code; if a model needs it, pin revision= to a reviewed commit hash "
               "so the code it runs can't change under you.",
    },
    # ---------------- ORM / query-builder raw SQL ----------------
    # The generic SQL rules only see execute()/query()/raw() built inline;
    # these are the framework escape hatches that take raw SQL.
    {
        "id": "py-django-extra-rawsql", "title": "Possible SQL injection (Django extra()/RawSQL with built string)",
        "severity": Severity.HIGH, "category": "injection", "langs": {"Python"},
        "pattern": re.compile(r"(?:\.extra\s*\(|\bRawSQL\s*\()"),
        # A string formatted in place: f"..{x}", "..." % x, "..." + x, .format().
        # Not _TAINT, which also reads the %s placeholder of the safe form.
        "require": re.compile(r"""f['"][^'"]*\{|['"]\s*%\s*[A-Za-z_(]|['"]\s*\+\s*[A-Za-z_]|\.format\("""),
        "cwe": "CWE-89",
        "fix": "Pass values through params= (RawSQL(sql, params), extra(where=[...], params=[...])), "
               "never by formatting them into the SQL string.",
    },
    {
        "id": "py-sqlalchemy-text-built", "skip_tests": True, "title": "Possible SQL injection (SQLAlchemy text() with built string)",
        "severity": Severity.HIGH, "category": "injection", "langs": {"Python"},
        "pattern": re.compile(r"\btext\s*\(\s*(?:f['\"]|['\"].*['\"]\s*[+%]|.*\.format\()"),
        "file_require": re.compile(r"\bsqlalchemy\b"),
        "cwe": "CWE-89",
        "fix": "Use bound parameters: text(\"... WHERE id = :id\") with .bindparams(id=...) or execute(stmt, {...}).",
    },
    {
        "id": "js-prisma-raw-unsafe", "title": "Possible SQL injection (Prisma $queryRawUnsafe/$executeRawUnsafe)",
        "severity": Severity.HIGH, "category": "injection", "langs": {"JavaScript", "TypeScript"},
        "pattern": re.compile(r"\$(?:queryRawUnsafe|executeRawUnsafe)\s*\(\s*(?:`[^`]*\$\{|[A-Za-z_]|['\"].*['\"]\s*\+)"),
        "cwe": "CWE-89",
        "fix": "Use the tagged-template $queryRaw`...${value}` (parameterised) or Prisma.sql, not the *Unsafe variants.",
    },
    {
        "id": "js-knex-raw-builder", "title": "Possible SQL injection (query-builder *Raw with built string)",
        "severity": Severity.HIGH, "category": "injection", "langs": {"JavaScript", "TypeScript"},
        "pattern": re.compile(r"\.(?:whereRaw|orWhereRaw|orderByRaw|havingRaw|joinRaw|groupByRaw|selectRaw)\s*\(\s*(?:`[^`]*\$\{|['\"].*['\"]\s*\+)"),
        "cwe": "CWE-89",
        "fix": "Pass values as bindings: whereRaw('id = ?', [id]).",
    },
    {
        "id": "rb-activerecord-interpolation", "title": "Possible SQL injection (ActiveRecord string interpolation)",
        "severity": Severity.HIGH, "category": "injection", "langs": {"Ruby"},
        "pattern": re.compile(r"\.(?:where|order|having|group|joins|from|lock|find_by_sql|select|pluck|exists\?)\s*\(?\s*\"[^\"]*#\{"),
        "unless": re.compile(r"\"[^\"]*#\{[^\"]*\"\s*:"),  # where("#{kind}_id": 1) names a column
        "skip_files": re.compile(r"(?:^|/)db/migrate/"),
        # follow_input says so for sure when the value comes from a visitor.
        "unsure": re.compile(""),
        "cwe": "CWE-89",
        "fix": "Use placeholders: where(\"name = ?\", name) or where(name: name).",
    },
    {
        "id": "php-raw-query-interpolation", "title": "Possible SQL injection (Laravel raw query with variable)",
        "severity": Severity.HIGH, "category": "injection", "langs": {"PHP"},
        "pattern": re.compile(r"(?:DB::(?:raw|select|statement|unprepared|insert|update|delete)|->(?:whereRaw|orWhereRaw|orderByRaw|havingRaw|selectRaw))\s*\(\s*(?:\"[^\"]*\$|['\"][^'\"]*['\"]\s*\.\s*\$)"),
        "skip_files": re.compile(r"(?:^|/)database/migrations/"),
        "unsure": re.compile(""),
        "cwe": "CWE-89",
        "fix": "Pass values as bindings: DB::select('... where id = ?', [$id]) or whereRaw('id = ?', [$id]).",
    },
    {
        "id": "go-sql-sprintf", "title": "Possible SQL injection (Go query built with Sprintf/concatenation)",
        "severity": Severity.HIGH, "category": "injection", "langs": {"Go"},
        "pattern": re.compile(r"\.(?:Query|QueryRow|QueryContext|QueryRowContext|Exec|ExecContext|Raw|Where|Order|Having|Joins)\s*\(\s*(?:ctx\s*,\s*)?(?:fmt\.Sprintf\s*\(|\"[^\"]*\"\s*\+)"),
        "cwe": "CWE-89",
        "fix": "Use placeholders (db.Query(\"... WHERE id = $1\", id); GORM: db.Where(\"id = ?\", id)).",
    },
    {
        "id": "py-xxe-parse", "title": "Possible XXE (untrusted XML parsing)",
        "severity": Severity.LOW, "category": "deserialization", "langs": {"Python"},
        "pattern": re.compile(r"(?i)(?:etree\.(?:parse|fromstring)|xml\.dom\.minidom\.parse|parseString)\s*\("),
        "cwe": "CWE-611",
        "fix": "Parse untrusted XML with defusedxml, which disables external entity/DTD resolution (XXE).",
    },
    # ---------------- Web app holes ----------------
    {
        "id": "nosql-where", "title": "Possible NoSQL injection (a value inside $where)",
        "severity": Severity.HIGH, "category": "injection", "langs": {"JavaScript", "TypeScript", "Python"},
        "pattern": re.compile(r"\$where['\"]?\s*:\s*(?:`[^`]*\$\{|f['\"]|['\"].*['\"]\s*[+%])"),
        "cwe": "CWE-943",
        "fix": "MongoDB runs $where as JavaScript. Use normal operators instead, for example "
               "{ userId: id, stocks: { $gt: Number(threshold) } }.",
    },
    {
        "id": "js-unserialize", "title": "Unsafe deserialisation (node-serialize)",
        "severity": Severity.CRITICAL, "category": "deserialization", "langs": {"JavaScript", "TypeScript"},
        "pattern": re.compile(r"\bunserialize\s*\("), "file_require": re.compile(r"['\"](?:node-serialize|serialize-to-js)['\"]"),
        "cwe": "CWE-502",
        "fix": "This library runs functions it finds in the data. Read the data with JSON.parse and check its shape.",
    },
    {
        "id": "js-xxe", "title": "XML parser reads external entities (XXE)",
        "severity": Severity.HIGH, "category": "deserialization", "langs": {"JavaScript", "TypeScript"},
        "pattern": re.compile(r"\bnoent\s*:\s*true"),
        "cwe": "CWE-611",
        "fix": "Remove noent: true. With it, an uploaded XML file can read files from your server.",
    },
    {
        "id": "app-secret-literal", "skip_tests": True, "title": "The app's signing secret is written in the code",
        "severity": Severity.HIGH, "category": "secret", "langs": {"Python"},
        "pattern": re.compile(r"(?:\bSECRET_KEY\b['\"]?\]?|\.secret_key)\s*=\s*['\"][^'\"]+['\"]"),
        "cwe": "CWE-798",
        "fix": "Read it from an environment variable, make it long and random, and replace the old one: with it, "
               "anyone can sign their own login cookie or token.",
    },
    {
        "id": "template-no-escape", "title": "Templates don't escape what they show",
        "severity": Severity.MEDIUM, "category": "xss", "langs": {"JavaScript", "TypeScript", "Python"},
        "pattern": re.compile(r"\bautoescape['\"]?\s*[:=]\s*(?:false|False)\b"),
        "cwe": "CWE-79",
        "fix": "Turn autoescape on, and mark the few values that really hold HTML as safe one by one.",
    },
    {
        "id": "ejs-raw-output", "once": True, "title": "Page shows a value without escaping it (<%-)",
        "severity": Severity.MEDIUM, "category": "xss", "langs": {"HTML"},
        "pattern": re.compile(r"<%-\s*(?!include\b|partial\b|body\b|layout|contentFor|block\b|script|style|css|js\b)"
                              r"[A-Za-z_$][\w$]*(?:\.[\w$]+|\[[^\]]*\])+\s*-?%>"),
        "cwe": "CWE-79",
        "fix": "Use <%= value %>, which escapes it. Keep <%- for HTML you made yourself.",
    },
    {
        "id": "page-innerhtml", "once": True, "title": "XSS sink: assignment to innerHTML",
        "severity": Severity.MEDIUM, "category": "xss", "langs": {"HTML"},
        "pattern": re.compile(r"\.innerHTML\s*\+?=\s*(?:`[^`]*\$\{|[A-Za-z_]\w*(?:\.|\[)|['\"].*['\"]\s*\+\s*[A-Za-z_])"),
        "cwe": "CWE-79",
        "fix": "Use textContent, which shows the value as text instead of reading it as HTML.",
    },
    {
        "id": "slow-regex", "title": "Regular expression that one long input can freeze (ReDoS)",
        "severity": Severity.MEDIUM, "category": "dos", "langs": {"JavaScript", "TypeScript", "Python"},
        # One repeated character class, repeated again: ([0-9]+)+
        "pattern": re.compile(r"\((?:\?:)?(?:\[[^\]\n]+\]|\\[wds]|\.)[+*]\)[+*]"),
        "require": re.compile(r"/.*/|\bre\.|RegExp|regex", re.I),
        "cwe": "CWE-1333",
        "fix": "Drop the outer repeat: ([0-9]+) matches the same text as ([0-9]+)+ without the endless retries.",
    },
]

RULES += SERVER_RULES

_TEXT_EXT = set(LANGUAGE_BY_EXT)
MAX_FILE_BYTES = 1_500_000
# Strip line/block comments cheaply to reduce false positives on commented code.
_COMMENT_PREFIX = ("#", "//", "*", "/*", "<!--")


def _lang_for(path: Path) -> str | None:
    return LANGUAGE_BY_EXT.get(path.suffix.lower())


def scan_rules(root: Path) -> list[Finding]:
    """Apply all built-in rules across the tree."""
    findings: list[Finding] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in IGNORE_DIRS]
        for fn in filenames:
            ext = Path(fn).suffix.lower()
            config = ext == ".xml" or bool(_SPRING_SETTINGS.match(fn))
            if ext not in _TEXT_EXT and not config:
                continue
            full = Path(dirpath) / fn
            lang = _lang_for(full)
            if not lang and not config:
                continue
            try:
                if full.stat().st_size > MAX_FILE_BYTES:
                    continue
                text = full.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            rel = str(full.relative_to(root)).replace("\\", "/")
            findings.extend(_scan_java_settings(rel, text) if config else _scan_file(rel, lang, text))
    return findings


_SPRING_SETTINGS = re.compile(r"(?i)application(?:-(?!test|dev|local)\w+)?\.(?:properties|ya?ml)$")


def _scan_java_settings(rel: str, text: str) -> list[Finding]:
    """The files beside the Java code that hold SQL (MyBatis) or settings (Spring)."""
    if _TEST_FILE.search(rel):
        return []
    if not rel.lower().endswith(".xml"):
        line = open_actuator(text)
        return [Finding(
            title="Every Spring management page is on the web", severity=Severity.MEDIUM, category="misconfig",
            detector="rule:spring-actuator-open", file=rel, line=line, evidence=text.splitlines()[line - 1].strip()[:200],
            description="Spring's actuator pages can show settings, memory and logs, and all of them are switched on here.",
            fix="List only the ones you need, usually health and info, and put a login in front of the rest.",
            cwe="CWE-200", confidence="medium")] if line else []
    rule = next(r for r in RULES if r["id"] == "java-mybatis-raw")
    return [Finding(
        title=rule["title"], severity=rule["severity"], category=rule["category"], detector="rule:java-mybatis-raw",
        file=rel, line=line, evidence=source[:200], fix=rule["fix"], cwe=rule["cwe"],
        description="A value is put straight into this SQL. If it can come from a visitor, they can change what the query does.",
        confidence="medium" if sure else "low") for line, source, sure in mybatis_raw(text)]


_TEST_FILE = re.compile(
    r"(?i)(?:^|/)(?:tests?|__tests__|e2e|spec|fixtures)/|\.(?:test|spec)\.\w+$|(?:^|/)test_|_test\.py$|conftest")
_SQL_SHAPE = re.compile(
    r"(?is)^\s*(?:with\b.*?\)\s*)?(?:select\b.+\bfrom\s+(?!(?:the|your|our|an?|this|these)\b)|insert\s+into|update\s+\S+\s+set|delete\s+from\b)")
# A template tag (sql`…`, $queryRaw`…`) turns the values into parameters.
_JS_TEMPLATE = re.compile(r"(?<![\w$)\]>])\s*`((?:\\.|[^`\\])*)`")
# "SELECT … WHERE login='" + login
_JS_JOINED = re.compile(r"(?:\"((?:\\.|[^\"\\\n])*)\"|'((?:\\.|[^'\\\n])*)')\s*\+\s*([\w$][\w$.\[\]()]*)")
# Pieces of the statement itself: table names, placeholder lists, prepared clauses.
_SQL_PIECE = re.compile(
    r"^\s*(?:[A-Z][A-Z0-9_.]*|(?i:.*(?:placeholders?|columns?|cols|fields?|table|schema|where|clauses?|conditions?|"
    r"filters?|order|sort|direction|limit|offset|joins?|sets?|updates?|values?|index|idx|\bi\b|escape|quote|"
    r"parse(?:int|float)|number|\.length|\.join).*))\s*$")


def _sql_over_lines(lang: str, text: str) -> list[tuple[int, str]]:
    """SQL with values put straight into it that the line-by-line rules can't
    see: strings that span lines, or that hold quotes of their own."""
    hits: list[tuple[int, str]] = []
    if lang in ("JavaScript", "TypeScript"):
        for m in _JS_TEMPLATE.finditer(text):
            body = m.group(1)
            values = re.findall(r"\$\{([^{}]*)\}", body)
            if _SQL_SHAPE.match(body) and any(not re.fullmatch(_SQL_PIECE, v) for v in values):
                hits.append((text.count("\n", 0, m.start(1)) + 1, body))
        for m in _JS_JOINED.finditer(text):
            body, value = m.group(1) or m.group(2) or "", m.group(3)
            if _SQL_SHAPE.match(body) and not re.fullmatch(_SQL_PIECE, value):
                hits.append((text.count("\n", 0, m.start()) + 1, body))
    elif lang == "Python" and re.search(r"\b[fF]r?[\"']", text):
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                tree = ast.parse(text)
        except (SyntaxError, ValueError, RecursionError):
            return []
        for node in ast.walk(tree):
            if not isinstance(node, ast.JoinedStr):
                continue
            body = "".join(str(v.value) if isinstance(v, ast.Constant) else "{x}" for v in node.values)
            values = [ast.unparse(v.value) for v in node.values if isinstance(v, ast.FormattedValue)]
            if _SQL_SHAPE.match(body) and any(not re.fullmatch(_SQL_PIECE, v) for v in values):
                hits.append((node.lineno, body))
    return hits


# A value taken from the request, then used as the address of a request the server makes.
_FROM_REQUEST = re.compile(
    r"(?:const|let|var)\s+(?P<one>\w+)\s*=\s*(?:`\$\{\s*)?req\.(?:query|body|params)\b"
    r"|(?:const|let|var)\s*\{(?P<many>[^}=]*)\}\s*=\s*(?:await\s+)?req(?:uest)?\.(?:query|body|params|json\(\))"
    r"|^\s*(?P<py>\w+)\s*=\s*(?:flask\.)?request\.(?:args|form|values|json|get_json\(\))", re.M)
_FETCH = (r"(?:\bfetch|\baxios(?:\.\w+)?|\bneedle(?:\.\w+)?|\bgot(?:\.\w+)?|\bsuperagent\.\w+|\brequest(?:\.(?:get|post))?"
          r"|\bhttps?\.(?:get|request)|\brequests\.(?:get|post|put|head|request)|\bhttpx\.(?:get|post|stream)|\burlopen)")
_FETCH_DIRECT = re.compile(
    _FETCH + r"\(\s*(?:['\"](?:get|post)['\"]\s*,\s*)?(?:`\$\{\s*)?(?:req\.(?:query|body|params)\b|request\.(?:args|form|values|json)\b)", re.I)
_CHECKED = re.compile(r"(?i)allow|white_?list|\bvalid|\bis_?safe|hostname|\.host\b|startswith|netloc|includes\(|safe_?url")


def _fetches_what_visitor_says(text: str) -> list[int]:
    """Lines where the server requests an address the visitor picked, unchecked."""
    hits = {text.count("\n", 0, m.start()) + 1 for m in _FETCH_DIRECT.finditer(text)}
    for m in _FROM_REQUEST.finditer(text):
        names = [m["one"] or m["py"]] if m["one"] or m["py"] else [n.split(":")[-1].strip() for n in m["many"].split(",")]
        near = "\n".join(text[m.end():m.end() + 2500].split("\n")[:25])
        for name in names:
            if not re.fullmatch(r"\w+", name or ""):
                continue
            use = re.search(_FETCH + r"\(\s*(?:url\s*=\s*)?(?:`\$\{\s*)?" + re.escape(name) + r"\b(?!\s*:)", near)
            if use and not _CHECKED.search(near[:use.start()]):
                hits.add(text.count("\n", 0, m.end() + use.start()) + 1)
    return sorted(hits)


_SESSION_SECRET = re.compile(
    r"\b(?:session|cookieSession|expressSession)\s*\(\s*\{(?:[^{}]|\{[^{}]*\}){0,600}?\bsecret\s*:\s*\[?\s*(['\"])[^'\"\n]+\1")


def _over_the_file(lang: str, text: str) -> list[tuple[int, dict]]:
    """What one line on its own doesn't show."""
    hits: list[tuple[int, dict]] = []
    if lang in ("JavaScript", "TypeScript", "Python"):
        hits += [(n, {
            "title": "The server requests an address the visitor picks (SSRF)", "detector": "rule:request-to-visitor-url",
            "severity": Severity.HIGH, "category": "ssrf", "cwe": "CWE-918",
            "fix": "Keep a list of the hosts you need and refuse the rest. Otherwise a visitor can make your server "
                   "read addresses only it can reach, like internal services or cloud credentials.",
        }) for n in _fetches_what_visitor_says(text)]
    if lang in ("JavaScript", "TypeScript"):
        hits += [(text.count("\n", 0, m.start(1)) + 1, {
            "title": "The app's signing secret is written in the code", "detector": "rule:session-secret-literal",
            "severity": Severity.HIGH, "category": "secret", "cwe": "CWE-798", "secret": True,
            "fix": "Read it from an environment variable, make it long and random, and replace the old one: with it, "
                   "anyone can sign their own session cookie.",
        }) for m in _SESSION_SECRET.finditer(text)]
    return hits


def _scan_file(rel: str, lang: str, text: str) -> list[Finding]:
    out: list[Finding] = []
    # file_require: a rule that only makes sense in files using a given library
    # (SQLAlchemy's text() is a common name otherwise).
    is_test = bool(_TEST_FILE.search(rel))  # made-up secrets belong there
    applicable = [r for r in RULES if lang in r["langs"] and not (is_test and r.get("skip_tests"))
                  and ("file_require" not in r or r["file_require"].search(text))
                  and ("files" not in r or r["files"].search(rel)) and not ("skip_files" in r and r["skip_files"].search(rel))]
    if not applicable:
        return out
    told: set[str] = set()  # "once" rules that already spoke for this file
    said: set[tuple[int, str]] = set()  # two rules can see the same hole on one line
    for idx, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith(_COMMENT_PREFIX):
            continue
        if len(line) > 4000:
            continue
        for rule in applicable:
            if rule["id"] in told or not rule["pattern"].search(line):
                continue
            if "unless" in rule and rule["unless"].search(line):
                continue
            if "require" in rule and not rule["require"].search(line):
                continue
            extra = rule.get("extra_require_for")
            if extra and extra not in line and not rule.get("require", re.compile("")).search(line):
                continue
            if (idx, rule["title"]) in said:
                continue
            said.add((idx, rule["title"]))
            if rule.get("once"):
                told.add(rule["id"])
            out.append(Finding(
                title=rule["title"],
                severity=rule["severity"],
                category=rule["category"],
                detector=f"rule:{rule['id']}",
                file=rel,
                line=idx,
                evidence=re.sub(r"(['\"])[^'\"]+\1", r"\1••••••\1", line)[:200] if rule.get("hide") else line[:200],
                description=rule["title"] + ".",
                fix=rule["fix"],
                cwe=rule.get("cwe"),
                confidence="low" if "unsure" in rule and rule["unsure"].search(line) else "medium",
            ))
    for f in [] if is_test else follow(rel, lang, text):
        # Following the value says more than the line did, unless it lost track of it.
        same = [o for o in out if o.line == f.line and o.cwe == f.cwe]
        if same and f.confidence == "low":
            continue
        out = [o for o in out if o not in same] + [f]
    for line_no, about in _over_the_file(lang, text):
        if is_test:
            break
        source = text.splitlines()[line_no - 1].strip()
        about = dict(about)
        if about.pop("secret", False):  # say where it is, not what it is
            source = re.sub(r"(['\"])[^'\"]+\1", r"\1••••••\1", source)
        out.append(Finding(**about, file=rel, line=line_no, evidence=source[:200], confidence="medium",
                           description=f"{about['title']}."))
    seen = {f.line for f in out if f.cwe == "CWE-89"}
    for line_no, sql in _sql_over_lines(lang, text):
        if line_no not in seen:
            seen.add(line_no)
            out.append(Finding(
                title="Possible SQL injection (string-built query)", severity=Severity.HIGH, category="injection",
                detector="rule:sql-over-lines", file=rel, line=line_no, evidence=" ".join(sql.split())[:200],
                description="A value is put straight into this SQL. If it can come from a visitor, they can change "
                            "what the query does.",
                fix="Leave a placeholder in the SQL and pass the value separately, for example "
                    "query(\"… WHERE id = $1\", [id]).",
                cwe="CWE-89", confidence="medium"))
    return out
