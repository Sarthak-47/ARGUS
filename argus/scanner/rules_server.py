"""Line rules for PHP, Java and Ruby projects: settings, crypto and templates.

Where a visitor's value ends up is ``follow_input``'s job. These are the things
one line does show: a check that is switched off, a weak algorithm, a template
that doesn't escape. Same shape as the rules in ``rules_builtin``.
``files`` is a pattern the file's path has to match, ``skip_files`` one it must not.
"""

from __future__ import annotations

import re

from argus.models import Severity

_ALWAYS = re.compile("")  # "unsure" on every match: something to look at, not a known hole
_SECRETISH = r"(?i)pass(?!ed|es|ing|age|ive|enger|port_?type)|pwd|token|secret|otp|nonce|session_?id|\bsalt|api_?key|reset"

SERVER_RULES: list[dict] = [
    # ---------------- Certificates ----------------
    {
        "id": "server-tls-off", "skip_tests": True, "title": "TLS certificate verification disabled",
        "severity": Severity.HIGH, "category": "misconfig", "langs": {"PHP", "Java", "Ruby"},
        "pattern": re.compile(
            r"CURLOPT_SSL_VERIFY(?:PEER|HOST)['\"]?\s*(?:,|=>)\s*(?:false|0)\b|['\"]verify(?:_peer(?:_name)?)?['\"]\s*=>\s*false"
            r"|(?:->|::)withoutVerifying\(|\bVERIFY_NONE\b|\bverify(?:_ssl)?:\s*(?:false|OpenSSL::SSL::VERIFY_NONE)"
            r"|ALLOW_ALL_HOSTNAME_VERIFIER|NoopHostnameVerifier|AllowAllHostnameVerifier|TrustAllStrategy|TrustSelfSignedStrategy"
            r"|InsecureTrustManagerFactory|[hH]ostnameVerifier\(\s*\(\s*\w+\s*,\s*\w+\s*\)\s*->\s*true"
            r"|void\s+checkServerTrusted\s*\([^)]*\)[^{]*\{\s*\}", re.I),
        "cwe": "CWE-295",
        "fix": "Leave certificate checks on. If a server uses its own certificate, add that certificate to the ones you trust.",
    },
    # ---------------- Crypto ----------------
    {
        "id": "server-password-hash", "skip_tests": True, "title": "A password or secret is protected with MD5 or SHA-1",
        "severity": Severity.HIGH, "category": "crypto", "langs": {"PHP", "Java", "Ruby"},
        "pattern": re.compile(
            r"(?:(?<![\w>:$])(?:md5|sha1)\s*\(|Digest::(?:MD5|SHA1)\.\w+|DigestUtils\.(?:md5|sha1)\w*\(|Hashing\.(?:md5|sha1)\()"
            r"[^;]*(?:pass(?:word|wd)?(?![a-z])|\bpwd|passphrase)", re.I),
        "unless": re.compile(r"hash_equals|gravatar", re.I),
        "cwe": "CWE-327",
        "fix": "Use a password hash made for the job: password_hash in PHP, bcrypt or Argon2 in Java and Ruby. "
               "MD5 and SHA-1 are so fast that a stolen list is guessed in hours.",
    },
    {
        "id": "server-weak-cipher", "skip_tests": True, "title": "Weak or outdated encryption",
        "severity": Severity.MEDIUM, "category": "crypto", "langs": {"PHP", "Java", "Ruby"},
        "pattern": re.compile(
            r"Cipher\.getInstance\(\s*\"(?:(?:DES|DESede|RC4|RC2|ARCFOUR|Blowfish)(?:/[^\"]*)?|AES(?:/ECB[^\"]*)?)\""
            r"|openssl_encrypt\([^;]*['\"](?:des|rc4|bf|aes-\d+-ecb)|\bmcrypt_encrypt\s*\(|OpenSSL::Cipher\S*\(?\s*['\"](?:des|rc4|aes-\d+-ecb)",
            re.I),
        "cwe": "CWE-327",
        "fix": "Use AES in GCM mode with a new random value (IV) for every message.",
    },
    {
        "id": "server-random", "skip_tests": True, "title": "Insecure randomness for security context",
        "severity": Severity.MEDIUM, "category": "crypto", "langs": {"PHP", "Java", "Ruby"},
        "pattern": re.compile(r"(?<![\w>:$.])(?:mt_rand|rand|uniqid|lcg_value|str_shuffle)\s*\(|\bnew\s+Random\s*\(|\bMath\.random\s*\(|"
                              r"\bRandom\.rand\b|(?<!Secure)RandomStringUtils\.random\w*\("),
        "require": re.compile(_SECRETISH),
        "cwe": "CWE-338",
        "fix": "Use random_bytes or random_int in PHP, SecureRandom in Java and Ruby. The others can be predicted.",
    },
    # ---------------- Unpacking objects ----------------
    {
        "id": "java-open-typing", "title": "JSON decides which Java class to create",
        "severity": Severity.HIGH, "category": "deserialization", "langs": {"Java"},
        "pattern": re.compile(r"\.enableDefaultTyping\s*\(|\.activateDefaultTyping\s*\((?=[^;]*LaissezFaire)|setAutoTypeSupport\s*\(\s*true|"
                              r"Feature\.SupportAutoType|@JsonTypeInfo\s*\([^)]*Id\.(?:CLASS|MINIMAL_CLASS)"),
        "unless": re.compile(r"SecurityJackson\dModules"),
        "skip_files": re.compile(r"Mix[iI]n\w*\.java$"),  # how Spring Security stores its own sessions
        "cwe": "CWE-502",
        "fix": "Turn this off and read into classes you name yourself. Otherwise whoever sends the JSON can create "
               "objects that run code.",
    },
    # ---------------- SQL in MyBatis ----------------
    {
        "id": "java-mybatis-raw", "title": "Possible SQL injection (MyBatis ${} puts the value straight in)",
        "severity": Severity.HIGH, "category": "injection", "langs": {"Java"},
        "pattern": re.compile(r"@(?:Select|Update|Insert|Delete)\s*\(.*\$\{(?!ew\.)"),
        "unsure": re.compile(r"(?i)(?:order\s+by|from|join|into|update)\s+\$\{[^}]*\}(?!.*\$\{)"),
        "cwe": "CWE-89",
        "fix": "Write #{name} instead of ${name}: MyBatis then passes the value separately. For a column to sort by, "
               "pick it from a fixed list first.",
    },
    # ---------------- Templates ----------------
    {
        "id": "jsp-param-raw", "title": "Page shows a visitor's value without escaping it",
        "severity": Severity.HIGH, "category": "xss", "langs": {"Java"}, "files": re.compile(r"\.jspx?$"),
        "pattern": re.compile(r"\$\{\s*(?:param(?:Values)?|header|cookie)[.\[]"),
        "unless": re.compile(r"<c:(?:out|if|when|set|url|param)|fn:escapeXml|test="),
        "cwe": "CWE-79",
        "fix": "Use <c:out value=\"${param.name}\"/> or fn:escapeXml, which escape the value.",
    },
    {
        "id": "server-raw-output", "once": True, "title": "Page shows a value without escaping it",
        "severity": Severity.MEDIUM, "category": "xss", "langs": {"PHP", "Ruby", "HTML"},
        "files": re.compile(r"\.(?:blade\.php|erb|html?)$"),
        "pattern": re.compile(
            r"\{!!\s*\$\w+(?:->\w+|\[[^\]]*\])+\s*!!\}|<%==\s*@?\w+(?:\.\w+)+\s*-?%>|<%=\s*raw[ (]+@?\w+(?:\.\w+)+\s*\)?\s*-?%>"
            r"|<%=\s*@?\w+(?:\.\w+)*\.html_safe\s*-?%>|\bth:utext\s*=\s*\"\$\{\w+(?:\.\w+)*\}\""),
        "unsure": _ALWAYS,
        "cwe": "CWE-79",
        "fix": "Show it the normal way ({{ }} in Blade, <%= %> in Rails, th:text in Thymeleaf), which escapes it. Keep "
               "this form for HTML you made or cleaned yourself.",
    },
    # ---------------- Settings ----------------
    {
        "id": "server-csrf-off", "once": True, "skip_tests": True, "title": "Protection against forged requests (CSRF) is turned off",
        "severity": Severity.MEDIUM, "category": "csrf", "langs": {"Java", "Ruby"},
        "pattern": re.compile(r"\bcsrf\(\)\s*\.disable\(|\bcsrf\(\s*(?:\w+\s*->\s*\w+\.disable\(\)|\w+::disable)|"
                              r"\bskip_(?:before_action\s*\(?\s*:verify_authenticity_token|forgery_protection)\b"),
        "unsure": _ALWAYS,
        "cwe": "CWE-352",
        "fix": "Fine for an API where every request carries a token in a header. If the login is a cookie, turn it back on.",
    },
    {
        "id": "rails-permit-all", "skip_tests": True, "title": "A visitor can set any field of a record",
        "severity": Severity.MEDIUM, "category": "access", "langs": {"Ruby"},
        "pattern": re.compile(r"\bparams\b[^#]*\.permit!"),
        "unless": re.compile(r"\.slice\("),
        "cwe": "CWE-915",
        "fix": "List the fields a visitor may set, with permit(:name, :email).",
    },
    {
        "id": "server-debug-on", "skip_tests": True, "title": "Debug mode enabled",
        "severity": Severity.MEDIUM, "category": "misconfig", "langs": {"PHP", "Ruby"},
        "files": re.compile(r"(?:^|/)config/(?:app\.php|environments/production\.rb)$"),
        "pattern": re.compile(r"['\"]debug['\"]\s*=>\s*true\b|consider_all_requests_local\s*=\s*true"),
        "cwe": "CWE-489",
        "fix": "Turn it off in production. Error pages with debug on show code, settings and sometimes passwords.",
    },
    {
        "id": "php-info-page", "skip_tests": True, "title": "A page shows the server's full setup (phpinfo)",
        "severity": Severity.LOW, "category": "exposure", "langs": {"PHP"},
        "pattern": re.compile(r"(?<![\w>:$'\"])phpinfo\s*\(\s*\)"),
        "cwe": "CWE-200",
        "fix": "Remove the page. It lists versions, paths and settings an attacker would like to know.",
    },
    {
        "id": "server-cors-any", "skip_tests": True, "title": "Permissive CORS (wildcard origin)",
        "severity": Severity.LOW, "category": "misconfig", "langs": {"PHP", "Java"},
        "pattern": re.compile(r"(?i)Access-Control-Allow-Origin\s*(?::\s*|['\"]\s*(?:,|=>)\s*['\"])\*|@CrossOrigin\s*(?:$|\(\s*(?:origins\s*=\s*)?\"\*\")|"
                              r"\.allowedOrigins\(\s*\"\*\""),
        "cwe": "CWE-942",
        "fix": "List the sites that may read your responses. A public API with no login can stay open.",
    },
    {
        "id": "rails-secret-literal", "skip_tests": True, "title": "The app's signing secret is written in the code",
        "severity": Severity.HIGH, "category": "secret", "langs": {"Ruby"}, "hide": True,
        "pattern": re.compile(r"\b(?:secret_key_base|secret_token)\s*=\s*['\"][0-9a-zA-Z]{20,}['\"]"),
        "cwe": "CWE-798",
        "fix": "Read it from an environment variable or Rails credentials, and replace the old one: with it, anyone can "
               "sign their own session cookie.",
    },
]

_MAPPER = re.compile(r"<mapper\s[^>]*namespace")
_XML_COMMENT = re.compile(r"<!--.*?-->", re.S)
_STATEMENT = re.compile(r"<(select|update|insert|delete|sql)\b.*?</\1>", re.S)
_RAW = re.compile(r"\$\{\s*([\w.]+)[^}]*\}")


def mybatis_raw(text: str) -> list[tuple[int, str, bool]]:
    """(line, text of the line, sure) for values MyBatis puts straight into SQL."""
    if not _MAPPER.search(text):
        return []
    text = _XML_COMMENT.sub(lambda m: re.sub(r"[^\n]", " ", m.group()), text)
    lines, out = text.split("\n"), []
    for block in _STATEMENT.finditer(text):
        for m in _RAW.finditer(text, block.start(), block.end()):
            if m.group(1).startswith("ew."):  # MyBatis-Plus builds this part itself
                continue
            n = text.count("\n", 0, m.start())
            # A table or a column to sort by can't be passed any other way.
            name = re.search(r"(?i)(?:\bby|\bfrom|\bjoin|\binto|\bupdate|\bdesc|\basc|,|\})\s*$", text[:m.start()][-40:])
            out.append((n + 1, lines[n].strip(), name is None))
    return out


def open_actuator(text: str) -> int | None:
    """The line that puts every Spring management page on the web, if there is one."""
    m = re.search(r"(?m)^\s*management\.endpoints\.web\.exposure\.include\s*[=:]\s*['\"]?\*", text) or re.search(
        r"(?m)^management:\s*\n(?:[ \t]+.*\n)*?[ \t]+exposure:\s*\n[ \t]+include:\s*['\"]\*", text)
    return text.count("\n", 0, m.end()) + 1 if m else None
