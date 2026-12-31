"""Follow what a visitor sends through PHP, Java and Ruby code.

A line on its own rarely shows whether a value is dangerous. This reads a
function from top to bottom, remembers which variables hold something a visitor
sent, notices when a function makes one safe for a certain use, and reports the
places where one still arrives unsafe: in SQL, a shell command, a file path, a
page, and so on.

It is a reader, not a compiler. It stays inside one function, and when a value
goes through a function it doesn't know, it lets go of it rather than guess.
SQL built from a value it can't trace is reported as something to check.
"""

from __future__ import annotations

import re
from bisect import bisect_right
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field, replace

from argus.models import Finding, Severity

LANGS = {"PHP", "Java", "Ruby"}

# kind -> title, severity, category, CWE, what to do
KINDS: dict[str, tuple[str, Severity, str, str, str]] = {
    "sql": ("Possible SQL injection (string-built query)", Severity.HIGH, "injection", "CWE-89",
            "Leave a placeholder in the SQL and pass the value separately, with a prepared statement."),
    "cmd": ("Possible command injection", Severity.HIGH, "injection", "CWE-78",
            "Run the program with a list of arguments instead of one shell line, and only accept values you expect."),
    "code": ("A visitor's value is run as code", Severity.CRITICAL, "injection", "CWE-95",
             "Don't run text as code. Pick from a fixed list of actions instead."),
    "expr": ("A visitor's value is run as a template or expression", Severity.CRITICAL, "injection", "CWE-1336",
             "Keep the template fixed and pass the value in as data."),
    "include": ("A visitor picks which file is loaded as code", Severity.HIGH, "injection", "CWE-98",
                "Pick the file from a fixed list of names."),
    "path": ("Possible path traversal (visitor-controlled file path)", Severity.HIGH, "path", "CWE-22",
             "Keep only the file's own name, build the full path, and check it is still inside the folder you meant."),
    "xss": ("Page shows a visitor's value without escaping it", Severity.HIGH, "xss", "CWE-79",
            "Escape the value for the place it is shown in, or let the template do it."),
    "redirect": ("Possible open redirect (user-controlled location)", Severity.MEDIUM, "redirect", "CWE-601",
                 "Only redirect to paths on your own site, or to a fixed list of addresses."),
    "ssrf": ("The server requests an address the visitor picks (SSRF)", Severity.HIGH, "ssrf", "CWE-918",
             "Keep a list of the hosts you need and refuse the rest. Otherwise a visitor can make your server read "
             "addresses only it can reach, like internal services or cloud credentials."),
    "deser": ("Unsafe deserialisation of a visitor's data", Severity.HIGH, "deserialization", "CWE-502",
              "Use JSON for data that comes from outside. Unpacking objects can run code."),
    "xpath": ("Possible XPath injection", Severity.MEDIUM, "injection", "CWE-643",
              "Use XPath variables instead of joining the value into the expression."),
    "ldap": ("Possible LDAP injection", Severity.HIGH, "injection", "CWE-90",
             "Escape the value for LDAP before putting it in the filter."),
    "xxe": ("XML parser reads external entities (XXE)", Severity.HIGH, "injection", "CWE-611",
            "Turn off document type declarations and external entities before parsing XML from outside."),
    "upload": ("An uploaded file keeps the name the visitor gave it", Severity.HIGH, "upload", "CWE-434",
               "Make up the name yourself and only accept file types you expect. Otherwise a visitor can upload a "
               "script and open it."),
    "assign": ("A visitor can set any field of a record", Severity.MEDIUM, "access", "CWE-915",
               "List the fields a visitor may set, so they can't set others, like who owns the record or who is an admin."),
}
# Escaping for SQL only helps between quotes; "sql-bare" is a value safe without them too.
ALL = frozenset(KINDS) | {"sql-bare"}


# --------------------------------------------------------------------------- #
# What each language calls things
# --------------------------------------------------------------------------- #
def _words(text: str) -> frozenset[str]:
    return frozenset(text.split())


@dataclass(frozen=True)
class _Sink:
    kind: str
    call: re.Pattern
    arg: int | None = 0  # which argument matters; None is any of them
    head: bool = False  # only when the value is the start (the host of an address)


@dataclass
class _Lang:
    lex: re.Pattern
    source: re.Pattern
    sinks: list[_Sink]
    passes: frozenset[str]  # gives back what it was given, more or less
    clears: dict[str, frozenset[str]]  # function -> the uses it makes a value safe for
    name: re.Pattern
    after_harmless: re.Pattern  # what follows a value that leaves nothing of it
    after_clears: list[tuple[re.Pattern, frozenset[str]]] = field(default_factory=list)


def _call(names: str, before: str = r"(?<![\w$>.:\\])") -> re.Pattern:
    return re.compile(before + r"(?:" + names + r")\s*\(", re.I)


_NUM = r"\s*(?:[=!<>]=|<(?!<)|>|\?(?![?:>.])|&&|\|\||instanceof\b)"

_PHP = _Lang(
    lex=re.compile(
        r"(?P<c>//[^\n]*?(?=\?>|\n|\Z)|\#(?!\[)[^\n]*?(?=\?>|\n|\Z)|/\*.*?(?:\*/|\Z))"
        r"|(?P<h><<<[ \t]*\"?(?P<hn>\w+)\"?\r?\n.*?\n[ \t]*(?P=hn)\b)"
        r"|(?P<n><<<[ \t]*'(?P<nn>\w+)'\r?\n.*?\n[ \t]*(?P=nn)\b)"
        r"|(?P<s>'(?:\\.|[^'\\])*')|(?P<d>\"(?:\\.|[^\"\\])*\")|(?P<b>`(?:\\.|[^`\\])*`)", re.S),
    source=re.compile(
        r"\$_(?:GET|POST|REQUEST|COOKIE)\b|\$HTTP_(?:GET|POST)_VARS\b"
        r"|\$_SERVER\s*\[\s*['\"](?:QUERY_STRING|PHP_SELF|REQUEST_URI|PATH_INFO|HTTP_(?!HOST)\w+)['\"]\s*\]"
        r"|\$_FILES\s*(?:\[[^\]]*\]\s*)+(?<=['\"]name['\"]\])|\$_FILES\s*\[[^\]]*\]\s*\[\s*['\"]name['\"]\s*\]"
        r"|file_get_contents\s*\(\s*['\"]php://input['\"]\s*\)|filter_input\s*\(\s*INPUT_(?:GET|POST|COOKIE)\s*,\s*['\"][^'\"]*['\"]\s*\)"
        r"|(?:\$request|\$this->request|(?<![\w>$:])request\(\)|\bRequest|\bInput)(?:->|::)"
        r"(?:input|get|query|post|all|header|cookie|json|string|getVar|getPost|getGet|getQuery|getParam|getContent)\s*\([^()]*\)"
        r"|(?<![\w>$:])request\s*\(\s*['\"][^'\"]*['\"][^()]*\)|\bgetClientOriginalName\s*\(\s*\)", re.I),
    sinks=[
        _Sink("cmd", _call("shell_exec|exec|system|passthru|popen|proc_open|pcntl_exec")),
        _Sink("code", _call("eval|assert|create_function"), None),
        _Sink("path", _call("file_get_contents|readfile|fopen|file|unlink|copy|rename|rmdir|scandir|opendir|parse_ini_file|"
                            "show_source|highlight_file|file_put_contents|simplexml_load_file")),
        _Sink("path", re.compile(r"\bStorage::(?:get|delete|download|put)\s*\(|response\(\)->(?:download|file)\s*\(", re.I)),
        _Sink("ssrf", _call("curl_init|file_get_contents|fopen|get_headers|fsockopen|getimagesize|simplexml_load_file"), 0, True),
        _Sink("ssrf", re.compile(r"\bHttp::(?:get|post|put|head)\s*\(|\$(?:client|http|guzzle)->(?:get|post|put)\s*\(", re.I), 0, True),
        _Sink("deser", _call("unserialize|yaml_parse")),
        _Sink("redirect", _call("wp_redirect|redirect"), 0, True),
        _Sink("redirect", re.compile(r"\bredirect\(\)->(?:to|away)\s*\(|\bRedirect::(?:to|away)\s*\(", re.I), 0, True),
        _Sink("xxe", re.compile(r"\b(?:simplexml_load_(?:string|file)|loadXML)\s*\((?=[^;]*LIBXML_(?:NOENT|DTDLOAD))")),
        _Sink("xpath", re.compile(r"->(?:xpath|evaluate)\s*\(|\$\w*xpath\w*->query\s*\(", re.I)),
        _Sink("ldap", _call("ldap_search|ldap_list|ldap_read"), 2),
        _Sink("code", _call("call_user_func|call_user_func_array")),
        _Sink("expr", re.compile(r"->createTemplate\s*\(|\bBlade::render\s*\(|\$twig->render\s*\((?=\s*\$)", re.I)),
        _Sink("assign", re.compile(r"(?:::(?:create|forceCreate|insert)|->(?:forceFill))\s*\((?=\s*(?:\$request->all\(|\$_POST\b|request\(\)->all\())", re.I)),
        _Sink("assign", _call("extract")),
        _Sink("xss", _call("die|exit|printf|print_r|vprintf"), None),
    ],
    passes=_words(
        "trim ltrim rtrim chop str_replace str_ireplace preg_replace strtolower strtoupper ucfirst ucwords lcfirst "
        "urldecode rawurldecode base64_decode sprintf vsprintf implode join explode substr mb_substr stripslashes nl2br strval "
        "json_decode array_map array_filter array_values array_merge array array_pop array_shift end reset current "
        "html_entity_decode htmlspecialchars_decode utf8_decode utf8_encode mb_convert_encoding iconv strrev str_pad "
        "stripcslashes hex2bin strstr strrchr wp_unslash filter_input file_get_contents print_r str list string "
        "rawurlencode_deep mb_strtolower mb_strtoupper concat new_string preg_quote dirname addslashes strip_tags "
        "htmlspecialchars htmlentities escapeshellarg escapeshellcmd basename mysqli_real_escape_string "
        "mysql_real_escape_string pg_escape_string pg_escape_literal real_escape_string quote esc_sql e esc_html esc_attr "
        "esc_url esc_js wp_kses wp_kses_post urlencode rawurlencode http_build_query json_encode sanitize_text_field "
        "sanitize_file_name realpath pg_escape_identifier escape filter_var ldap_escape"),
    clears={
        **dict.fromkeys(_words("htmlspecialchars htmlentities e esc_html esc_attr esc_js wp_kses wp_kses_post"), frozenset({"xss"})),
        "strip_tags": frozenset({"xss"}),
        "escapeshellarg": frozenset({"cmd"}),
        "basename": frozenset({"path", "include", "upload", "ssrf", "redirect"}),
        "realpath": frozenset({"ssrf", "redirect"}),
        **dict.fromkeys(_words("mysqli_real_escape_string mysql_real_escape_string pg_escape_string real_escape_string esc_sql"),
                        frozenset({"sql"})),
        **dict.fromkeys(_words("quote pg_escape_literal pg_escape_identifier"), frozenset({"sql", "sql-bare"})),
        **dict.fromkeys(_words("urlencode rawurlencode http_build_query"),
                        frozenset({"xss", "sql", "sql-bare", "redirect", "ssrf", "cmd", "path"})),
        "json_encode": frozenset({"xss", "code"}),
        "esc_url": frozenset({"xss"}),
        "sanitize_text_field": frozenset({"xss"}),
        "sanitize_file_name": frozenset({"path", "include", "xss"}),
        "ldap_escape": frozenset({"ldap"}),
    },
    name=re.compile(r"\$this->\w+(?!\s*\()|\$(?!_(?:GET|POST|REQUEST|COOKIE|SERVER|FILES|SESSION|ENV)\b)\w+"),
    after_harmless=re.compile(r"(?:\s*\[[^\]]*\])*" + _NUM),
)

_FRAMEWORK_TYPE = re.compile(
    r"^(?:final\s+)?(?:Http(?:Servlet|Server|Entity)?\w*|Servlet\w*|Model(?:Map|AndView)?|RedirectAttributes|BindingResult|Errors|"
    r"Principal|Authentication|Pageable|Locale|Session\w*|WebRequest|NativeWebRequest|InputStream|OutputStream|"
    r"Writer|Multipart\w*|FilePart|UriComponentsBuilder|SecurityContext|UriInfo|ServerWebExchange|ServerRequest|"
    r"\w*(?:Service|Repository|Dao|Mapper|User(?:Details)?|Principal)\b)")
_NUMBER_TYPE = re.compile(
    r"^(?:final\s+)?(?:int|long|short|byte|float|double|boolean|char|Integer|Long|Short|Byte|Float|Double|Boolean|UUID|"
    r"BigInteger|BigDecimal|Date|Local\w+|Instant|(?:List|Set|Collection)<(?:Integer|Long|UUID)>|(?:Integer|Long|int|long)\[\])(?![\w<\[])")
_BOUND = r"@(?:RequestParam|PathVariable|RequestHeader|CookieValue|RequestBody|ModelAttribute|RequestPart|QueryParam|PathParam|FormParam|HeaderParam|CookieParam|MatrixVariable)\b"

_JAVA = _Lang(
    lex=re.compile(
        r"(?P<c>//[^\n]*|/\*.*?(?:\*/|\Z))|(?P<n>\"\"\".*?\"\"\")|(?P<s>\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])+')(?P<h>(?!))?(?P<d>(?!))?(?P<b>(?!))?", re.S),
    source=re.compile(
        r"\bget\w*[rR]equest(?:Body|Content|String)\w*\s*\(\s*(?:request|req)\s*\)"
        r"|\b(?:request|req|httpServletRequest|httpRequest|servletRequest)\s*\.\s*(?:getParameter(?:Values|Map)?|getHeaders?|getQueryString|"
        r"getInputStream|getReader|getRequestURI|getPathInfo|getCookies)\s*\([^()]*\)"
        r"|\bgetOriginalFilename\s*\(\s*\)|\bgetSubmittedFileName\s*\(\s*\)|\bcookie\w*\s*\.\s*getValue\s*\(\s*\)"),
    sinks=[
        _Sink("cmd", re.compile(r"(?:getRuntime\(\)|\b(?:rt|runtime|run))\s*\.\s*exec\s*\(|\bnew\s+ProcessBuilder\s*\(|\bprocessBuilder\.command\s*\(", re.I), None),
        _Sink("path", re.compile(r"\bnew\s+(?:File(?:InputStream|OutputStream|Reader|Writer)?|FileSystemResource|RandomAccessFile)\s*\("
                                 r"|\b(?:Paths\.get|Path\.of)\s*\(|\bFiles\.(?:read\w*|newInputStream|delete\w*|write|copy|lines)\s*\(|\bgetResourceAsStream\s*\("), None),
        _Sink("ssrf", re.compile(r"\bnew\s+(?:Http(?:Get|Post|Put|Head)|GetMethod|PostMethod)\s*\(|\bnew\s+URL\s*\((?=[^;]*\)\s*\.\s*open(?:Stream|Connection))|\bURI\.create\s*\(|\bJsoup\.connect\s*\(|"
                                 r"\brestTemplate\w*\.\w*(?:getFor\w+|postFor\w+|exchange|execute)\s*\(|\bHttpUtils?\.\w+\s*\(|"
                                 r"\bRequest\.(?:Get|Post)\s*\(|\bIOUtils\.toString\s*\(|\.uri\s*\(", re.I), 0, True),
        _Sink("xss", re.compile(r"(?:getWriter\(\)|(?<!System\.)\b(?:out|writer|pw|printWriter))\s*\.\s*(?:print|println|write|append|printf)\s*\(", re.I), None),
        _Sink("redirect", re.compile(r"\.\s*sendRedirect\s*\(|\bnew\s+RedirectView\s*\("), 0, True),
        _Sink("redirect", re.compile(r"\.\s*(?:setHeader|addHeader)\s*\((?=\s*\"[Ll]ocation\")"), 1, True),
        _Sink("expr", re.compile(r"\.\s*parseExpression\s*\(|\bOgnl\.(?:getValue|parseExpression)\s*\(|\bVelocity\.evaluate\s*\(|\bvelocityEngine\.evaluate\s*\(|"
                                 r"\bnew\s+StringReader\s*\((?=[^;]*Template)|\bcreateValueExpression\s*\("), None),
        _Sink("code", re.compile(r"\b(?:engine|scriptEngine|shell|groovyShell|\w*[eE]ngine)\s*\.\s*(?:eval|evaluate)\s*\(|\bnew\s+GroovyShell\([^()]*\)\.evaluate\s*\(|\bClass\.forName\s*\("), 0),
        _Sink("deser", re.compile(r"\bnew\s+(?:ObjectInputStream|XMLDecoder|HessianInput)\s*\(|\b\w*(?:xstream|yaml)\w*\s*\.\s*(?:fromXML|load|loadAs)\s*\(|"
                                  r"\bnew\s+Yaml\(\)\.load\s*\(", re.I), 0),
        _Sink("xpath", re.compile(r"\bxpath\w*\s*\.\s*(?:evaluate|compile)\s*\(|\.selectNodes\s*\(|\.selectSingleNode\s*\(", re.I), 0),
        _Sink("ldap", re.compile(r"\b(?:ctx|context|dirContext|ldapContext|ldapTemplate)\s*\.\s*search\s*\(", re.I), None),
        _Sink("upload", re.compile(r"\.\s*transferTo\s*\("), 0),
        _Sink("xxe", re.compile(r"\b\w*(?:reader|builder|parser|digester|marshaller|factory|db|sax)\w*(?:\(\))?\s*\.\s*(?:parse|read|build|unmarshal|"
                                r"createXML(?:Stream|Event)Reader)\s*\(|\bDocumentHelper\.parseText\s*\(", re.I), 0),
    ],
    passes=_words(
        "String valueOf toString format concat append trim strip toLowerCase toUpperCase replace replaceAll replaceFirst substring "
        "split join decode new_string StringBuilder StringBuffer File URL URI create get of resolve toFile toPath "
        "InputStreamReader BufferedReader StringReader InputSource ByteArrayInputStream BufferedInputStream getBytes asList List ofNullable orElse "
        "encodeForHTML escapeHtml escapeHtml4 htmlEscape escapeHtml3 forHtml encodeForSQL encode normalize getName filterEncode readLine "
        "forHtmlContent forHtmlAttribute escape decodeBuffer decodeBase64 requireNonNull stripToEmpty defaultString nullToEmpty unescapeHtml4 "
        "htmlUnescape Optional LdapEncoder filter escapeXml HttpGet HttpPost body ok"),
    clears={
        **dict.fromkeys(_words("encodeForHTML escapeHtml escapeHtml4 escapeHtml3 htmlEscape forHtml forHtmlContent forHtmlAttribute "
                               "escapeXml"), frozenset({"xss"})),
        "encodeForSQL": frozenset({"sql", "sql-bare"}),
        "encode": frozenset({"xss", "sql", "sql-bare", "redirect", "ssrf", "path", "cmd"}),
        "getName": frozenset({"path", "upload"}),
        "filterEncode": frozenset({"ldap"}),
        "URI": frozenset({"xss"}),
    },
    name=re.compile(r"(?<![\w.@])[A-Za-z_]\w*(?!\s*[\w(])"),
    after_harmless=re.compile(
        r"(?:\s*\.\s*\w+\(\s*\))*\s*(?:" + _NUM.strip(r"\s*") + r"|\.\s*(?:equals\w*|length|size|isEmpty|isBlank|hashCode|contains\w*|"
        r"startsWith|endsWith|matches|indexOf|compareTo|getId|getSize|getContentType|getClass|intValue|longValue)\s*\()|\s*instanceof\b"),
)

_RUBY = _Lang(
    lex=re.compile(
        r"(?P<h><<[~-]?\"?(?P<hn>[A-Z]\w*)\"?(?P<rest>[^\n]*)\n.*?\n[ \t]*(?P=hn)\b)"
        r"|(?P<n><<[~-]?'(?P<nn>[A-Z]\w*)'[^\n]*\n.*?\n[ \t]*(?P=nn)\b)"
        r"|(?P<c>(?<![\w$&])\#(?!\{)[^\n]*|^=begin\b.*?^=end\b)"
        r"|(?P<s>'(?:\\.|[^'\\])*'|%[wiq][\[({][^\])}]*[\])}]|(?<=[(,=~!|&{\[])\s*/(?:\\.|\[[^\]\n]*\]|[^/\\\n])+/[mixo]*)"
        r"|(?P<d>\"(?:\#\{[^{}]*\}|\\.|[^\"\\])*\"|%Q?[({](?:\#\{[^{}]*\}|[^)}])*[)}])|(?P<b>`(?:\\.|[^`\\])*`|%x[({\[](?:\#\{[^{}]*\}|[^)}\]])*[)}\]])",
        re.S | re.M),
    source=re.compile(
        r"(?<![\w.@:])params\b(?!\s*:)(?:\s*\[[^\]]*\]|\.(?:require|permit|fetch|dig)\s*\([^()]*\)|\.(?:to_unsafe_h|permit!))*"
        r"|(?<![\w.@:])cookies\s*\[[^\]]*\]|\brequest\.(?:headers\s*\[[^\]]*\]|referer|referrer|user_agent|query_string|raw_post|body(?:\.read)?|fullpath|original_url)"
        r"|\boriginal_filename\b"),
    sinks=[
        _Sink("sql", re.compile(r"\.(?:order|reorder|group|having|joins|pluck|where|from|find_by_sql|exists\?|calculate|lock|select)\b(?:\s*\(|[ \t]+)(?!\s*\{|do\b)")),
        _Sink("sql", re.compile(r"\bconnection\.(?:execute|exec_query|select_\w+|query)\b(?:\s*\(|[ \t]+)|\bArel\.sql\s*\(")),
        _Sink("cmd", re.compile(r"(?<![\w.:@])(?:system|exec|spawn)\b(?:\s*\(|[ \t]+)(?![=:])|\b(?:Kernel\.(?:system|exec|spawn|open)|IO\.popen|Open3\.\w+)\b(?:\s*\(|[ \t]+)")),
        _Sink("code", re.compile(r"(?<![\w.:@])eval\b(?:\s*\(|[ \t]+)|\.(?:instance_eval|class_eval|module_eval)\b(?:\s*\(|[ \t]+)")),
        _Sink("code", re.compile(r"\.(?:public_)?send\b(?:\s*\(|[ \t]+)|\.const_get\s*\(")),
        _Sink("deser", re.compile(r"\b(?:Marshal\.(?:load|restore)|YAML\.(?:load|unsafe_load)|Psych\.(?:load|unsafe_load)|Oj\.(?:load|object_load))\b(?:\s*\(|[ \t]+)")),
        _Sink("redirect", re.compile(r"(?<![\w.:@])redirect_to\b(?:\s*\(|[ \t]+)"), 0, True),
        _Sink("path", re.compile(r"\b(?:File\.(?:open|read|new|binread|delete|write|readlines)|IO\.(?:read|readlines)|FileUtils\.\w+|Dir\.(?:glob|entries))\b(?:\s*\(|[ \t]+)|(?<![\w.:@])send_file\b(?:\s*\(|[ \t]+)")),
        _Sink("path", re.compile(r"(?<![\w.:@])render\b(?:\s*\(|[ \t]+)(?=(?:(?:file|template|partial|action):\s*)?[\"']?(?:\#\{)?\s*params\b)")),
        _Sink("ssrf", re.compile(r"\b(?:Net::HTTP\.(?:get\w*|post\w*|start|new)|URI\.open|HTTParty\.\w+|RestClient\.\w+|Faraday\.\w+|HTTP\.(?:get|post)|Typhoeus\.\w+)\b(?:\s*\(|[ \t]+)|(?<![\w.:@])open\s*\("), 0, True),
        _Sink("xxe", re.compile(r"\bNokogiri::XML(?:\.parse|::Document\.parse)?\s*\((?=.*NOENT)|\bNokogiri::XML(?:\.parse)?\s*\((?=.*\n?.*\.noent)")),
        _Sink("xss", re.compile(r"(?<![\w.:@])raw\b(?:\s*\(|[ \t]+)")),
        _Sink("expr", re.compile(r"(?<![\w.:@])render\b(?:\s*\(|[ \t]+)(?=inline:)|\b(?:ERB|Liquid::Template)\.(?:new|parse)\s*\(")),
        _Sink("xss", re.compile(r"(?<![\w.:@])render\b(?:\s*\(|[ \t]+)(?=html:)")),
        _Sink("assign", re.compile(r"\.(?:new|create!?|update!?|update_attributes!?|assign_attributes|insert)\b(?:\s*\(|[ \t]+)(?=params(?:\[[^\]]*\]|\.require\([^()]*\))*\.(?:permit!|to_unsafe_h))")),
    ],
    passes=_words(
        "strip chomp downcase upcase gsub sub tr squeeze to_s String CGI.unescape URI.decode unescape decode64 Base64.decode64 "
        "urlsafe_decode64 join split format sprintf parse URI URI.parse File.join Rails.root.join Pathname concat html_safe "
        "sanitize h html_escape escape escape_once escape_javascript j strip_tags shellescape quote sanitize_sql sanitize_sql_like "
        "sanitize_sql_array basename File.basename encode_www_form_component permit require fetch first last dig map "
        "Marshal.load unescapeHTML escapeHTML array Array presence freeze dup constantize classify camelize"),
    clears={
        **dict.fromkeys(_words("sanitize h html_escape escapeHTML escape_once escape_javascript j strip_tags"), frozenset({"xss"})),
        "shellescape": frozenset({"cmd"}),
        **dict.fromkeys(_words("quote sanitize_sql sanitize_sql_array"), frozenset({"sql", "sql-bare"})),
        "basename": frozenset({"path", "upload"}),
        "escape": frozenset({"cmd", "xss", "ssrf", "redirect"}),
        "encode_www_form_component": frozenset({"cmd", "xss", "ssrf", "redirect", "path", "sql", "sql-bare"}),
    },
    name=re.compile(r"(?<![\w.:$])@{0,2}[a-z_]\w*(?![\w(?!]|\s*:(?!:))"),
    after_harmless=re.compile(
        r"(?:\s*\[[^\]]*\]|\.\w+(?=\.))*(?:" + _NUM + r"|\s*=~|\s*\.\s*(?:\w+\?|(?:to_i|to_f|to_d|to_date|to_time|to_sym|size|count|length|id|hash|each\w*)\b))"),
    after_clears=[
        (re.compile(r"(?:\s*\[[^\]]*\])*\s*\.shellescape\b"), frozenset({"cmd"})),
    ],
)
_BY_LANG = {"PHP": _PHP, "Java": _JAVA, "Ruby": _RUBY}

# A check that only lets expected values on.
_SURE_CHECK = re.compile(r"(?i)\bin_array\s*\(|is_numeric|ctype_|array_key_exists|filter_var(?!.*VALIDATE_URL)|\.host\s*==|\.include\?|allow|white_?list|permitted|"
                         r"\.contains\(|isValid|\bis_int\b|validat|url_from|\.key\?")
_SOME_CHECK = re.compile(r"(?i)preg_match|\.matches\(|startsWith|starts_with|start_with\?|=~|\.match|strpos|getHost|\.host\b|indexOf|"
                         r"getCanonicalPath|normalize|realpath|expand_path|equals")
# Compared with a fixed word: known for as long as that holds.
_IS_FIXED = re.compile(r"(?:\s*\))*\s*===?\s*['\"\d]|\s*\.\s*equals(?:IgnoreCase)?\(\s*\"")
# An XML parser told not to follow outside references.
_XML_GUARD = re.compile(r"disallow-doctype|SUPPORT_DTD|external-general|IS_SUPPORTING_EXTERNAL|ACCESS_EXTERNAL|FEATURE_SECURE|setExpandEntity|NONET")
_XML_READER = re.compile(r"DocumentBuilder|SAXReader|SAXBuilder|SAXParser|XMLReader|XMLInputFactory|Digester|DocumentHelper|Unmarshaller")
_SQL = re.compile(
    r"(?is)^\W*(?:with\b.*?\)\s*)?(?:select\b.+?\bfrom\b|insert\s+into\b|update\s+\S+\s+set\b|delete\s+from\b|replace\s+into\b|"
    r"(?:drop|alter|create)\s+(?:table|user|database)\b|call\s+\w+)")
# What a variable is set to when it can't carry anything into SQL: a number, a fixed text, a hash, an escaped value.
_HARMLESS = re.compile(
    r"(?i)^\s*\(*\s*(?:\(\s*(?:int|integer|float|bool)\s*\)|(?:intval|floatval|count|strlen|time|date|md5|sha1|hash|crc32|abs|round|"
    r"max|min|mt_rand|rand|strtotime|Integer|Integer\.\w+|Long\.\w+)\s*\()|\w*escape\w*\s*\(|(?:->|\.)quote\w*\s*\(|\.to_[if]\b|"
    r"^[\s\"'\d.;:()\[\],\-]*$")
_MIGRATION = re.compile(r"(?i)(?:^|/)\w*migrat\w*/")
# Pieces of the statement itself rather than values in it.
_PIECE = re.compile(
    r"(?i)placeholder|column|\bcols?\b|field|table|tbl|schema|where|clause|condition|filter|order|sort|direction|\bdir\b|limit|offset|"
    r"join|\bsets?\b|values|prefix|database|\bdb\b|query|sql|select|index|count|escape|quote|\bi\b|dialect|format|in_?list|marks|range|_by\b|"
    r"^(?-i:[A-Z][A-Z0-9_.]*)$|timestamp|\bids\b")
_LITERAL = re.compile(r"\"\"\".*?\"\"\"|\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'", re.S)
_KEYWORDS = _words("return if unless while until and or not in when case then else elsif puts print echo new await yield raise do throw include require render")


# --------------------------------------------------------------------------- #
# Two views of a file, letter for letter as long as the file
# --------------------------------------------------------------------------- #
def _blank(text: str) -> str:
    return re.sub(r"[^\n]", " ", text)


_PHP_VALUE = re.compile(r"\{(\$[^{}]*)\}|\$\w+(?:->\w+|\[[^\]\n]*\])?")
_RUBY_VALUE = re.compile(r"#\{([^{}]*)\}")


def _keep_values(body: str, value: re.Pattern) -> str:
    """A string with its words blanked and the values put into it kept."""
    out, at = [], 0
    for m in value.finditer(body):
        out.append(_blank(body[at:m.start()]))
        if m.group(1) is not None:
            pad = m.start(1) - m.start()
            out.append(" " * pad + m.group(1) + " ")
        else:
            out.append(m.group())
        at = m.end()
    out.append(_blank(body[at:]))
    return "".join(out)


def _views(text: str, lang: str) -> tuple[str, str]:
    """(the file without comments, the same without the words in strings)."""
    value = {"PHP": _PHP_VALUE, "Ruby": _RUBY_VALUE}.get(lang)
    raw, code, at = [], [], 0
    for m in _BY_LANG[lang].lex.finditer(text):
        raw.append(text[at:m.start()])
        code.append(text[at:m.start()])
        whole, kind = m.group(), m.lastgroup
        groups = m.groupdict()
        if groups["c"] is not None:
            raw.append(_blank(whole))
            code.append(_blank(whole))
        else:
            raw.append(whole)
            body = whole[1:-1]
            if groups["s"] is not None or groups["n"] is not None or value is None:
                code.append(whole[0] + _blank(body) + whole[-1])
            elif groups.get("rest") is not None:  # Ruby heredoc: the rest of its first line is code
                first, rest = whole.split("\n", 1)
                code.append(first + "\n" + _keep_values(rest, value))
            else:
                code.append(whole[0] + _keep_values(body, value) + whole[-1])
        at = m.end()
        del kind
    raw.append(text[at:])
    code.append(text[at:])
    return "".join(raw), "".join(code)


_ECHO = "\x02"


def _only_code(text: str, rel: str, lang: str) -> str:
    """Pages with code in them: blank the page, keep the code."""
    low = rel.lower()
    if lang == "PHP":
        tag, close = re.compile(r"<\?(php\b|=)?", re.I), "?>"
    elif low.endswith((".erb", ".jsp", ".jspx")):
        tag, close = re.compile(r"<%(==|=|-|@|!|#|--)?"), "%>"
    else:
        return text
    out, at = [], 0
    while (m := tag.search(text, at)) is not None:
        end = text.find(close, m.end())
        end = len(text) if end < 0 else end
        out.append(_blank(text[at:m.start()]))
        mark = m.group(1) or ""
        shows = mark == "==" or (mark == "=" and not low.endswith(".erb"))
        body = _blank(text[m.end():end]) if mark in ("@", "#", "--") else text[m.end():end]
        opener = (";" + _ECHO) if shows else ";"
        out.append(opener.ljust(m.end() - m.start()) + body)
        out.append(("\n" if low.endswith(".erb") else ";").ljust(2) if end < len(text) else "")
        at = min(len(text), end + 2)
    out.append(_blank(text[at:]))
    return "".join(out)


# --------------------------------------------------------------------------- #
# Statements
# --------------------------------------------------------------------------- #
@dataclass
class _Step:
    start: int
    end: int
    closes: str  # ";", "{", "}" or "\n"


def _steps(code: str, lang: str) -> Iterator[_Step]:
    if lang == "Ruby":
        yield from _ruby_steps(code)
        return
    at, skip = 0, 0
    for m in re.finditer(r"[;{}]", code):
        if m.start() < skip:
            continue
        ch = m.group()
        if ch == "{":
            before = code[max(at, m.start() - 40):m.start()].rstrip()
            if before.endswith(("]", "=", ",")) and lang == "Java":  # new String[]{…}
                depth, i = 1, m.start() + 1
                while i < len(code) and depth:
                    depth += {"{": 1, "}": -1}.get(code[i], 0)
                    i += 1
                skip = i
                continue
        yield _Step(at, m.start(), ch)
        at = m.end()
    yield _Step(at, len(code), ";")


_CONTINUES = re.compile(r"(?:[,.(\[{|&+\\=]|&&|\|\||\b(?:and|or))\s*$")


def _ruby_steps(code: str) -> Iterator[_Step]:
    at, pos, depth, quote = 0, 0, 0, False
    lines = code.split("\n")
    for i, line in enumerate(lines):
        end = pos + len(line)
        depth += line.count("(") + line.count("[") - line.count(")") - line.count("]")
        quote ^= line.count('"') % 2 == 1
        nxt = lines[i + 1].lstrip() if i + 1 < len(lines) else ""
        body_next = re.search(r"<<[~-]?[\"']?[A-Z]\w*", line)
        more = (depth > 0 or quote or nxt.startswith((".", "&.")) or (line.strip() and _CONTINUES.search(line) and not re.search(r"\|\w[\w, ]*\|\s*$", line)))
        if (not more and not body_next) or end - at > 6000:
            yield _Step(at, end, "\n")
            at, depth, quote = end + 1, 0, False
        elif body_next and not more:
            # The heredoc's text belongs to this statement.
            name = re.sub(r"[^\w]", "", body_next.group())
            tail = re.compile(r"^[ \t]*" + name + r"\b", re.M).search(code, end)
            stop = tail.end() if tail else end
            yield _Step(at, stop, "\n")
            at, depth, quote = stop, 0, False
        pos = end + 1
        if at > pos:
            continue
    if at < len(code):
        yield _Step(at, len(code), "\n")


def _args(code: str, start: int, end: int) -> list[tuple[int, int]]:
    """The arguments of a call whose '(' is just before ``start``, or of one
    written without brackets, up to ``end``."""
    out, depth, at = [], 0, start
    bracket = start > 0 and code[start - 1] == "("
    for i in range(start, end):
        ch = code[i]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            if depth == 0:
                out.append((at, i))
                return out
            depth -= 1
        elif ch == "," and depth == 0:
            out.append((at, i))
            at = i + 1
    stop = end
    if not bracket:
        cond = re.search(r"\s(?:if|unless|and|or)\s", code[at:end])
        stop = at + cond.start() if cond else end
    out.append((at, stop))
    return out


# --------------------------------------------------------------------------- #
# Following values
# --------------------------------------------------------------------------- #
@dataclass
class _Value:
    line: int  # where the visitor's value came in
    said: str  # how the code calls it
    safe: frozenset[str] = frozenset()
    depth: int = 0
    checked: bool = False
    via: frozenset[str] = frozenset()  # the variables it came through


@dataclass
class _Hit:
    value: _Value
    pos: int


class _Reader:
    def __init__(self, rel: str, lang: str, text: str):
        self.rel, self.lang, self.g = rel, lang, _BY_LANG[lang]
        self.text = text
        self.raw, self.code = _views(_only_code(text, rel, lang), lang)
        self.ends = [m.start() for m in re.finditer("\n", text)]
        self.lines = text.split("\n")
        self.found: dict[tuple[int, str], Finding] = {}
        self.function_at = 0
        self.harmless: set[str] = set()
        # Functions in this file, and what other parts of the file hand them.
        self.params: dict[str, list[str]] = {}
        self.handed: dict[tuple[str, str], _Value] = {}
        self.names_upload_checked = bool(re.search(r"(?i)pathinfo|extension|mime|getimagesize|content_?type", self.raw))

    def line(self, pos: int) -> int:
        return bisect_right(self.ends, pos - 1) + 1 if pos else 1

    def read(self) -> list[Finding]:
        """Read the file, and again while one function hands another something new."""
        for _ in range(3):
            before = (dict(self.handed), len(self.params))
            self.found.clear()
            self._read_once()
            if (self.handed, len(self.params)) == before:
                break
        return list(self.found.values())

    # -- where a value goes ------------------------------------------------- #
    def _around(self, pos: int, limit: int) -> list[tuple[str, int]]:
        """The calls a value sits in, innermost first: (name, where it opens)."""
        out, depth, i = [], 0, pos - 1
        code = self.code
        while i >= limit:
            ch = code[i]
            if ch in ")]":
                depth += 1
            elif ch in "([":
                if depth:
                    depth -= 1
                elif ch == "(":
                    m = re.search(r"([\w$]+(?:[?!])?)\s*$", code[max(limit, i - 60):i])
                    cast = re.match(r"\(\s*(?:int|integer|float|bool|boolean|double|long)\s*\)", code[i:i + 14])
                    if not cast:
                        out.append((m.group(1) if m else "", i))
            i -= 1
        return out

    def _state(self, value: _Value, pos: int, end: int, limit: int, stop: int) -> _Value | None:
        """What is left of a value where it is used, or None when nothing is."""
        code, g = self.code, self.g
        if g.after_harmless.match(code, end, stop):
            return None
        before = code[max(limit, pos - 24):pos]
        if re.search(r"\(\s*(?:int|integer|float|bool|boolean|double|long)\s*\)\s*\(?\s*$", before) or re.search(r"!\s*$", before):
            return None
        safe = set(value.safe)
        for pattern, kinds in g.after_clears:
            if pattern.match(code, end, stop):
                safe |= kinds
        calls = self._around(pos, limit)
        if self.lang == "Ruby":
            m = re.search(r"(?<![\w.:@])([a-z_]\w*[?!]?)[ \t]+$", code[max(limit, pos - 40):pos])
            if m and m.group(1) not in _KEYWORDS:
                calls.insert(0, (m.group(1), pos))
        for name, _ in calls:
            if not name or name in _KEYWORDS:
                continue
            if name not in g.passes and name.lower() not in g.passes:
                return None
            safe |= g.clears.get(name, g.clears.get(name.lower(), frozenset()))
        return replace(value, safe=frozenset(safe))

    def uses(self, start: int, end: int, env: dict[str, _Value], limit: Callable[[int], int] | None = None) -> list[_Hit]:
        """Every visitor's value in a piece of code, with what it is still unsafe for.

        ``limit`` says from where on the calls around a value count.
        """
        out: list[_Hit] = []
        for m in self.g.source.finditer(self.raw, start, end):
            if self.code[m.start()] != self.raw[m.start()]:
                continue  # only words in a string
            said = " ".join(m.group().split())[:60]
            v = self._state(_Value(self.line(m.start()), said), m.start(), m.end(), limit(m.start()) if limit else start, end)
            if v:
                out.append(_Hit(v, m.start()))
        if env:
            for m in self.g.name.finditer(self.code, start, end):
                known = env.get(m.group())
                if known:
                    v = self._state(known, m.start(), m.end(), limit(m.start()) if limit else start, end)
                    if v:
                        v.via |= {m.group()}
                        out.append(_Hit(v, m.start()))
        return out

    # -- reporting ---------------------------------------------------------- #
    def report(self, kind: str, pos: int, value: _Value | None, sure: bool = True) -> None:
        title, severity, category, cwe, fix = KINDS[kind]
        line = self.line(pos)
        if value is not None and value.checked:
            sure = False
        old = self.found.get((line, kind))
        if old is not None and (old.confidence != "low" or not sure):
            return
        source = self.lines[line - 1].strip() if line <= len(self.lines) else ""
        if value is None:
            why = f"{title}. Argus couldn't tell where the value comes from. If a visitor can choose it, this is a hole."
        else:
            where = "on this line" if value.line == line else f"on line {value.line}"
            why = f"{title}. The value comes from the visitor {where} ({value.said})."
            if value.checked:
                why += " Something checks it on the way, so look at whether that check is enough."
        self.found[(line, kind)] = Finding(
            title=title, severity=severity, category=category, detector=f"follow:{kind}", file=self.rel, line=line,
            evidence=source[:200], description=why, fix=fix, cwe=cwe, confidence="medium" if sure else "low",
            metadata={"from_line": value.line} if value is not None else {})

    # -- SQL ---------------------------------------------------------------- #
    def _piece(self, pos: int, start: int, end: int) -> tuple[int, int]:
        """The whole joined-up text a value is part of."""
        code = self.code
        a, depth = pos, 0
        while a > start:
            ch = code[a - 1]
            if ch in ")]":
                depth += 1
            elif ch in "([":
                if depth:
                    depth -= 1
                else:
                    name = re.search(r"([\w$]*)\s*$", code[max(start, a - 40):a - 1])
                    if ch == "[" or (name and name.group(1) and name.group(1) not in ("sprintf", "format", "concat", "append", "implode", "join")
                                     and name.group(1) not in self.g.clears):
                        break
                    a -= 1
                    continue
            elif ch == "," and not depth and not re.search(r"(?:sprintf|format)\s*\([^()]*$", code[start:a - 1]):
                break
            a -= 1
        b, depth = pos, 0
        while b < end:
            ch = code[b]
            if ch in "([":
                depth += 1
            elif ch in ")]":
                if not depth:
                    if b + 1 < end and code[b + 1:b + 8].lstrip().startswith((".", "+")):
                        b += 1
                        continue
                    break
                depth -= 1
            elif ch == "," and not depth:
                break
            b += 1
        return a, b

    def _sql_at(self, start: int, end: int) -> int | None:
        """Where SQL starts in a piece of code, if the piece is SQL."""
        words, first = [], None
        for m in _LITERAL.finditer(self.raw, start, end):
            if self.code[m.start()] != self.raw[m.start()]:
                continue
            first = m.start() if first is None else first
            words.append(m.group()[1:-1])
        if first is None:
            m = re.search(r"<<[<~-]?.*?\n", self.raw[start:end])
            if m:
                first, words = start + m.start(), [self.raw[start + m.end():end]]
        return first if first is not None and _SQL.match(" x ".join(words)) else None

    def sql(self, step: _Step, env: dict[str, _Value], typed: dict[str, bool], building: set[str]) -> None:
        raw = self.raw[step.start:step.end]
        if not re.search(r"(?i)\b(?:select|insert|update|delete|replace|drop|alter|create|call)\b", raw):
            return
        # The query may well be written inside the call that runs it.
        for hit in self.uses(step.start, step.end, env, lambda pos: self._piece(pos, step.start, step.end)[0]):
            if "sql" in hit.value.safe and ("sql-bare" in hit.value.safe or not self._bare(hit.pos)):
                continue
            a, b = self._piece(hit.pos, step.start, step.end)
            at = self._sql_at(a, b)
            if at is not None and at < hit.pos + 1:
                self.report("sql", at, hit.value)
        # A value we can't trace, joined into SQL.
        if _MIGRATION.search(self.rel):
            return
        for m in self.g.name.finditer(self.code, step.start, step.end):
            name = m.group()
            if name in env or name in self.harmless or _PIECE.search(name.lstrip("$@")) or name in _KEYWORDS or not self._joined(m.start(), m.end()):
                continue
            if self.lang == "Java" and not typed.get(name, False):
                continue
            tail = self.code[m.end():m.end() + 40]
            if _PIECE.search(re.match(r"[\w.\->\[\]'\"$]*", tail).group()) or self.g.after_harmless.match(self.code, m.end()):
                continue
            calls = self._around(m.start(), step.start)
            a, b = self._piece(m.start(), step.start, step.end)
            inner = [n for n, at in calls if at >= a and n]
            if any(n not in self.g.passes or "sql" in self.g.clears.get(n, ()) for n in inner):
                continue
            if re.search(r"\(\s*(?:int|integer|float)\s*\)\s*$", self.code[max(a, m.start() - 12):m.start()]):
                continue
            at = self._sql_at(a, b)
            if at is not None and at < m.start():
                self.report("sql", at, None, sure=False)

    def _bare(self, pos: int) -> bool:
        """Whether a value is put into SQL with no quotes around it."""
        before = re.sub(r"[\"']\s*[.+]\s*$", "", self.raw[max(0, pos - 60):pos].rstrip("{"))
        return bool(re.search(r"(?i)(?:\w\s*(?:=|<|>|\bin\s*\()|\b(?:limit|by|offset))\s*$", before)) and before != "" and not re.search(
            r"\$\w+\s*=\s*$", before)

    def _joined(self, start: int, end: int) -> bool:
        """Whether a name is joined into a string rather than passed beside one."""
        before, after = self.code[max(0, start - 12):start].rstrip(), self.code[end:end + 30].lstrip()
        if self.lang == "PHP":
            return before.endswith(".") or after.startswith(".") or self._in_string(start)
        if self.lang == "Ruby":
            return self.raw[max(0, start - 2):start] == "#{" or before.endswith(("+", "<<")) or after.startswith("+")
        return before.endswith("+") or after.startswith("+")

    def _in_string(self, pos: int) -> bool:
        prev = self.raw[max(0, pos - 1):pos]
        return prev not in ("", "(", ",", " ", ".", "=", "!") or bool(re.search(r"[\"'\w=%]\s*'?\{?$", self.raw[max(0, pos - 4):pos])) or (
            prev == " " and self.code[max(0, pos - 2):pos].isspace() and not self.raw[max(0, pos - 2):pos].isspace()
            and self.raw[pos - 2] not in "(,.=!?:&|<>")

    # -- the walk ------------------------------------------------------------ #
    def _read_once(self) -> None:
        env: dict[str, _Value] = {}
        typed: dict[str, bool] = {}  # Java: name -> can hold any text
        building: dict[str, int] = {}  # variables that hold SQL, and where it starts
        stack: list[tuple[dict, dict, dict]] = []
        shows_text = False  # Java: what this method returns is the page
        fixed: list[dict[str, _Value]] = []  # what to put back when a branch ends
        for step in _steps(self.code, self.lang):
            held: dict[str, _Value] = {}
            code = self.code[step.start:step.end]
            if code.strip():
                header = step.closes == "{"
                fresh = self._function(step, code, header, env, typed)
                if fresh is not None:
                    if header:
                        stack.append((env, typed, building, shows_text))
                        fixed.append({})
                    env, typed, building, shows_text = fresh
                    self.function_at = step.start
                    self.harmless = set()
                    continue
                if (header or self.lang == "Ruby") and re.match(
                        r"\s*(?:else\s*)?(?:if|elseif|elsif|unless|while|switch|match)\b|.*\b(?:if|unless)\b", code.lstrip("}) ")):
                    held = self._checks(code, step, env)
                self._hand_over(step, env)
                if "parse_url" in code:
                    for m in re.finditer(r"\bparse_url\s*\(\s*(\$\w+)", code):
                        if m.group(1) in env:
                            env[m.group(1)].checked = True
                self._sinks(step, code, env)
                self.sql(step, env, typed, set(building))
                self._assign(step, code, env, typed, building, len(stack))
                if self.lang == "Java" and shows_text and (m := re.match(r"\s*return\b", code)):
                    for hit in self.uses(step.start + m.end(), step.end, env):
                        if "xss" not in hit.value.safe:
                            self.report("xss", hit.pos, hit.value)
                if self.lang == "Java" and re.match(r"\s*return\b", code) and re.search(r"\"redirect:\"\s*\+", self.raw[step.start:step.end]):
                    for hit in self.uses(step.start, step.end, env):
                        if "redirect" not in hit.value.safe:
                            self.report("redirect", hit.pos, hit.value)
            if step.closes == "{":
                stack.append((env, typed, building, shows_text))
                fixed.append(held)
            elif step.closes == "}" and stack:
                env, typed, building, shows_text = stack.pop()
                for name, was in fixed.pop().items():
                    if name in env and env[name].safe == ALL:
                        env[name] = was

    def _function(self, step: _Step, code: str, header: bool, env: dict, typed: dict):
        """A new function starts here: what it knows at its first line."""
        if self.lang == "Ruby":
            m = re.match(r"\s*(?:private\s+|protected\s+)?def\s+(?:self\.)?(\w+[?!]?)[ (]*([^)\n]*)", code)
            return (self._given(m.group(1), re.findall(r"(?:^|,)\s*[*&]*(\w+)", m.group(2))), {}, {}, False) if m else None
        if not header:
            return None
        if self.lang == "PHP":
            m = re.search(r"\bfunction\s*&?\s*(\w*)\s*\((.*)|\bfn\s*\(", code, re.S)
            if not m:
                return None
            if not m.group(1):  # a closure sees what is around it
                return dict(env), {}, {}, False
            return self._given(m.group(1), re.findall(r"(\$\w+)\s*(?==|,|\))", m.group(2))), {}, {}, False
        m = self._java_header(code)
        if not m:
            return None
        kind, name, first, last = m
        raw = self.raw[step.start:step.end]
        route = bool(re.search(r"@(?:Get|Post|Put|Delete|Patch|Request)Mapping\b|@(?:GET|POST|PUT|DELETE|Path)\b", code))
        new_env: dict[str, _Value] = {}
        new_typed: dict[str, bool] = {}
        names: list[str] = []
        for s, e in _args(self.code, step.start + first, step.start + last):
            part = self.code[s:e].strip()
            bound = re.search(_BOUND, part)
            plain = re.sub(r"@\w+(?:\s*\([^()]*\))?\s*", "", part).strip()
            p = re.match(r"(.+?)\s+(\w+)$", plain, re.S)
            names.append(p.group(2) if p else "")
            if not p or _NUMBER_TYPE.match(p.group(1)):
                continue
            new_typed[p.group(2)] = bool(re.match(r"(?:final\s+)?(?:String|Object|CharSequence|T)\b", p.group(1)))
            if (bound or (route and not _FRAMEWORK_TYPE.match(p.group(1)))) and not re.match(r"Multipart|FilePart", p.group(1)):
                new_env[p.group(2)] = _Value(self.line(e - 1), p.group(2))
        text = route and re.search(r"\b(?:String|ResponseEntity<String>|Object)\s*$", kind) and (
            "@ResponseBody" in raw or re.search(r"@RestController\b", self.code)) and not re.search(r"(?i)produces\s*=[^)]*json", raw)
        return {**self._given(name, names), **new_env}, new_typed, {}, bool(text)

    @staticmethod
    def _java_header(code: str) -> tuple[str, str, int, int] | None:
        """(return type, name, where the parameters start and end) of a method."""
        end = re.search(r"\)\s*(?:throws\s+[\w.,\s]+)?$", code)
        if not end:
            return None
        i, depth = end.start(), 0
        while i >= 0:
            depth += {")": 1, "(": -1}.get(code[i], 0)
            if not depth:
                break
            i -= 1
        before = re.search(r"([\w<>\[\],.?]+)\s+(\w+)\s*$", code[max(0, i - 160):max(0, i)])
        if not before or re.search(r"\b(?:new|return|else|if|for|while|switch|catch|synchronized|try)\b", before.group()):
            return None
        return before.group(1), before.group(2), i + 1, end.start()

    # -- from one function to another in the same file ------------------------ #
    def _given(self, function: str, names: list[str]) -> dict[str, _Value]:
        self.params[function] = names
        return {n: replace(self.handed[function, n], depth=0) for n in names if (function, n) in self.handed}

    def _hand_over(self, step: _Step, env: dict[str, _Value]) -> None:
        for m in re.finditer(r"(?<!new )(?<![\w$])(\w+[?!]?)\s*\(", self.code[step.start:step.end]):
            names = self.params.get(m.group(1))
            if not names or m.group(1) in self.g.passes:
                continue
            for name, (a, b) in zip(names, _args(self.code, step.start + m.end(), step.end), strict=False):
                for hit in self.uses(a, b, env)[:1]:
                    old = self.handed.get((m.group(1), name))
                    if old is None or not old.safe <= hit.value.safe:
                        self.handed[m.group(1), name] = replace(
                            hit.value, safe=hit.value.safe & old.safe if old else hit.value.safe, via=frozenset())

    def _checks(self, code: str, step: _Step, env: dict[str, _Value]) -> dict[str, _Value]:
        """Notice checks on a value. Returns what to forget again after the branch."""
        held: dict[str, _Value] = {}
        for m in self.g.name.finditer(self.code, step.start, step.end):
            known = env.get(m.group())
            if not known:
                continue
            if _SURE_CHECK.search(code):
                known.safe = ALL
            elif _SOME_CHECK.search(code):
                known.checked = True
            elif step.closes == "{" and _IS_FIXED.match(self.raw, m.end(), step.end):
                for name, value in list(env.items()):
                    if (name == m.group() or m.group() in value.via) and name not in held:
                        held[name] = value
                        env[name] = replace(value, safe=ALL)
        return held

    def _sinks(self, step: _Step, code: str, env: dict[str, _Value]) -> None:
        if not env and not self.g.source.search(self.raw, step.start, step.end):
            return  # nothing here comes from a visitor
        for sink in self.g.sinks:
            for m in sink.call.finditer(self.code, step.start, step.end):
                args = _args(self.code, m.end(), step.end)
                if sink.arg is not None:
                    args = args[sink.arg:sink.arg + 1]
                for a, b in args:
                    self._arrives(sink, m.start(), a, b, env)
        if self.lang == "PHP":
            for m in re.finditer(r"\b(?:echo|print)\b(?!\s*\w+\s*\()|\becho\b|" + _ECHO, code):
                self._shown(step.start + m.end(), step.end, env)
            for m in re.finditer(r"\b(?:include|require)(?:_once)?\b", code):
                self._arrives(_Sink("include", m.re), step.start + m.start(), step.start + m.end(), step.end, env)
            m = re.search(r"\bheader\s*\(", code)
            if m and re.search(r"(?i)header\s*\(\s*['\"]\s*location\s*:", self.raw[step.start:step.end]):
                self._arrives(_Sink("redirect", m.re, 0, True), step.start + m.start(), step.start + m.end(), step.end, env)
            m = re.search(r"\bcurl_setopt\s*\(", code)
            if m and "CURLOPT_URL" in code:
                self._arrives(_Sink("ssrf", m.re, 0, True), step.start + m.start(), step.start + m.end(), step.end, env)
            if "move_uploaded_file" in code and not self.names_upload_checked:
                for hit in self.uses(step.start + code.index("move_uploaded_file") + 19, step.end, env):
                    self.report("upload", hit.pos, hit.value)
        elif _ECHO in code:
            self._shown(step.start + code.index(_ECHO) + 1, step.end, env)
        if self.lang == "Ruby" and ".html_safe" in code:
            at = step.start + code.index(".html_safe")
            for hit in self.uses(step.start, at, env):
                if "xss" not in hit.value.safe:
                    self.report("xss", hit.pos, hit.value)
        if self.lang in ("PHP", "Ruby"):
            for m in re.finditer(r"`[^`]*`|%x[({\[].*?[)}\]]", self.code[step.start:step.end], re.S):
                for hit in self.uses(step.start + m.start(), step.start + m.end(), env):
                    if "cmd" not in hit.value.safe:
                        self.report("cmd", hit.pos, hit.value)

    def _shown(self, start: int, end: int, env: dict[str, _Value]) -> None:
        for hit in self.uses(start, end, env):
            if "xss" not in hit.value.safe:
                self.report("xss", hit.pos, hit.value)

    def _arrives(self, sink: _Sink, at: int, a: int, b: int, env: dict[str, _Value]) -> None:
        for hit in self.uses(a, b, env):
            if sink.kind in hit.value.safe:
                continue
            if sink.head and not self._is_head(a, hit.pos):
                continue
            if not self._matters(sink.kind, at, a, b):
                return
            self.report(sink.kind, at, hit.value)
            return

    def _matters(self, kind: str, at: int, a: int, b: int) -> bool:
        """What else has to be true for a value to do harm there."""
        if kind == "xxe" and self.lang == "Java":
            return bool(_XML_READER.search(self.raw)) and not _XML_GUARD.search(self.raw, self.function_at, b)
        if self.lang == "Ruby":
            if kind == "sql":  # where(name: value) is passed separately
                return not re.match(r"\s*\{?\s*(?:[\w.]+:(?!:)|[\"'][\w.]+[\"']\s*(?:=>|:)|:\w+\s*=>)", self.raw[a:b])
            if kind == "redirect":
                return not re.search(r"allow_other_host:\s*false|only_path:\s*true", self.raw[at:self.raw.find("\n", b) if "\n" in self.raw[b:] else None])
        return True

    def _is_head(self, start: int, pos: int) -> bool:
        """Whether a value decides the host: nothing but a scheme comes before it."""
        before = "".join(re.findall(r"[^\s\"'.+(#{},]+", self.raw[start:pos]))
        before = re.sub(r"(?i)^location:?|^https?:/*$|^CURLOPT_URL|^\$\w+CURLOPT_URL|^(?:URI|parse|new|URL|String|valueOf|trim|url:?|host:?)+$", "", before)
        return before in ("", "$ch", "http://", "https://") or bool(re.fullmatch(r"(?i)https?:/*", before))

    _ASSIGN = {
        "PHP": re.compile(r"^[\s)]*(?:(?:if|while|elseif)\s*\(+\s*!?\s*)?(?:(?:static|global|public|private|protected)\s+)?"
                          r"(\$this->\w+|\$\w+)(?:\s*\[[^\]]*\])*\s*(\.=|\?\?=|=(?![=>]))"),
        "Java": re.compile(r"^\s*(?:(?:final|static|private|public|protected)\s+)*(?:([A-Z][\w.]*(?:<[^=;]*>)?(?:\[\])?|int|long|var|byte\[\]|boolean|double)\s+)?"
                           r"(\w+)\s*(\+=|=(?!=))"),
        "Ruby": re.compile(r"^[\s;]*(@{0,2}[a-z_]\w*)(?:\s*\[[^\]]*\])?\s*(\+=|<<|\|\|=|=(?![=~>]))"),
    }

    def _assign(self, step: _Step, code: str, env: dict[str, _Value], typed: dict[str, bool],
                building: dict[str, int], depth: int) -> None:
        loop = {"PHP": r"\bforeach\s*\((?P<of>.+?)\s+as\s+(?:(?P<k>\$\w+)\s*=>\s*)?&?(?P<v>\$\w+)",
                "Java": r"\bfor\s*\(\s*(?:final\s+)?[\w<>\[\]]+\s+(?P<v>\w+)\s*:\s*(?P<of>.+)\)",
                "Ruby": r"^\s*(?P<of>.+?)\.(?:each|map|each_with_index|collect)\s*(?:do|\{)\s*\|(?P<v>\w+)"}[self.lang]
        if m := re.search(loop, code, re.S):
            hits = self.uses(step.start + m.start("of"), step.start + m.end("of"), env)
            if hits:
                for name in ("k", "v"):
                    if m.groupdict().get(name):
                        env[m.group(name)] = _Value(hits[0].value.line, hits[0].value.said, hits[0].value.safe, depth)
            return
        m = self._ASSIGN[self.lang].match(code)
        if not m:
            if self.lang == "Java" and (m := re.match(r"\s*(\w+)\s*\.\s*(?:append|add|put|addAll|insert)\s*\(", code)):
                hits = self.uses(step.start + m.end(), step.end, env)
                if hits:
                    self._joins(m.group(1), hits, building, step)
                    env.setdefault(m.group(1), _Value(hits[0].value.line, hits[0].value.said, hits[0].value.safe, depth))
            return
        kind = m.group(1) if self.lang == "Java" else None
        name, op = (m.group(2), m.group(3)) if self.lang == "Java" else (m.group(1), m.group(2))
        start = step.start + m.end()
        if kind:
            typed[name] = kind.startswith(("String", "Object", "var", "CharSequence"))
            if _NUMBER_TYPE.match(kind):
                env.pop(name, None)
                return
        adds = op in (".=", "+=", "<<")
        if not adds:
            (self.harmless.add if _HARMLESS.search(self.code[start:step.end]) else self.harmless.discard)(name)
            at = self._sql_at(start, step.end)
            if at is not None:
                building[name] = at
            elif name in building and depth <= 0:
                building.pop(name, None)
        hits = self.uses(start, step.end, env)
        if self.lang in ("PHP", "Java") and hits and re.search(r"[\"'][^\"']*</?[a-z]\w*[ >]", self.raw[start:step.end]):
            for hit in hits:  # a piece of page put together by hand
                if "xss" not in hit.value.safe and self._joined(hit.pos, hit.pos + len(hit.value.said)):
                    self.report("xss", hit.pos, hit.value)
        if hits:
            safe = frozenset.intersection(*(h.value.safe for h in hits))
            if adds and name in env:
                safe &= env[name].safe
            if adds:
                self._joins(name, hits, building, step)
            env[name] = _Value(hits[0].value.line, hits[0].value.said, safe, depth, any(h.value.checked for h in hits),
                               frozenset().union(*(h.value.via for h in hits)))
        elif not adds and name in env and depth <= env[name].depth:
            env.pop(name)

    def _joins(self, name: str, hits: list[_Hit], building: dict[str, int], step: _Step) -> None:
        if name in building:
            for hit in hits:
                if "sql" not in hit.value.safe and not re.search(r"\?\s*['\"]?\s*$", self.raw[step.start:hit.pos]):
                    self.report("sql", hit.pos, hit.value)


_WORTH_READING: dict[str, Callable[[str], bool]] = {
    "PHP": lambda t: "$" in t,
    "Java": lambda t: bool(re.search(r"(?i)request|@\w*(?:Param|Mapping|Path)|select |insert |update |delete ", t)),
    "Ruby": lambda t: bool(re.search(r"params|cookies|request\.|#\{", t)),
}


def follow(rel: str, lang: str, text: str) -> list[Finding]:
    """What a visitor's values reach in one PHP, Java or Ruby file."""
    if lang not in LANGS or not _WORTH_READING[lang](text):
        return []
    return _Reader(rel, lang, text).read()
