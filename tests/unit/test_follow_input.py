"""Following a visitor's value through PHP, Java and Ruby."""

from __future__ import annotations

import pytest

from argus.compliance import compliance_for
from argus.layers import worth_checking
from argus.scanner.follow_input import KINDS, follow
from argus.scanner.rules_builtin import scan_rules


def kinds(lang: str, code: str, rel: str = "") -> list[tuple[str, int, str]]:
    rel = rel or {"PHP": "a.php", "Java": "src/A.java", "Ruby": "app/a.rb"}[lang]
    return sorted((f.detector.split(":")[1], f.line, f.confidence) for f in follow(rel, lang, code))


def php(*lines: str) -> list:
    return kinds("PHP", "<?php\n" + "\n".join(lines))


def java(body: str, params: str = "HttpServletRequest request", extra: str = "", kind: str = "void") -> list:
    return kinds("Java", f"@Controller\nclass A {{\n@GetMapping(\"/x\")\npublic {kind} x({params}) {{\n{body}\n}}\n{extra}\n}}\n")


def ruby(*lines: str) -> list:
    return kinds("Ruby", "def show\n" + "\n".join(lines) + "\nend\n")


@pytest.mark.parametrize("code, kind", [
    ("$q = \"SELECT * FROM users WHERE id = '\" . $_GET['id'] . \"'\";", "sql"),
    ("$q = \"SELECT * FROM users WHERE id = '{$_GET['id']}'\";", "sql"),
    ("shell_exec('ping ' . $_POST['ip']);", "cmd"),
    ("$out = `ping {$_GET['ip']}`;", "cmd"),
    ("include($_GET['page']);", "include"),
    ("include $_GET['page'] . '.php';", "include"),
    ("echo 'Hello ' . $_GET['name'];", "xss"),
    ("eval($_POST['code']);", "code"),
    ("unserialize($_COOKIE['cart']);", "deser"),
    ("header('Location: ' . $_GET['to']);", "redirect"),
    ("readfile('files/' . $_GET['f']);", "path"),
    ("$c = curl_init($_GET['url']);", "ssrf"),
    ("$x = simplexml_load_string($_POST['xml'], 'SimpleXMLElement', LIBXML_NOENT);", "xxe"),
    ("$html .= '<b>' . $request->input('name') . '</b>';", "xss"),
])
def test_php_holes(code, kind):
    assert [k for k, _, sure in php(code) if sure == "medium"] == [kind]


@pytest.mark.parametrize("code", [
    "$id = (int) $_GET['id']; $q = \"SELECT * FROM users WHERE id = $id\";",
    "$id = intval($_GET['id']); $q = \"SELECT * FROM users WHERE id = $id\";",
    "$q = $db->prepare('SELECT * FROM users WHERE id = ?'); $q->execute([$_GET['id']]);",
    "$n = mysqli_real_escape_string($db, $_GET['n']); $q = \"SELECT * FROM users WHERE name = '$n'\";",
    "echo htmlspecialchars($_GET['name']);",
    "shell_exec('ping ' . escapeshellarg($_GET['ip']));",
    "readfile('files/' . basename($_GET['f']));",
    "if (!in_array($_GET['p'], $pages)) { exit; } $p = 1; include 'a.php';",
    "$p = $_GET['p']; if (!in_array($p, $pages)) { exit; } include $p;",
    "$p = $_GET['p']; if ($p == 'home') { include $p . '.php'; }",
    "if (isset($_GET['name'])) { echo 'hello'; }",
    "echo $_GET['a'] == 1 ? 'yes' : 'no';",
    "header('Location: /users/' . $_GET['id']);",
    "// echo $_GET['name'];",
    "echo 'use $_GET here';",
    "$x = simplexml_load_string($_POST['xml']);",
])
def test_php_that_is_fine(code):
    assert php(code) == []


def test_escaping_without_quotes_does_not_help():
    assert ("sql", 3, "medium") in php("$id = mysqli_real_escape_string($db, $_GET['id']);",
                                       "$q = \"SELECT * FROM users WHERE id = $id\";")


def test_the_branch_check_ends_with_the_branch():
    assert php("$p = $_GET['p'];", "if ($p == 'home') {", "include $p;", "}", "include $p;") == [("include", 6, "medium")]


def test_php_pages_and_functions():
    page = "<h1>\n<?= $_GET['q'] ?>\n</h1>\n<?php echo htmlspecialchars($_GET['q']); ?>\nshell_exec($_GET['x'])\n"
    assert kinds("PHP", page) == [("xss", 2, "medium")]
    # A value stays inside its function, unless the function is handed it.
    assert php("function a() { $x = $_GET['x']; }", "function b() { echo $x; }") == []
    assert php("function show($t) {", "echo $t;", "}", "show($_GET['t']);") == [("xss", 3, "medium")]
    assert php("function show($t) {", "echo $t;", "}", "show(htmlspecialchars($_GET['t']));") == []


def test_sql_from_a_value_nobody_can_trace_is_only_worth_checking():
    found = follow("a.php", "PHP", "<?php\nfunction one($name) {\n$q = \"SELECT * FROM users WHERE name = '$name'\";\n}\n")
    assert [(f.line, worth_checking(f)) for f in found] == [(3, True)]
    # Table names and the like can't be passed any other way.
    assert php("function one($table) {", "$q = \"SELECT * FROM $table\";", "}") == []


def test_a_file_name_kept_from_an_upload():
    code = "$to = 'uploads/' . $_FILES['f']['name']; move_uploaded_file($_FILES['f']['tmp_name'], $to);"
    assert "upload" in [k for k, *_ in php(code)]
    assert "upload" not in [k for k, *_ in php("$ext = pathinfo($_FILES['f']['name'], PATHINFO_EXTENSION);", code)]


@pytest.mark.parametrize("code, kind", [
    ('String id = request.getParameter("id"); String q = "SELECT * FROM users WHERE id = \'" + id + "\'";', "sql"),
    ('Runtime.getRuntime().exec("ping " + request.getParameter("ip"));', "cmd"),
    ('File f = new File("/data/" + request.getParameter("f"));', "path"),
    ('response.getWriter().println("Hi " + request.getParameter("n"));', "xss"),
    ('response.sendRedirect(request.getParameter("to"));', "redirect"),
    ('new URL(request.getParameter("u")).openStream();', "ssrf"),
    ('byte[] raw = Base64.getDecoder().decode(request.getParameter("c")); new ObjectInputStream(new ByteArrayInputStream(raw));', "deser"),
    ('parser.parseExpression(request.getParameter("e"));', "expr"),
    ('StringBuilder sql = new StringBuilder("SELECT * FROM users WHERE n = \'"); sql.append(request.getParameter("n"));', "sql"),
])
def test_java_holes(code, kind):
    assert [k for k, _, sure in java(code) if sure == "medium"] == [kind]


@pytest.mark.parametrize("code, params", [
    ('String q = "SELECT * FROM users WHERE id = " + id;', "@RequestParam int id"),
    ('PreparedStatement p = c.prepareStatement("SELECT * FROM users WHERE n = ?"); p.setString(1, n);', "@RequestParam String n"),
    ('System.out.println("Hi " + n);', "@RequestParam String n"),
    ('if (!allowed.contains(u)) { return; } response.sendRedirect(u);', "@RequestParam String u"),
    ('response.sendRedirect("/users/" + n);', "@RequestParam String n"),
    ('URL u = new URL(n); String host = u.getHost();', "@RequestParam String n"),
])
def test_java_that_is_fine(code, params):
    assert java(code, params) == []


def test_java_route_values_and_helpers():
    helper = 'private void load(String f) {\nnew File(f);\n}'
    assert java("load(name);", "@PathVariable String name", helper) == [("path", 8, "medium")]
    assert java("load(name);", "Model name", helper) == []


def test_java_xml_parsers():
    code = 'SAXReader reader = new SAXReader(); {} reader.read(request.getInputStream());'
    assert [k for k, *_ in java(code.replace("{}", ""))] == ["xxe"]
    guard = 'reader.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);'
    assert java(code.replace("{}", guard)) == []


@pytest.mark.parametrize("code, kind", [
    ('User.where("name = \'#{params[:name]}\'")', "sql"),
    ("User.order(params[:sort])", "sql"),
    ("system(\"ping #{params[:ip]}\")", "cmd"),
    ("`ping #{params[:ip]}`", "cmd"),
    ("eval(params[:code])", "code"),
    ("Marshal.load(Base64.decode64(cookies[:cart]))", "deser"),
    ("redirect_to params[:to]", "redirect"),
    ("send_file \"files/#{params[:f]}\"", "path"),
    ("Net::HTTP.get(URI.parse(params[:url]))", "ssrf"),
    ("render html: params[:name].html_safe", "xss"),
    ("User.new(params[:user].permit!)", "assign"),
])
def test_ruby_holes(code, kind):
    assert {k for k, _, sure in ruby(code) if sure == "medium"} == {kind}


@pytest.mark.parametrize("code", [
    "User.where(name: params[:name])",
    "User.where('name = ?', params[:name])",
    "User.find(params[:id])",
    "User.where(\"id = #{params[:id].to_i}\")",
    "redirect_to user_path(params[:id])",
    "redirect_to params[:to], allow_other_host: false",
    "system('ping', '-c', '1', 'localhost') if params[:go]",
    "system(\"ping #{params[:ip].shellescape}\")",
    "# eval(params[:code])",
    "path = request.fullpath.present? ? root_url(url: request.fullpath) : root_url; redirect_to path",
    "User.new(params.require(:user).permit(:name))",
])
def test_ruby_that_is_fine(code):
    assert ruby(code) == []


def test_every_kind_has_a_compliance_tag():
    assert [k for k, about in KINDS.items() if not compliance_for(about[3])] == []


def test_strange_files_do_not_break_it():
    for lang in ("PHP", "Java", "Ruby"):
        for text in ("", "<?php", "$_GET[", "params[", "((((" * 500, "}" * 500, "<<<EOT\n$_GET", "\"" * 301, "`#{params", "<?= $_GET['a']"):
            follow("x", lang, f"{text}\nrequest params $x")


def test_scan_reports_one_finding_per_hole_and_skips_tests(tmp_path):
    (tmp_path / "app").mkdir()
    (tmp_path / "tests").mkdir()
    code = "<?php\nDB::select(\"select * from users where id = {$_GET['id']}\");\n"
    for folder in ("app", "tests"):
        (tmp_path / folder / "a.php").write_text(code, encoding="utf-8")
    found = [(f.detector, f.file, f.confidence) for f in scan_rules(tmp_path) if f.cwe == "CWE-89" and f.file.startswith("app")]
    assert found == [("follow:sql", "app/a.php", "medium")]
    assert not [f for f in scan_rules(tmp_path) if f.detector.startswith("follow") and f.file.startswith("tests")]
