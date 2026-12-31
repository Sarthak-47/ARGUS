"""Settings, crypto and templates in PHP, Java and Ruby projects."""

from __future__ import annotations

import pytest

from argus.compliance import compliance_for
from argus.scanner.rules_builtin import scan_rules
from argus.scanner.rules_server import SERVER_RULES


def scan(tmp_path, name: str, text: str) -> list[tuple[str, int, str]]:
    path = tmp_path / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return [(f.detector.split(":", 1)[1], f.line, f.confidence) for f in scan_rules(tmp_path)]


@pytest.mark.parametrize("name, code, rule", [
    ("a.php", "curl_setopt($c, CURLOPT_SSL_VERIFYPEER, false);", "server-tls-off"),
    ("a.rb", "http.verify_mode = OpenSSL::SSL::VERIFY_NONE", "server-tls-off"),
    ("A.java", "builder.setSSLHostnameVerifier(NoopHostnameVerifier.INSTANCE);", "server-tls-off"),
    ("a.php", "$hash = md5($password);", "server-password-hash"),
    ("a.rb", "self.digest = Digest::MD5.hexdigest(password)", "server-password-hash"),
    ("A.java", 'Cipher.getInstance("DES/CBC/PKCS5Padding");', "server-weak-cipher"),
    ("A.java", 'Cipher.getInstance("AES");', "server-weak-cipher"),
    ("a.php", "$token = md5(uniqid());", "server-random"),
    ("A.java", "mapper.enableDefaultTyping();", "java-open-typing"),
    ("A.java", "@Select(\"select * from users where name = '${name}'\")", "java-mybatis-raw"),
    ("a.jsp", "<p>${param.name}</p>", "jsp-param-raw"),
    ("resources/views/a.blade.php", "{!! $post->body !!}", "server-raw-output"),
    ("app/views/a.html.erb", "<%= raw @post.body %>", "server-raw-output"),
    ("A.java", "http.csrf().disable();", "server-csrf-off"),
    ("a.rb", "skip_before_action :verify_authenticity_token", "server-csrf-off"),
    ("a.rb", "attributes = params[:user].permit!", "rails-permit-all"),
    ("config/app.php", "'debug' => true,", "server-debug-on"),
    ("info.php", "phpinfo();", "php-info-page"),
])
def test_found(tmp_path, name, code, rule):
    assert rule in [r for r, *_ in scan(tmp_path, name, code + "\n")]


@pytest.mark.parametrize("name, code", [
    ("a.php", "curl_setopt($c, CURLOPT_SSL_VERIFYPEER, true);"),
    ("a.php", "$key = md5($url);"),
    ("a.php", "$hash = password_hash($password, PASSWORD_DEFAULT);"),
    ("A.java", 'Cipher.getInstance("AES/GCM/NoPadding");'),
    ("A.java", "@Select(\"select * from users where name = #{name}\")"),
    ("a.jsp", "<c:out value=\"${param.name}\"/>"),
    ("resources/views/a.blade.php", "{{ $post->body }} {!! csrf_field() !!}"),
    ("config/app.php", "'debug' => env('APP_DEBUG', false),"),
    ("tests/a.php", "$token = md5(uniqid());"),
])
def test_fine(tmp_path, name, code):
    assert scan(tmp_path, name, code + "\n") == []


def test_mybatis_mapper(tmp_path):
    xml = ("<mapper namespace=\"a.B\">\n<!-- <select id=\"x\">select ${a}</select> -->\n<select id=\"a\">\n"
           "select * from users where name = '${name}'\n</select>\n<select id=\"b\">\n"
           "select * from users where id = #{id} order by ${column}\n</select>\n</mapper>\n")
    assert scan(tmp_path, "src/main/resources/UserMapper.xml", xml) == [
        ("java-mybatis-raw", 4, "medium"), ("java-mybatis-raw", 7, "low")]
    assert scan(tmp_path / "other", "pom.xml", "<project><version>${v}</version></project>") == []


def test_spring_management_pages(tmp_path):
    assert scan(tmp_path / "a", "application.properties", "a=1\nmanagement.endpoints.web.exposure.include=*\n") == [
        ("spring-actuator-open", 2, "medium")]
    yml = "management:\n  endpoints:\n    web:\n      exposure:\n        include: {}\n"
    assert len(scan(tmp_path / "b", "application.yml", yml.format('"*"'))) == 1
    assert scan(tmp_path / "c", "application.yml", yml.format("health,info")) == []


def test_a_rails_secret_is_not_repeated(tmp_path):
    secret = "ab12" * 12
    scan(tmp_path, "config/initializers/secret_token.rb", f"App.config.secret_key_base = '{secret}'\n")
    found = [f for f in scan_rules(tmp_path) if f.detector == "rule:rails-secret-literal"]
    assert len(found) == 1 and secret not in found[0].evidence


def test_every_rule_has_a_compliance_tag():
    assert [r["id"] for r in SERVER_RULES if not compliance_for(r["cwe"])] == []
