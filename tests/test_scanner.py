"""检测模块的单元测试。

用假的响应对象代替真实 HTTP 请求，只验证判定逻辑本身。
端到端验证另见 testlab/vuln_server.py。

运行:
    python -m pytest tests/ -v
    或
    python tests/test_scanner.py
"""

import os
import sys
import unittest
from unittest.mock import MagicMock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scanner.base import make_finding, SEVERITY_ORDER
from scanner.headers import check_security_headers
from scanner.cookies import check_cookies, _parse_set_cookie
from utils.report import calculate_risk, generate_report, _assign_ids


def make_response(headers=None, set_cookies=None):
    """构造一个最小的假 response，只带检测需要的字段。"""
    resp = MagicMock()
    resp.headers = headers or {}
    resp.url = "http://example.com/"

    raw_cookies = set_cookies or []
    resp.raw.headers.getlist = lambda name: raw_cookies if name == "Set-Cookie" else []
    return resp


def severities(findings):
    return {f["name"]: f["severity"] for f in findings}


class TestBase(unittest.TestCase):
    def test_make_finding_defaults(self):
        f = make_finding("headers", "测试项", "HIGH", "描述")
        self.assertEqual(f["severity"], "HIGH")
        self.assertEqual(f["evidence"], "")
        self.assertEqual(f["recommendation"], "")
        self.assertEqual(f["module_name"], "HTTP 安全响应头")

    def test_invalid_severity_rejected(self):
        with self.assertRaises(ValueError):
            make_finding("headers", "测试项", "Critical", "描述")

    def test_severity_order(self):
        self.assertGreater(SEVERITY_ORDER["HIGH"], SEVERITY_ORDER["MEDIUM"])
        self.assertGreater(SEVERITY_ORDER["MEDIUM"], SEVERITY_ORDER["LOW"])
        self.assertGreater(SEVERITY_ORDER["LOW"], SEVERITY_ORDER["INFO"])


class TestHeaders(unittest.TestCase):
    def test_all_missing_on_https(self):
        """HTTPS 站点五个头全缺，检查分级是否与设计一致。"""
        findings = check_security_headers({}, url="https://example.com/")
        got = severities(findings)
        self.assertEqual(got["缺少 Content-Security-Policy"], "MEDIUM")
        self.assertEqual(got["缺少 Strict-Transport-Security"], "MEDIUM")
        self.assertEqual(got["缺少 X-Frame-Options"], "MEDIUM")
        self.assertEqual(got["缺少 X-Content-Type-Options"], "LOW")
        self.assertEqual(got["缺少 Referrer-Policy"], "LOW")

    def test_hsts_downgraded_on_http(self):
        """HTTP 站点缺 HSTS 应降为 INFO，因为该头对 HTTP 无意义。"""
        findings = check_security_headers({}, url="http://example.com/")
        got = severities(findings)
        self.assertEqual(got["缺少 Strict-Transport-Security"], "INFO")

    def test_all_present_no_findings(self):
        headers = {
            "Content-Security-Policy": "default-src 'self'",
            "Strict-Transport-Security": "max-age=31536000",
            "X-Frame-Options": "DENY",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
        }
        self.assertEqual(check_security_headers(headers, url="https://x.com/"), [])

    def test_weak_csp_flagged(self):
        """CSP 存在但含 unsafe-inline，应报 LOW。"""
        findings = check_security_headers(
            {
                "Content-Security-Policy": "default-src 'self'; script-src 'unsafe-inline'",
                "Strict-Transport-Security": "max-age=1",
                "X-Frame-Options": "DENY",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "no-referrer",
            },
            url="https://x.com/",
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["name"], "CSP 策略过宽")
        self.assertEqual(findings[0]["severity"], "LOW")


class TestCookies(unittest.TestCase):
    def test_parse_set_cookie(self):
        name, attrs = _parse_set_cookie("sessionid=abc; Path=/; HttpOnly; SameSite=Lax")
        self.assertEqual(name, "sessionid")
        self.assertIn("httponly", attrs)
        self.assertEqual(attrs["samesite"], "Lax")
        self.assertEqual(attrs["path"], "/")

    def test_parse_secure_flag_without_value(self):
        """Secure 是没有值的标志位，解析时不能崩。"""
        name, attrs = _parse_set_cookie("sid=x; Secure")
        self.assertEqual(name, "sid")
        self.assertIn("secure", attrs)

    def test_session_cookie_missing_httponly_is_high(self):
        resp = make_response(set_cookies=["sessionid=abc; Path=/"])
        findings = check_cookies(resp, url="http://x.com/")
        got = severities(findings)
        self.assertEqual(got["Cookie sessionid 缺少 HttpOnly"], "HIGH")

    def test_non_session_cookie_missing_httponly_is_medium(self):
        """主题偏好类 Cookie 不是会话凭证，降为中危。"""
        resp = make_response(set_cookies=["theme=dark; Path=/"])
        findings = check_cookies(resp, url="http://x.com/")
        got = severities(findings)
        self.assertEqual(got["Cookie theme 缺少 HttpOnly"], "MEDIUM")

    def test_secure_is_medium_only_on_https(self):
        resp = make_response(set_cookies=["sessionid=abc; HttpOnly; SameSite=Lax"])
        http_f = check_cookies(resp, url="http://x.com/")
        https_f = check_cookies(resp, url="https://x.com/")
        self.assertEqual(severities(http_f)["Cookie sessionid 缺少 Secure"], "INFO")
        self.assertEqual(severities(https_f)["Cookie sessionid 缺少 Secure"], "MEDIUM")

    def test_no_set_cookie_header(self):
        resp = make_response(set_cookies=[])
        self.assertEqual(check_cookies(resp), [])


class TestReport(unittest.TestCase):
    def test_risk_picks_highest(self):
        findings = [
            {"severity": "LOW"},
            {"severity": "HIGH"},
            {"severity": "INFO"},
        ]
        self.assertEqual(calculate_risk(findings), "HIGH")

    def test_empty_findings_is_info(self):
        self.assertEqual(calculate_risk([]), "INFO")

    def test_ids_are_sequential_per_module(self):
        findings = [
            make_finding("headers", "A", "LOW", ""),
            make_finding("headers", "B", "LOW", ""),
            make_finding("cookies", "C", "LOW", ""),
        ]
        _assign_ids(findings)
        self.assertEqual(findings[0]["id"], "HEA-001")
        self.assertEqual(findings[1]["id"], "HEA-002")
        self.assertEqual(findings[2]["id"], "COO-001")

    def test_findings_sorted_by_severity(self):
        findings = [
            make_finding("headers", "低危", "LOW", ""),
            make_finding("headers", "高危", "HIGH", ""),
            make_finding("headers", "中危", "MEDIUM", ""),
        ]
        report = generate_report("http://x.com/", 200, findings)
        order = [f["name"] for f in report["findings"]]
        self.assertEqual(order, ["高危", "中危", "低危"])

    def test_summary_counts(self):
        findings = [
            make_finding("headers", "A", "HIGH", ""),
            make_finding("headers", "B", "MEDIUM", ""),
            make_finding("headers", "C", "MEDIUM", ""),
        ]
        report = generate_report("http://x.com/", 200, findings)
        self.assertEqual(report["summary"]["total"], 3)
        self.assertEqual(report["summary"]["high"], 1)
        self.assertEqual(report["summary"]["medium"], 2)
        self.assertEqual(report["overall_risk"], "HIGH")


if __name__ == "__main__":
    unittest.main(verbosity=2)