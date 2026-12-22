"""Comprehensive test suite for YSP DeployGuard."""

import io
import json
import os
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from deployguard.cli import main as cli_main
from deployguard.config import ExceptionRule, Policy, load_exceptions, load_policy
from deployguard.reporter_html import render_html_report
from deployguard.scanner import DeploymentScanner


def _make_jar_bytes(entries: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, content in entries.items():
            data = content.encode("utf-8") if isinstance(content, str) else content
            zf.writestr(name, data)
    return buf.getvalue()


class TestDeployGuard(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def _write(self, rel: str, content) -> Path:
        p = self.root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            p.write_bytes(content)
        else:
            p.write_text(content, encoding="utf-8")
        return p

    def test_clean_package_ready_to_deploy(self):
        self._write("index.html", "<!doctype html><html><body>Welcome</body></html>")
        self._write("css/app.css", "body { color: #111; }")
        self._write("js/app.js", "function greet(name) { return 'Hello ' + name; }")
        self._write("login.jsp", "<%-- server comment with password word is fine --%><html><body>Login</body></html>")
        self._write("images/logo.png", b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")
        self._write(
            "WEB-INF/web.xml",
            "<web-app><session-config><session-timeout>20</session-timeout></session-config></web-app>",
        )
        self._write(
            "WEB-INF/classes/application.properties",
            "database.url=jdbc:oracle:thin:@db-prod:1521/PROD\ndatabase.username=appuser\ndatabase.password=\napi.key=${EXT_API_KEY}\n",
        )
        report = DeploymentScanner(load_policy(), app_name="CleanApp", deployment_ref="REL-001").scan(str(self.root))
        self.assertEqual(report.summary.decision, "READY TO DEPLOY")
        self.assertEqual(report.summary.score, 100)
        self.assertEqual(report.summary.grade, "A")
        self.assertEqual(report.summary.active_findings, 0)
        self.assertEqual(report.summary.public_files_flagged, 0)
        # Binary image should be honestly tracked in not_scanned
        self.assertTrue(any(n.reason_category == "Binary Asset" for n in report.not_scanned))

    def test_public_whitelist_not_blacklist(self):
        # Approved
        self._write("index.html", "<h1>Hi</h1>")
        self._write("style.css", "h1{}")
        self._write("app.js", "var x = 1;")
        self._write("home.jsp", "<html></html>")
        self._write("img/pic.png", b"\x89PNG\r\n\x1a\n")
        # Anything NOT on whitelist MUST be flagged
        self._write("doc/statement.pdf", b"%PDF-1.4 fake")
        self._write("notes.txt", "release notes")
        self._write("misc.customext", "surprise")
        self._write("Makefile", "all:")
        self._write("data.json", '{"ok": true}')
        self._write("web.xml", "<web-app/>")
        self._write("report.jrxml", "<jasperReport/>")
        self._write("archive.zip", b"PK\x05\x06" + b"\x00" * 18)
        self._write("app.js.map", "{}")

        report = DeploymentScanner(load_policy(), app_name="WLTest").scan(str(self.root))
        flagged_paths = {
            f.file_path for f in report.findings if f.category in ("ext_allowlist", "reports_pdf") and f.status == "FAIL"
        }
        for expected in [
            "doc/statement.pdf",
            "notes.txt",
            "misc.customext",
            "Makefile",
            "data.json",
            "web.xml",
            "report.jrxml",
            "archive.zip",
            "app.js.map",
        ]:
            self.assertIn(expected, flagged_paths, f"Expected whitelist violation for {expected}")
        self.assertEqual(report.summary.decision, "DO NOT DEPLOY")

    def test_strict_ciso_profile_reviews_images(self):
        self._write("index.html", "<h1>Hi</h1>")
        self._write("img/logo.png", b"\x89PNG\r\n\x1a\n")
        report = DeploymentScanner(load_policy(profile="strict-ciso"), app_name="StrictApp").scan(str(self.root))
        self.assertEqual(report.summary.decision, "NEEDS REVIEW")
        self.assertTrue(any(f.rule_id == "PUB-EXT-REGISTER-CHECK" for f in report.findings))

    def test_backup_files_public_and_protected(self):
        self._write("login.jsp_26_backup", "<% String sql='select *'; %>")
        self._write("js/app.js.bak", "var x=1;")
        self._write("css/site.css~", "body{}")
        self._write("login_2026_backup.jsp", "<html></html>")
        self._write("WEB-INF/web.xml.old", "<web-app/>")

        report = DeploymentScanner(load_policy()).scan(str(self.root))
        bak_hits = {f.file_path: f for f in report.findings if f.category == "backup_files"}
        self.assertIn("login.jsp_26_backup", bak_hits)
        self.assertEqual(bak_hits["login.jsp_26_backup"].severity, "CRITICAL")
        self.assertIn("js/app.js.bak", bak_hits)
        self.assertIn("css/site.css~", bak_hits)
        self.assertIn("login_2026_backup.jsp", bak_hits)
        self.assertIn("WEB-INF/web.xml.old", bak_hits)
        self.assertEqual(bak_hits["WEB-INF/web.xml.old"].severity, "MEDIUM")

    def test_third_party_vs_first_party_jar_handling(self):
        self._write("index.html", "<h1>OK</h1>")
        third_party = _make_jar_bytes(
            {
                "META-INF/MANIFEST.MF": "Manifest-Version: 1.0\nImplementation-Vendor: Apache Example\n",
                "org/vendor/default.properties": "service.password=VendorSamplePass99\n",
                "org/vendor/Util.class": b"\xca\xfe\xba\xbe\x00\x00\x00\x34",
            }
        )
        self._write("WEB-INF/lib/vendor-sdk-1.2.jar", third_party)

        # Case 1: Only third-party JAR sensitive property -> NEEDS REVIEW (not DO NOT DEPLOY!)
        r1 = DeploymentScanner(load_policy()).scan(str(self.root))
        self.assertEqual(r1.summary.decision, "NEEDS REVIEW")
        self.assertEqual(r1.summary.jars_third_party, 1)
        self.assertEqual(r1.summary.jars_first_party, 0)
        self.assertEqual(r1.summary.editable_fail_findings, 0)
        self.assertEqual(r1.summary.third_party_jar_findings, 1)
        tp_finding = r1.findings[0]
        self.assertFalse(tp_finding.editable)
        self.assertEqual(tp_finding.status, "NEEDS_REVIEW")
        # Ensure raw secret is NOT leaked!
        self.assertNotIn("VendorSamplePass99", json.dumps(r1.to_dict()))
        # Ensure .class is honestly tracked as not scanned
        self.assertTrue(any(n.reason_category == "Bytecode" for n in r1.not_scanned))

        # Case 2: Add first-party JAR with secret -> DO NOT DEPLOY!
        first_party = _make_jar_bytes(
            {
                "META-INF/MANIFEST.MF": "Manifest-Version: 1.0\nImplementation-Vendor: Yalamanchili Payments\n",
                "config/app.properties": "db.password=RealFirstPartySecret12!\n",
            }
        )
        self._write("WEB-INF/lib/payments-core-2.0.jar", first_party)
        r2 = DeploymentScanner(load_policy()).scan(str(self.root))
        self.assertEqual(r2.summary.decision, "DO NOT DEPLOY")
        self.assertEqual(r2.summary.jars_first_party, 1)
        self.assertGreaterEqual(r2.summary.editable_fail_findings, 1)
        self.assertNotIn("RealFirstPartySecret12!", json.dumps(r2.to_dict()))

    def test_hex32_decode_reuse_and_redaction(self):
        # 16 printable ASCII bytes encoded as 32 hex chars
        hex_plain = "MyProdPass123456".encode("ascii").hex().upper()
        # Non-printable unique 32 hex (simulated ciphertext)
        hex_cipher = "8fa104e2c91b7305d2f809ac13e4b702"
        # Reused 32 hex across two keys
        hex_reused = "91b204e2c91b7305d2f809ac13e4b7ff"

        self._write(
            "WEB-INF/classes/db.properties",
            f"db.password={hex_plain}\napi.secret={hex_cipher}\nsvc.a.key={hex_reused}\nsvc.b.token={hex_reused}\n",
        )
        report = DeploymentScanner(load_policy(), mode="config").scan(str(self.root))
        rule_ids = {f.rule_id for f in report.findings}
        self.assertIn("SEC-HEX32-PLAINTEXT", rule_ids)
        self.assertIn("SEC-HEX32-VERIFY", rule_ids)
        self.assertIn("SEC-HEX32-REUSE", rule_ids)
        self.assertEqual(report.summary.decision, "DO NOT DEPLOY")

        serialized = json.dumps(report.to_dict())
        html_out = render_html_report(report)
        for secret in (hex_plain, hex_cipher, hex_reused, "MyProdPass123456"):
            self.assertNotIn(secret, serialized, f"RAW SECRET LEAKED IN JSON: {secret}")
            self.assertNotIn(secret, html_out, f"RAW SECRET LEAKED IN HTML: {secret}")

    def test_client_side_and_svg_and_config_redflags(self):
        self._write("test.jsp", "<!-- TODO remove test user admin/Admin123 --><html></html>")
        self._write("js/client.js", 'var apiSecret = "8fa104e2c91b7305d2f809ac13e4b702";\nconsole.log(token);\nvar url = "https://10.20.30.40:8443/api";\n')
        self._write("img/evil.svg", '<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>')
        self._write(
            "WEB-INF/classes/application.properties",
            "logging.level.root=DEBUG\ntrustAll=true\nmanagement.endpoints.web.exposure.include=*\nallowedOrigins=*\nupload.dir=/app/tomcat/customerone/webapps/customerone/uploads\n",
        )
        report = DeploymentScanner(load_policy()).scan(str(self.root))
        rules = {f.rule_id for f in report.findings}
        self.assertIn("CLIENT-TEST-PAGE", rules)
        self.assertIn("CLIENT-HTML-COMMENT", rules)
        self.assertIn("SEC-CLIENT-SECRET", rules)
        self.assertIn("CLIENT-CONSOLE-SENSITIVE", rules)
        self.assertIn("CLIENT-INTERNAL-IP", rules)
        self.assertIn("CLIENT-SVG-ACTIVE", rules)
        self.assertIn("CFG-DEBUG-LOG", rules)
        self.assertIn("CFG-TLS-BYPASS", rules)
        self.assertIn("CFG-ACTUATOR-OPEN", rules)
        self.assertIn("CFG-CORS-WILDCARD", rules)
        self.assertIn("RUN-PUBLIC-STORAGE", rules)

    def test_private_keys_and_keystores(self):
        self._write("WEB-INF/keys/server.key", "dummy")
        self._write("WEB-INF/keys/bundle.pem", "-----BEGIN RSA PRIVATE KEY-----\nMIIEfake\n-----END RSA PRIVATE KEY-----\n")
        self._write("WEB-INF/keys/app.p12", b"\x30\x82\x00\x10fake")
        report = DeploymentScanner(load_policy()).scan(str(self.root))
        rules = {f.rule_id for f in report.findings}
        self.assertIn("KEY-PROHIBITED-FORMAT", rules)
        self.assertIn("KEY-PEM-PRIVATE", rules)
        self.assertIn("KEY-KEYSTORE-VERIFY", rules)
        self.assertTrue(any(n.reason_category == "Encrypted/Protected" for n in report.not_scanned))

    def test_zip_slip_detection_without_extraction(self):
        arc = self.root / "evil.war"
        with zipfile.ZipFile(arc, "w") as zf:
            zf.writestr("../../conf/server.xml", "<Server/>")
            zf.writestr("index.html", "<h1>hi</h1>")
        report = DeploymentScanner(load_policy()).scan(str(arc))
        self.assertTrue(any(f.rule_id == "INT-ZIP-SLIP" for f in report.findings))
        self.assertEqual(report.summary.decision, "DO NOT DEPLOY")

    def test_manifest_verification_and_baseline_diff(self):
        import hashlib
        base = self.root / "baseline"
        pkg = self.root / "pkg"
        (base / "WEB-INF").mkdir(parents=True)
        (pkg / "WEB-INF").mkdir(parents=True)
        (base / "WEB-INF/app.properties").write_text("db.url=jdbc:oracle:@prod:1521/PROD\ndb.password=oldpass\n", encoding="utf-8")
        (pkg / "WEB-INF/app.properties").write_text("db.url=jdbc:oracle:@prod:1521/PROD\ndb.password=newSuperSecretValue\n", encoding="utf-8")
        bad_hash = "0" * 64
        manifest = self.root / "manifest.sha256"
        manifest.write_text(f"{bad_hash}  WEB-INF/app.properties\n", encoding="utf-8")

        report = DeploymentScanner(
            load_policy(), manifest_path=str(manifest), baseline_path=str(base)
        ).scan(str(pkg))
        self.assertEqual(report.summary.manifest_status, "FAILED")
        self.assertTrue(any(f.rule_id == "INT-MANIFEST-MISMATCH" for f in report.findings))
        self.assertEqual(len(report.config_diffs), 1)
        # Ensure diff lines strictly redact secrets!
        diff_blob = "\n".join(report.config_diffs[0].diff_lines)
        self.assertNotIn("newSuperSecretValue", diff_blob)
        self.assertNotIn("oldpass", diff_blob)

    def test_exceptions_active_and_expired(self):
        jar = _make_jar_bytes({"vendor/test.properties": "api.password=VendorDefault123\n"})
        self._write("WEB-INF/lib/vendor-lib.jar", jar)

        active = [
            ExceptionRule(
                rule_id="JAR-SEC-CLEARTEXT",
                path_pattern="*vendor-lib.jar!/vendor/test.properties",
                reason="Confirmed unused vendor fixture",
                approved_by="Nelby Joseph",
                approval_ref="EXC-100",
                expires_on="2099-12-31",
            )
        ]
        expired = [{"rule_id": "BAK-STRONG", "path_pattern": "*.bak", "expires_on": "2020-01-01"}]
        report = DeploymentScanner(load_policy(), exceptions=active, expired_exceptions=expired).scan(str(self.root))
        self.assertEqual(report.summary.decision, "READY TO DEPLOY")
        self.assertEqual(report.summary.suppressed_findings, 1)
        self.assertEqual(len(report.warnings), 1)

    def test_html_report_structure_and_offline(self):
        self._write("index.html", "<h1>App</h1>")
        self._write("report.pdf", b"%PDF-1.4")
        report = DeploymentScanner(load_policy(), app_name="CustomerOne", deployment_ref="REL-2026-99").scan(str(self.root))
        html_out = render_html_report(report)
        self.assertIn("DO NOT DEPLOY", html_out)
        self.assertIn('id="hashesDropdown"', html_out)
        self.assertIn("What WAS Scanned", html_out)
        self.assertIn("What Was NOT Scanned", html_out)
        self.assertIn("Mandatory Production Deployment Security Checklist", html_out)
        self.assertNotIn("https://cdn.", html_out)
        self.assertNotIn("<script src=", html_out)
        self.assertNotIn("<link rel=\"stylesheet\"", html_out)

    def test_dates_unnecessary_protected_exts_and_jrxml_folder(self):
        # Dated filenames (all should be flagged as NEEDS_REVIEW / backup_files)
        self._write("login_2026-12-22.jsp", "<html></html>")
        self._write("login_22122026.jsp", "<html></html>")
        self._write("login_221226.jsp", "<html></html>")
        self._write("login_22Dec2026.jsp", "<html></html>")
        self._write("2026-12-22_home.html", "<html></html>")
        self._write("login_Dec2026.jsp", "<html></html>")
        self._write("login_copy.jsp", "<html></html>")
        self._write("login_final.jsp", "<html></html>")
        # Legitimate files that MUST NOT trigger false positives
        self._write("js/jquery-3.7.1.min.js", "/* jquery */")
        self._write("images/may_banner.png", b"\x89PNG\r\n\x1a\n")
        # Unnecessary extensions inside WEB-INF (YSP Sec. 4.5 cmd #3)
        self._write("WEB-INF/dump.sql", "SELECT 1;")
        self._write("WEB-INF/debug.log", "info")
        self._write("WEB-INF/old_build.zip", b"PK\x05\x06" + b"\x00" * 18)
        self._write("WEB-INF/reports/invoice.jrxml", "<jasperReport/>")
        # Public jrxml folder (YSP Sec. 10.1)
        self._write("reports/jrxml/empty.html", "<html></html>")
        # test.user config red flag (YSP Table 6-1)
        self._write("WEB-INF/classes/app.properties", "test.user=admin\n")

        report = DeploymentScanner(load_policy()).scan(str(self.root))
        by_path = {}
        for f in report.findings:
            by_path.setdefault(f.file_path, []).append(f.rule_id)

        for dated in (
            "login_2026-12-22.jsp",
            "login_22122026.jsp",
            "login_221226.jsp",
            "login_22Dec2026.jsp",
            "2026-12-22_home.html",
            "login_Dec2026.jsp",
        ):
            self.assertIn("BAK-DATED-NAME", by_path.get(dated, []), f"Expected BAK-DATED-NAME on {dated}")

        self.assertIn("BAK-STRONG", by_path.get("login_copy.jsp", []))
        self.assertIn("BAK-INDICATOR", by_path.get("login_final.jsp", []))

        # No false positives on legitimate filenames
        self.assertNotIn("js/jquery-3.7.1.min.js", by_path)
        self.assertNotIn("images/may_banner.png", by_path)

        # Protected folder checks (YSP Sec. 4.5 & 10.1)
        self.assertIn("PROT-UNNECESSARY-EXT", by_path.get("WEB-INF/dump.sql", []))
        self.assertIn("PROT-UNNECESSARY-EXT", by_path.get("WEB-INF/debug.log", []))
        self.assertIn("PROT-UNNECESSARY-EXT", by_path.get("WEB-INF/old_build.zip", []))
        self.assertIn("PROT-REPORT-VERIFY", by_path.get("WEB-INF/reports/invoice.jrxml", []))

        # Public jrxml folder & test.user
        self.assertIn("PUB-JRXML-FOLDER", by_path.get("reports/jrxml/", []))
        self.assertIn("CFG-TEST-DEMO", by_path.get("WEB-INF/classes/app.properties", []))

    def test_cli_exit_codes(self):
        self._write("index.html", "<h1>Clean</h1>")
        out_dir = self.root / "out"
        rc_clean = cli_main(["scan", str(self.root), "--out-dir", str(out_dir), "--csv"])
        self.assertEqual(rc_clean, 0)

        self._write("leak.txt", "hello")
        rc_fail = cli_main(["scan", str(self.root), "--out-dir", str(out_dir)])
        self.assertEqual(rc_fail, 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
