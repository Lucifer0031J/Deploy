"""Generate a synthetic CustomerOne demo patch package (safe dummy values only) and run DeployGuard."""

import hashlib
import io
import zipfile
from pathlib import Path

from deployguard.cli import main as cli_main


def _make_jar(entries: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, content in entries.items():
            zf.writestr(name, content.encode("utf-8") if isinstance(content, str) else content)
    return buf.getvalue()


def build_demo(base_dir: Path) -> None:
    pkg = base_dir / "sample_data" / "customerone_REL-2026-123"
    baseline = base_dir / "sample_data" / "customerone_prod_baseline"

    def write(root: Path, rel: str, content) -> None:
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            p.write_bytes(content)
        else:
            p.write_text(content, encoding="utf-8")

    # Approved public web assets
    write(pkg, "index.html", "<!doctype html><html><head><title>CustomerOne</title></head><body>Portal</body></html>\n")
    write(pkg, "css/theme.css", "body { font-family: system-ui, sans-serif; color: #0F172A; }\n")
    write(pkg, "js/app.js", 'var apiEndpoint = "https://bank.example.com/customerone/api";\nconsole.log(sessionToken);\n')
    write(pkg, "login.jsp", "<%-- Server-side comment --%>\n<!-- TODO remove demo user admin/Admin@123 -->\n<html><body>Sign In</body></html>\n")
    write(pkg, "test.jsp", "<html><body>Diagnostic test page</body></html>\n")
    write(pkg, "images/logo.png", b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01")
    write(pkg, "images/badge.svg", '<svg xmlns="http://www.w3.org/2000/svg"><script>/* demo */</script><rect width="10" height="10"/></svg>\n')

    # Unapproved public extensions (caught by STRICT WHITELIST!)
    write(pkg, "reports/customer_statement.pdf", b"%PDF-1.4\n% synthetic sample pdf\n")
    write(pkg, "reports/daily_tx.jrxml", "<jasperReport name='daily_tx'><queryString>SELECT * FROM tx</queryString></jasperReport>\n")
    write(pkg, "notes/release-notes.txt", "CustomerOne REL-2026-123 internal release notes\n")
    write(pkg, "web.xml", "<web-app><!-- misplaced outside WEB-INF --></web-app>\n")

    # Backup files (public & protected)
    write(pkg, "login.jsp_26_backup", "<%@ page language='java' %><% // raw JSP source backup %>\n")
    write(pkg, "WEB-INF/web.xml.old", "<web-app><session-config><session-timeout>1440</session-timeout></session-config></web-app>\n")

    # Protected configuration files
    hex_plain = "DemoProdPass1234".encode("ascii").hex().upper()  # 32 hex of printable ASCII
    hex_unique = "7e9c11a4f02b8d55c319ea0247bf812d"  # non-printable simulated ciphertext
    write(pkg, "WEB-INF/web.xml", "<web-app><session-config><session-timeout>20</session-timeout></session-config></web-app>\n")
    write(
        pkg,
        "META-INF/context.xml",
        f'<Context>\n  <Resource name="jdbc/ProdDB" auth="Container" username="appuser" password="{hex_plain}" />\n</Context>\n',
    )
    write(
        pkg,
        "WEB-INF/classes/application.properties",
        "\n".join(
            [
                "database.url=jdbc:oracle:thin:@db-prod:1521/PROD",
                "database.username=appuser",
                "mail.password=",
                "proxy.password=${IT_KMU_PROXY_PASS}",
                "jwt.secret=DemoClearTextJwtSecretValue!",
                f"api.secret={hex_unique}",
                "logging.level.root=DEBUG",
                "allowedOrigins=*",
                "upload.dir=/app/tomcat/customerone/webapps/customerone/uploads",
                "",
            ]
        ),
    )

    # Baseline prod config for redacted diff demonstration
    write(
        baseline,
        "WEB-INF/classes/application.properties",
        "\n".join(
            [
                "database.url=jdbc:oracle:thin:@db-prod:1521/PROD",
                "database.username=appuser",
                "mail.password=",
                "proxy.password=${IT_KMU_PROXY_PASS}",
                "logging.level.root=INFO",
                "allowedOrigins=https://bank.example.com",
                "upload.dir=/app/customerone/secure/uploads",
                "",
            ]
        ),
    )

    # Keystore (valid protected format -> NEEDS REVIEW + not-scanned contents)
    write(pkg, "WEB-INF/keystore/app.p12", b"\x30\x82\x00\x20synthetic-p12-placeholder")

    # Third-party JAR (cannot edit directly -> NEEDS REVIEW)
    vendor_jar = _make_jar(
        {
            "META-INF/MANIFEST.MF": "Manifest-Version: 1.0\nImplementation-Vendor: Example OpenSource Foundation\n",
            "org/example/defaults.properties": "sample.api.password=VendorDefaultSample99\n",
            "org/example/Client.class": b"\xca\xfe\xba\xbe\x00\x00\x00\x34" + b"\x00" * 64,
        }
    )
    write(pkg, "WEB-INF/lib/vendor-framework-3.1.jar", vendor_jar)

    # First-party JAR (editable -> FAIL)
    ysp_jar = _make_jar(
        {
            "META-INF/MANIFEST.MF": "Manifest-Version: 1.0\nImplementation-Vendor: Yalamanchili Payments\n",
            "com/ysp/customerone/service.properties": "partner.client.secret=FirstPartyDemoSecret88!\n",
            "com/ysp/customerone/Service.class": b"\xca\xfe\xba\xbe\x00\x00\x00\x34" + b"\x00" * 32,
        }
    )
    write(pkg, "WEB-INF/lib/ysp-customerone-core-1.4.jar", ysp_jar)

    # SHA-256 manifest for root files (matching!)
    manifest_lines = []
    for p in sorted(pkg.rglob("*")):
        if p.is_file():
            digest = hashlib.sha256(p.read_bytes()).hexdigest()
            rel = p.relative_to(pkg).as_posix()
            manifest_lines.append(f"{digest}  {rel}")
    manifest_file = base_dir / "sample_data" / "customerone_REL-2026-123.sha256"
    manifest_file.write_text("\n".join(manifest_lines) + "\n", encoding="utf-8")

    # Run DeployGuard!
    rc = cli_main(
        [
            "scan",
            str(pkg),
            "--app",
            "CustomerOne",
            "--ref",
            "REL-2026-123",
            "--env",
            "Production",
            "--reviewer",
            "Release & AMS Team",
            "--manifest",
            str(manifest_file),
            "--baseline",
            str(baseline),
            "--out-dir",
            str(base_dir / "sample_reports"),
            "--csv",
        ]
    )
    print(f"Demo scan exited with code {rc} (expected 2 = DO NOT DEPLOY).")


if __name__ == "__main__":
    build_demo(Path(__file__).resolve().parent)
