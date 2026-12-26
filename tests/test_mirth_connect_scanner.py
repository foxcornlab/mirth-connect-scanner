import json, os, sys, tempfile, threading, unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import mirth_connect_scanner as s

def g(product, version, **posture):
    return s.grade(product, s.parse_version(version), posture)

class Grade(unittest.TestCase):
    def test_exposed_all_preconditions(self):
        per, _ = g("mirth", "4.5.2", default_password="unchanged", api_exposure="exposed", rbac="missing")
        self.assertEqual(per["CVE-2026-128050"], "VULNERABLE_EXPOSED")
    def test_posture_closed_never_patched(self):
        per, _ = g("mirth", "4.5.2", default_password="changed", api_exposure="exposed", rbac="missing")
        self.assertEqual(per["CVE-2026-128050"], "NOT_EXPOSED")
        self.assertNotEqual(s.overall(per), "PATCHED")
    def test_rbac_closes_mirth_only(self):
        per, _ = g("mirth", "4.6.0", default_password="unchanged", api_exposure="exposed", rbac="configured")
        self.assertEqual(per["CVE-2026-128050"], "NOT_EXPOSED")
        per, _ = g("bridgelink", "26.3.0", default_password="unchanged", api_exposure="exposed", rbac="configured")
        self.assertEqual(per["CVE-2026-128050"], "VULNERABLE_EXPOSED")
    def test_unknown_posture_vulnerable(self):
        per, _ = g("oie", "4.6.0")
        self.assertEqual(per["CVE-2026-128050"], "VULNERABLE")
    def test_fixed_versions(self):
        for product, version in (("mirth", "4.7.0"), ("bridgelink", "26.3.1"), ("oie", "4.6.1")):
            per, _ = g(product, version)
            self.assertEqual(per["CVE-2026-128050"], "PATCHED", product)
    def test_mirth_470_never_clean_overall(self):
        per, _ = g("mirth", "4.7.0", deployment="docker-official", keystore_rotated="no", password_policy="unset")
        self.assertEqual(per["CVE-2026-128061"], "VULNERABLE")
        self.assertEqual(per["CVE-2026-128062"], "VULNERABLE")
        self.assertEqual(s.overall(per), "VULNERABLE")
    def test_mirth_471_companions_still_open(self):
        per, _ = g("mirth", "4.7.1", deployment="package", password_policy="set")
        self.assertEqual(per["CVE-2026-128050"], "PATCHED")
        self.assertEqual(per["CVE-2026-128061"], "NOT_AFFECTED")
        self.assertEqual(per["CVE-2026-128062"], "MITIGATED")
    def test_mirth_above_471_unknown_fix(self):
        per, _ = g("mirth", "4.7.2", deployment="docker-official")
        self.assertEqual(per["CVE-2026-128061"], "UNKNOWN")
        self.assertEqual(per["CVE-2026-128062"], "UNKNOWN")
    def test_bridgelink_clean_at_fix(self):
        per, _ = g("bridgelink", "26.3.1")
        self.assertEqual(s.overall(per), "PATCHED")
    def test_oie_companion_dispute_carried(self):
        per, notes = g("oie", "4.6.0")
        self.assertEqual(per["CVE-2026-128061"], "POSSIBLE")
        self.assertTrue(any("CVE record silent" in n for n in notes))
    def test_latest_trap_note(self):
        _, notes = g("mirth", "4.5.2")
        self.assertTrue(any("latest pull is not a fix" in n for n in notes))
    def test_bad_input_unknown(self):
        per, _ = s.grade("nope", None)
        self.assertEqual(set(per.values()), {"UNKNOWN"})
    def test_properties_policy(self):
        with tempfile.NamedTemporaryFile("w", suffix=".properties", delete=False) as fh:
            fh.write("password.minlength=14\npassword.minupper=1\nkeystore.password=secret\n")
            path = fh.name
        try:
            props = s.read_properties(path)
            self.assertEqual(props["password_policy"], "set")
            self.assertNotIn("secret", json.dumps(props))
        finally:
            os.unlink(path)
    def test_properties_unset(self):
        with tempfile.NamedTemporaryFile("w", suffix=".properties", delete=False) as fh:
            fh.write("password.minlength=0\n")
            path = fh.name
        try:
            self.assertEqual(s.read_properties(path)["password_policy"], "unset")
        finally:
            os.unlink(path)
    def test_log_hunt(self):
        with tempfile.NamedTemporaryFile("w", delete=False) as fh:
            fh.write("mcservice spawned cmd.exe whoami\nauto.c3pool.org\nclean line\n")
            path = fh.name
        try:
            hits = s.hunt_logs(path)
            self.assertEqual(hits["mcservice"], 1)
            self.assertEqual(hits["auto.c3pool.org"], 1)
        finally:
            os.unlink(path)
    def test_probe_presence_only(self):
        seen = []
        class H(BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append(self.path)
                body = b"<title>Mirth Connect Administrator</title>"
                self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers()
                self.wfile.write(body)
            def log_message(self, *a): pass
        srv = HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            probe = s.probe_url(f"http://127.0.0.1:{srv.server_port}")
            self.assertEqual(probe["markers"], ["Mirth Connect"])
            self.assertEqual(seen, ["/"])  # one plain GET, no login attempt
        finally:
            srv.shutdown()
    def test_cli_exit_codes(self):
        self.assertEqual(s.main(["--product", "bridgelink", "--version", "26.3.1"]), 0)
        self.assertEqual(s.main(["--product", "mirth", "--version", "4.5.2",
                                 "--default-password", "unchanged", "--api-exposure", "exposed",
                                 "--rbac", "missing"]), 1)
        self.assertEqual(s.main(["--product", "mirth", "--version", "4.7.2"]), 2)
    def test_inventory(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            json.dump([{"product": "oie", "version": "4.6.1", "instance": "lab"}], fh)
            path = fh.name
        try:
            self.assertEqual(s.main(["--inventory-json", path, "--json"]), 0)
        finally:
            os.unlink(path)

if __name__ == "__main__":
    unittest.main()
