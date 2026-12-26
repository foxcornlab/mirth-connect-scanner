#!/usr/bin/env python3
"""Detection-only triage for Mirth Connect / BridgeLink / Open Integration
Engine CVE-2026-128050 (+ companions CVE-2026-128061, CVE-2026-128062).

Grades an operator-supplied product/version plus posture inputs per CVE.
Never attempts a default login, never creates a channel, never sends a
payload. Optional --url does one plain GET / for presence markers only;
it never affects the grade. --properties reads a local mirth.properties
for password-policy keys only (values of secrets are never printed).
"""
import argparse, json, re, sys, urllib.request, urllib.error

CVES = {
    "CVE-2026-128050": {"cvss": "9.8 (3.1) / 9.3 (4.0)", "flaw": "default admin credentials, channel-script RCE (CWE-1392)",
                        "status": "exploited in the wild from 2026-12-02 (Unit 42, reported 2026-12-22); VulnCheck KEV; NOT in CISA KEV as of 2026-12-26"},
    "CVE-2026-128061": {"cvss": "6.4 (3.1) / 7.1 (4.0)", "flaw": "default keystore credentials not randomised (CWE-522)",
                        "status": "not in CISA KEV as of 2026-12-26"},
    "CVE-2026-128062": {"cvss": "6.5 (3.1) / 6.9 (4.0)", "flaw": "no default password length/complexity requirements (CWE-521)",
                        "status": "not in CISA KEV as of 2026-12-26"},
}
PRODUCTS = {  # fixed version for CVE-2026-128050
    "mirth":      {"name": "NextGen Mirth Connect", "fixed": (4, 7, 0)},
    "bridgelink": {"name": "Innovar BridgeLink", "fixed": (26, 3, 1)},
    "oie":        {"name": "Open Integration Engine", "fixed": (4, 6, 1)},
}
HUNT = ["mcservice", "cmd.exe", "powershell", "whoami", "mirth.properties",
        "auto.c3pool.org", "xmrig", ".aws/credentials", "id_rsa"]

def parse_version(text):
    if not text:
        return None
    m = re.search(r"(\d+)\.(\d+)(?:\.(\d+))?", str(text))
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))

def grade(product, version, posture=None):
    """Return (per_cve dict, notes list). posture keys default to unknown."""
    p = {"default_password": "unknown", "api_exposure": "unknown", "rbac": "unknown",
         "deployment": "unknown", "keystore_rotated": "unknown",
         "password_policy": "unknown", "channel_scripting": "unknown"}
    p.update(posture or {})
    notes = []
    if product not in PRODUCTS or version is None:
        return {c: "UNKNOWN" for c in CVES}, ["supply --product mirth|bridgelink|oie and a parseable --version"]
    fixed = PRODUCTS[product]["fixed"]
    v = version
    out = {}

    # CVE-2026-128050: default admin credentials
    if v >= fixed:
        out["CVE-2026-128050"] = "PATCHED"
        if product == "mirth" and p["channel_scripting"] == "enabled":
            notes.append("4.7.0+ disables channel scripting by default; it was re-enabled here - audit who can create channels")
        notes.append("patched is not clean: exploitation began 2026-12-02, audit channels, users and harvested keys")
    else:
        closed = []
        if p["default_password"] == "changed":
            closed.append("default admin password changed")
        if p["api_exposure"] == "internal":
            closed.append("API port not network-exposed")
        if product == "mirth" and p["rbac"] == "configured":
            closed.append("RBAC extension limits API privileges")
        if closed:
            out["CVE-2026-128050"] = "NOT_EXPOSED"
            notes.append("posture closes the known path (" + "; ".join(closed) + ") - NOT_EXPOSED, never PATCHED; still upgrade")
        elif (p["default_password"] == "unchanged" and p["api_exposure"] == "exposed"
              and (product != "mirth" or p["rbac"] == "missing")):
            out["CVE-2026-128050"] = "VULNERABLE_EXPOSED"
            notes.append("every precondition holds: default password, exposed API" +
                         (", no RBAC limit" if product == "mirth" else "") + " - exploited in the wild")
        else:
            out["CVE-2026-128050"] = "VULNERABLE"
            notes.append("affected version; posture incomplete - confirm default password, API exposure"
                         + (", RBAC" if product == "mirth" else ""))
        if product == "mirth" and v <= (4, 5, 2):
            notes.append("public GitHub/Docker Hub latest tops out at 4.5.2 (last open-source release); a latest pull is not a fix - 4.7.0 is customer-portal only")

    # CVE-2026-128061: default keystore credentials
    if product == "mirth":
        if v > (4, 7, 1):
            out["CVE-2026-128061"] = "UNKNOWN"
            notes.append("records list Mirth Connect through 4.7.1 affected with no named fixed release; >4.7.1 is UNKNOWN-fix, confirm with NextGen")
        elif p["deployment"] in ("package", "docker"):
            out["CVE-2026-128061"] = "NOT_AFFECTED"
            notes.append("Mirth Connect scope is the official Docker image only")
        elif p["deployment"] == "docker-official":
            out["CVE-2026-128061"] = {"yes": "MITIGATED", "no": "VULNERABLE"}.get(p["keystore_rotated"], "POSSIBLE")
            if out["CVE-2026-128061"] != "MITIGATED":
                notes.append("official Docker image through 4.7.1: set/rotate keystore credentials (KEYSTORE_STOREPASS/KEYSTORE_KEYPASS) - 4.7.0/4.7.1 never grades clean overall")
        else:
            out["CVE-2026-128061"] = "POSSIBLE"
            notes.append("deployment unknown; official Docker image through 4.7.1 is affected, say which deployment this is")
    elif product == "bridgelink":
        if v >= fixed:
            out["CVE-2026-128061"] = "PATCHED"
        else:
            out["CVE-2026-128061"] = {"yes": "MITIGATED", "no": "VULNERABLE"}.get(p["keystore_rotated"], "POSSIBLE")
    else:  # oie: CISA lists <=4.6.0, CVE record is silent
        if v >= fixed:
            out["CVE-2026-128061"] = "PATCHED"
            notes.append("OIE 128061 graded on the CISA table (<=4.6.0 affected, 4.6.1 remediation); the CVE record does not list OIE - disagreement carried")
        else:
            out["CVE-2026-128061"] = {"yes": "MITIGATED", "no": "POSSIBLE"}.get(p["keystore_rotated"], "POSSIBLE")
            notes.append("CISA lists OIE <=4.6.0 for 128061, CVE record silent: POSSIBLE, rotate keystore credentials to close it")

    # CVE-2026-128062: no default password requirements
    if product == "mirth" and v > (4, 7, 1):
        out["CVE-2026-128062"] = "UNKNOWN"
        notes.append("no named Mirth Connect fixed release for 128062; enforce password rules in mirth.properties regardless of version")
    elif (product == "mirth" and v <= (4, 7, 1)) or (product != "mirth" and v < fixed):
        out["CVE-2026-128062"] = {"set": "MITIGATED", "unset": "VULNERABLE"}.get(p["password_policy"], "POSSIBLE")
        if out["CVE-2026-128062"] != "MITIGATED":
            notes.append("set password.minlength/minupper/minlower/minnumeric/minspecial in mirth.properties (or Install Wizard, Mirth only)")
    else:
        out["CVE-2026-128062"] = "PATCHED"
    return out, notes

def overall(per_cve):
    vals = set(per_cve.values())
    if vals & {"VULNERABLE", "VULNERABLE_EXPOSED"}:
        return "VULNERABLE"
    if vals <= {"PATCHED", "NOT_AFFECTED"}:
        return "PATCHED"
    return "UNKNOWN"

def read_properties(path):
    """Password-policy posture from mirth.properties; secret values never returned."""
    keys = {}
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith(("#", "!")) or "=" not in line:
                continue
            k, _, val = line.partition("=")
            keys[k.strip().lower()] = val.strip()
    policy = [k for k in keys if k.startswith("password.min")]
    set_rules = [k for k in policy if keys[k].isdigit() and int(keys[k]) > 0]
    return {"password_policy": "set" if set_rules else "unset",
            "policy_keys_set": sorted(set_rules)}

def probe_url(url):
    """One plain GET / for presence markers. Never logs in, never grades."""
    try:
        req = urllib.request.Request(url.rstrip("/") + "/", headers={"User-Agent": "mirth-connect-scanner"})
        with urllib.request.urlopen(req, timeout=10) as resp:
            body = resp.read(65536).decode("utf-8", "replace")
            markers = [m for m in ("Mirth Connect", "BridgeLink", "Open Integration Engine")
                       if m.lower() in body.lower()]
            return {"url": url, "status": resp.status, "markers": markers,
                    "note": "presence only; version is not disclosed and grade is unchanged"}
    except Exception as exc:  # noqa: BLE001 - report, never grade on it
        return {"url": url, "error": type(exc).__name__, "note": "probe failed; grade is unchanged"}

def hunt_logs(path):
    hits = {}
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            low = line.lower()
            for pat in HUNT:
                if pat in low:
                    hits[pat] = hits.get(pat, 0) + 1
    return hits

def assess(product, version_text, posture):
    per_cve, notes = grade(product, parse_version(version_text), posture)
    return {"product": product, "version": version_text, "cve_verdicts": per_cve,
            "overall": overall(per_cve), "notes": notes}

def main(argv=None):
    ap = argparse.ArgumentParser(description="Detection-only Mirth Connect CVE-2026-128050 triage")
    ap.add_argument("--product", choices=sorted(PRODUCTS))
    ap.add_argument("--version")
    ap.add_argument("--default-password", choices=["unchanged", "changed", "unknown"], default="unknown")
    ap.add_argument("--api-exposure", choices=["exposed", "internal", "unknown"], default="unknown")
    ap.add_argument("--rbac", choices=["configured", "missing", "unknown"], default="unknown")
    ap.add_argument("--deployment", choices=["docker-official", "docker", "package", "unknown"], default="unknown")
    ap.add_argument("--keystore-rotated", choices=["yes", "no", "unknown"], default="unknown")
    ap.add_argument("--password-policy", choices=["set", "unset", "unknown"], default="unknown")
    ap.add_argument("--channel-scripting", choices=["enabled", "disabled", "unknown"], default="unknown")
    ap.add_argument("--properties", help="local mirth.properties (password-policy keys only)")
    ap.add_argument("--url", help="one plain GET / presence probe; never affects grade")
    ap.add_argument("--logs", help="log file to hunt for post-exploitation markers")
    ap.add_argument("--inventory-json")
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)

    if a.list:
        for cve, meta in CVES.items():
            print(cve, meta["cvss"], meta["flaw"], "|", meta["status"])
        for key, meta in PRODUCTS.items():
            print(key, meta["name"], "fixed", ".".join(map(str, meta["fixed"])))
        return 0

    results = []
    if a.inventory_json:
        with open(a.inventory_json, encoding="utf-8") as fh:
            for item in json.load(fh):
                posture = {k: item[k] for k in ("default_password", "api_exposure", "rbac", "deployment",
                                                 "keystore_rotated", "password_policy", "channel_scripting") if k in item}
                r = assess(item.get("product"), item.get("version"), posture)
                r["instance"] = item.get("instance")
                results.append(r)
    else:
        if not a.product or not a.version:
            ap.error("--product and --version are required (or --inventory-json / --list)")
        posture = {"default_password": a.default_password, "api_exposure": a.api_exposure, "rbac": a.rbac,
                   "deployment": a.deployment, "keystore_rotated": a.keystore_rotated,
                   "password_policy": a.password_policy, "channel_scripting": a.channel_scripting}
        extra = {}
        if a.properties:
            props = read_properties(a.properties)
            if posture["password_policy"] == "unknown":
                posture["password_policy"] = props["password_policy"]
            extra["properties"] = props
        r = assess(a.product, a.version, posture)
        r.update(extra)
        if a.url:
            r["probe"] = probe_url(a.url)
        if a.logs:
            r["log_hits"] = hunt_logs(a.logs)
        results.append(r)

    if a.json:
        print(json.dumps(results, indent=2))
    else:
        for r in results:
            print(f"{r.get('instance') or ''} {r['product']} {r['version']}: {r['overall']}".strip())
            for cve, verdict in r["cve_verdicts"].items():
                print(f"  {cve}: {verdict}")
            for note in r["notes"]:
                print(f"  - {note}")
            if "probe" in r:
                print(f"  probe: {r['probe']}")
            if "log_hits" in r:
                print(f"  log hits: {r['log_hits'] or 'none'}")
    if any(r["overall"] == "VULNERABLE" for r in results):
        return 1
    if any(r["overall"] != "PATCHED" for r in results):
        return 2
    return 0

if __name__ == "__main__":
    sys.exit(main())
