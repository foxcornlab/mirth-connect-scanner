# `mirth-connect-scanner`

Detection-only per-`CVE` triage for `CVE-2026-128050`, the default-admin-credential flaw in `NextGen Mirth Connect`, `Innovar BridgeLink` and `Open Integration Engine` (`CWE-1392`, `CVSS 3.1 9.8` / `4.0 9.3`, `CISA ICSMA-26-335-01`, `1 Dec 2026`). `Unit 42` reported on `22 Dec 2026` that exploitation began on `2 Dec`, under `13` hours after disclosure: channel-script shells from the `Mirth` service, credential and `API`-key harvesting, `Monero` mining. It is in `VulnCheck KEV`; it is **not** in `CISA KEV` as of `26 Dec 2026`, and the `CISA` advisory still says no known public exploitation was reported to `CISA`. That lag is stated, not smoothed over. Nothing here attempts a default login or creates a channel: grading is operator-supplied product/version plus posture, the optional `URL` probe is one plain `GET /`, and `--properties` reads only password-policy keys from a local `mirth.properties`.

## `What it checks`

| `CVE` | `Flaw` | `CVSS` | `Affected` |
| --- | --- | --- | --- |
| `CVE-2026-128050` | Default admin credentials, channel-script `RCE` (`CWE-1392`) | `9.8` (`3.1`) / `9.3` (`4.0`) | `Mirth` before `4.7.0`, `BridgeLink` before `26.3.1`, `OIE 4.6.0` and earlier |
| `CVE-2026-128061` | Default keystore credentials not randomised (`CWE-522`) | `6.4` (`3.1`) / `7.1` (`4.0`) | `Mirth` through `4.7.1` (official `Docker` image only), `BridgeLink` before `26.3.1`, `OIE` listed by `CISA` only |
| `CVE-2026-128062` | No default password length/complexity rules (`CWE-521`) | `6.5` (`3.1`) / `6.9` (`4.0`) | `Mirth` through `4.7.1`, `BridgeLink` before `26.3.1`, `OIE 4.6.0` and earlier |

Fixed for `CVE-2026-128050`: `Mirth Connect 4.7.0` (also disables channel scripting by default), `BridgeLink 26.3.1`, `OIE 4.6.1`. Preconditions for the exploited path, all required: fresh install with the default admin password unchanged, `API` port network-exposed, and for `Mirth Connect` the `RBAC` extension missing or not limiting `API` privileges.

## `Usage`

```bash
python3 mirth_connect_scanner.py --product mirth --version 4.5.2 --default-password unchanged --api-exposure exposed --rbac missing
python3 mirth_connect_scanner.py --product mirth --version 4.7.0 --deployment docker-official --keystore-rotated no
python3 mirth_connect_scanner.py --product bridgelink --version 26.3.1
python3 mirth_connect_scanner.py --product oie --version 4.6.0 --properties /path/to/mirth.properties --logs server.log
python3 mirth_connect_scanner.py --product mirth --version 4.5.2 --url https://hl7.example.com  # presence probe only
python3 mirth_connect_scanner.py --inventory-json fleet.example.json --json
python3 mirth_connect_scanner.py --list
```

Exit codes: `0` patched, `1` vulnerable, `2` unknown/mitigated/not-exposed (never read as clean), `3` usage error.

## `Traps`

* The `4.7.0` trap. `4.7.0` and `4.7.1` fix `CVE-2026-128050` and still carry both companions, so they never grade clean overall here. No named `Mirth Connect` fixed release for `128061`/`128062` was found in sources, so `>4.7.1` grades `UNKNOWN`-fix, not `PATCHED`: confirm with `NextGen`, rotate keystore credentials, and set password rules regardless of version. One secondary source points at `4.7.2` as the overall target; it is carried as a disagreement, not a grade.
* The `latest` trap. Public `GitHub` and `Docker Hub` `nextgenhealthcare/connect:latest` top out at `4.5.2`, the last open-source release; fixed `4.7.0` is customer-portal only. A `latest` pull is not a fix. `BridgeLink` and `OIE` fixes are on their `GitHub` releases.
* The posture trap. Changing the default password, taking the `API` port off untrusted networks, or configuring `RBAC` grades `NOT_EXPOSED`, never `PATCHED`. Posture drifts; the version is the fix.
* The `OIE` record trap. `CISA` lists `OIE <=4.6.0` for `CVE-2026-128061`; the `CVE` record does not. `OIE` grades `POSSIBLE` there below `4.6.1` and `PATCHED` at `4.6.1` on the `CISA` table, with the disagreement printed.
* The patched-is-not-clean trap. Exploitation predates most patching: audit unknown channels and users, child shells spawned by `mcservice.exe` / the `Java` runtime, `mirth.properties` reads, and rotate harvested cloud, `SSH` and `AI` keys even on a `PATCHED` grade. `--logs` hunts those markers.

## `Tests`

```bash
python3 -m unittest discover -s tests -v
```

`18` tests: all-preconditions exposure, posture never reading as patched, `RBAC` closing `Mirth` only, the `4.7.0`/`4.7.1` companion trap, `>4.7.1` unknown-fix, `OIE` dispute, `mirth.properties` policy parsing without leaking secret values, log hunt, a mock-server probe asserting exactly one plain `GET /`, `CLI` exit codes, and inventory mode.

## `Sources`

* `CISA ICSMA-26-335-01` (`1 Dec 2026`, updated `10 Dec 2026`): affected/fixed versions, preconditions, companion ranges
* `Unit 42` via `Field Effect` (`22 Dec 2026`): exploitation from `2 Dec 08:54 UTC`, key harvesting, mining
* `HIPAA Journal`, `Health Tech Authority`, `Armis`, `Codebumble`, `ForeThreat` (`Dec 2026`): corroboration and the disagreements above

Where sources disagree, this scanner says so: exploitation (`Unit 42` observed it; `CISA` advisory and `SSVC` still say none reported, and it is absent from `CISA KEV`), scores (`9.8` under `3.1` vs `9.3` under `4.0`, both printed), the `Mirth` companion fix (`4.7.2` named by one source, unnamed in the advisory), and `OIE` in `CVE-2026-128061`.

## `Related work`

A `nuclei` template for `CVE-2026-128050` exists upstream and actively tries the default login; credited, not imitated. This scanner is the standalone counterpart: three-product per-`CVE` grading plus posture, without ever logging in.

## `Thanks to`

* `CISA` — for the `ICS` medical advisory and per-product fix table
* `Unit 42` and `Field Effect` — for the exploitation timeline

Educational and defensive use only. This tool detects exposure, it does not exploit anything. If you run any of the three engines, change the default admin password today, take the `API` port off untrusted networks, upgrade, then do the compromise review: this one was used within hours of disclosure.

> Research by `Vineeth Kumar` (`foxcornlab`). Found a bug or want a feature, open an `issue`.
