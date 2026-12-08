<div align="center">

# ForbiddenBreaker

**401/403 bypass engine — 70+ path, header and method mutations with smart result classification.**

[![build](https://github.com/BegdeBekir/ForbiddenBreaker/actions/workflows/build.yml/badge.svg)](https://github.com/BegdeBekir/ForbiddenBreaker/actions/workflows/build.yml)
[![release](https://img.shields.io/github/v/release/BegdeBekir/ForbiddenBreaker?label=release&color=orange)](https://github.com/BegdeBekir/ForbiddenBreaker/releases/latest)
![Burp Suite](https://img.shields.io/badge/Burp%20Suite-Montoya%20API-FF6633)
![Java](https://img.shields.io/badge/Java-17%2B-007396)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

[Features](#features) · [How it works](#how-it-works) · [Installation](#installation) · [Usage](#usage) · [Reported issues](#reported-issues) · [Build](#building-from-source)

</div>

---

ForbiddenBreaker takes a request that returns **401 Unauthorized** or **403 Forbidden** and throws 70+ well-known
bypass mutations at it — path normalisation tricks, rewrite / IP-spoofing headers and HTTP method changes — then classifies every
response so the real bypasses stand out immediately.

## Features

- **71 mutations** in three families:
  - **Path**: `/%2e/admin`, `/admin/.`, `//admin//`, `/admin%20`, `/admin%09`, `/admin..;/`, `/;/admin`, `/admin.json`, `/ADMIN`, `/admin?`, `/admin#`, double-URL-encoding, trailing slashes …
  - **Headers**: `X-Original-URL`, `X-Rewrite-URL`, `X-Forwarded-For` / `X-Real-IP` / `X-Client-IP` / `True-Client-IP` / `Forwarded` … with `127.0.0.1`, `localhost`, `10.0.0.1`, and more.
  - **Methods**: `POST`, `PUT`, `PATCH`, `TRACE`, `HEAD`, method override headers.
- **Classification**: `BYPASS` (2xx where the baseline was 401/403), `catch-all`, `redirect`, `same`, `rejected`, `different`, `error`.
- **Auto mode**: automatically tests every in-scope 401/403 seen in Proxy.
- **Active scan check** on 401/403 responses; confirmed bypasses become Burp issues.
- Delay between requests to stay polite / under rate limits; *show only interesting* filter.
- **Catch-all guard** (new in 1.4): before the mutations, three random paths next to the target (sibling, suffix, child) are requested. A "bypass" that looks like those decoys (same status, ≥ 90 % similar body) is labelled `catch-all` instead of `BYPASS` — SPA shells, soft-404 pages and default virtual hosts no longer produce false positives, and issues are reported with *Firm* confidence.
- **Mid-path bypasses** (new in 1.2): for deep paths each segment is mutated separately — `;/`, `/./`, `/x/..;/`, `%2f`, `%2e/`, upper case, single-character encoding — to beat front-end rules such as *block `/internal/admin`* that the back-end normalises away.
- **Reports & saved results** (new in 1.2.1): *Export report…* writes an HTML or Markdown report with the request/response evidence of every finding, and the results tables are saved in the Burp project file, so they are still there after a restart.

## Compared with similar extensions

403 Bypasser and URL Fuzzer – 401/403 Bypass also mutate blocked requests. ForbiddenBreaker adds:

- **Mid-path mutations**: every path segment of deep URLs is mutated separately, not only the last one.
- **Classification against the baseline and random decoy paths**, so a 200 that is only an SPA shell, soft-404 or catch-all page is not reported.
- **Auto mode** for every in-scope 401/403 seen in Proxy, scanner issues and reports.

## How it works

The baseline status and length are recorded first. Each mutation is sent and classified: a **2xx** on a resource that
returned 401/403 is a **BYPASS** — unless it matches what random decoy paths return (`catch-all`); a significant length change with the same status is *different*; redirects are kept separately
because they often lead to login pages.

## Installation

### Prebuilt JAR (recommended)

1. Download **`ForbiddenBreaker.jar`** from the [latest release](https://github.com/BegdeBekir/ForbiddenBreaker/releases/latest).
2. In Burp Suite open **Extensions → Installed → Add**.
3. Set **Extension type** to **Java**, select the downloaded JAR and click **Next**.
4. The extension loads without errors and a **ForbiddenBreaker** tab appears in Burp's main window.

### Requirements

- Burp Suite **Professional** or **Community Edition**, a recent release with the Montoya API (2025.x or newer recommended).
- No extra libraries — the JAR is self-contained. Burp's bundled Java runtime is used.

## Usage

- Right-click a request that returns 401/403 → **ForbiddenBreaker: try 401/403 bypasses**.
- Or enable **Auto-test in-scope 401/403 responses seen in Proxy** in the tab and just browse.
- Red rows are bypasses: open the request, *Send to Repeater* and confirm.

## Settings

| Setting | Description |
|---|---|
| Auto-test in-scope 401/403 | Run automatically on Proxy traffic |
| Show only interesting results | Hide `same` / `rejected` rows |
| Delay between requests (ms) | Throttle |

Settings are stored with Burp's extension preferences and survive restarts.

## Reported issues

| Issue | Severity |
|---|---|
| Access control bypass (401/403 → 2xx) | High (Firm) |

Every issue includes a full description, remediation advice and highlighted request/response evidence.

## Burp Professional vs Community

| Capability | Professional | Community |
|---|:---:|:---:|
| ForbiddenBreaker tab and context-menu actions | ✅ | ✅ |
| Automatic analysis of Proxy traffic (optional: tests every in-scope 401/403) | ✅ | ✅ |
| Active scan check (bypass mutations on 401/403 responses) | ✅ | — |
| Issues in the Dashboard / Target tab | ✅ | — |

Every results table has **Export report…** (an HTML or Markdown report with the request/response evidence of each finding) and *Export CSV*. Results are also saved in the Burp project file and restored when Burp or the extension restarts (Community edition only has temporary projects, so export a report to keep them).

## Security and performance

- **Burp networking only**: every request goes through Burp (upstream proxies, session handling rules and scope apply).
- **No work on Burp's UI or HTTP threads**: network activity runs in background workers that stop when the extension is unloaded.
- **Large projects**: evidence is kept in Burp temporary files, site-map walks are limited to the target scope.
- **Hostile targets**: values from HTTP traffic are never rendered as HTML in the extension's UI, issues or reports.
- **Offline**: no online service is needed; everything ships in the JAR.

## Building from source

Requires a JDK **17 or newer** (`javac`, `jar` on `PATH`). Nothing else: the build script downloads the Montoya API from Maven Central,
compiles, runs the self-tests and writes `build/ForbiddenBreaker.jar`.

```bash
git clone https://github.com/BegdeBekir/ForbiddenBreaker.git
cd ForbiddenBreaker
./build.sh          # Linux, macOS, Git Bash
```

```powershell
.\build.ps1         # Windows PowerShell
```

### Maven / IntelliJ IDEA

The repository is a standard Maven project (`pom.xml`), so it opens directly in **IntelliJ IDEA**, Eclipse or VS Code:
*File → Open →* select the cloned folder. The Montoya API is a `provided` dependency — compiled against, never bundled.

```bash
mvn package         # compiles, runs the self-tests, writes target/ForbiddenBreaker.jar
mvn package -DskipTests
```

The Java package is `io.github.begdebekir.burp.forbiddenbreaker` (reverse-DNS of the author's GitHub Pages domain), so it never clashes with
other extensions loaded in the same Burp instance.

The detection logic lives in plain Java classes that are covered by `src/test/java/.../SelfTest.java`; the same tests run in
[GitHub Actions](https://github.com/BegdeBekir/ForbiddenBreaker/actions) on every push.

### Project layout

```
src/main/java/io/github/begdebekir/burp/forbiddenbreaker/    extension + detection logic
src/main/java/io/github/begdebekir/burp/common/   shared helpers (results table, issues, HTTP, similarity, JSON)
src/test/java/                               dependency-free self-tests
pom.xml                                      Maven build (IDE import, `mvn package`)
build.sh / build.ps1                         one-command build without Maven
```

## Part of the Burp extension arsenal

| Extension | What it does |
|---|---|
| [AuthGuard](https://github.com/BegdeBekir/AuthGuard) | Autorize-style IDOR / broken access control detection |
| [JWT-Forge](https://github.com/BegdeBekir/JWT-Forge) | JWT editor, cracker and automatic JWT attack scanner |
| [OAuth-Auditor](https://github.com/BegdeBekir/OAuth-Auditor) | OAuth 2.0 / OIDC misconfiguration and redirect_uri bypass tester |
| **ForbiddenBreaker** (this one) | 401 / 403 access-restriction bypass tester |
| [ReflectScope](https://github.com/BegdeBekir/ReflectScope) | Context-aware reflected input & XSS surface mapper |
| [TemplateTrap](https://github.com/BegdeBekir/TemplateTrap) | SSTI detection and template-engine fingerprinting |
| [SSRF-Hunter](https://github.com/BegdeBekir/SSRF-Hunter) | Out-of-band SSRF & open-redirect detection with Collaborator |
| [ParamPhantom](https://github.com/BegdeBekir/ParamPhantom) | Hidden parameter discovery & mass assignment |
| [HeaderHavoc](https://github.com/BegdeBekir/HeaderHavoc) | CORS misconfiguration & Host header injection scanner |
| [CachePoison-Probe](https://github.com/BegdeBekir/CachePoison-Probe) | Web cache poisoning & web cache deception |
| [RaceForge](https://github.com/BegdeBekir/RaceForge) | Race condition / TOCTOU tester (single-packet attack) |
| [GraphQL-Auditor](https://github.com/BegdeBekir/GraphQL-Auditor) | GraphQL security testing & schema explorer |
| [SecretSweep](https://github.com/BegdeBekir/SecretSweep) | Secrets, API keys & endpoint discovery in responses |
| [TakeoverWatch](https://github.com/BegdeBekir/TakeoverWatch) | Subdomain takeover detection (CNAME + fingerprints) |
| [UploadBreaker](https://github.com/BegdeBekir/UploadBreaker) | File upload restriction bypass & RCE confirmation |

## Legal disclaimer

This tool is intended **only for authorised security testing** — penetration tests, bug bounty programmes within their scope, CTFs and
your own applications. Sending attack traffic to systems you do not have explicit permission to test is illegal in most countries.
The author accepts no liability for misuse or damage caused by this software.

## License

[MIT](LICENSE) © Bekir Begde
