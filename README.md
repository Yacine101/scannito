# scannito

Finds security weaknesses in source code, using threat intelligence kept in a local database.

    scannito update         # download threat intelligence (run it first, then daily or weekly)
    scannito scan <path>    # scan a source tree

Languages are detected automatically: C, C++, Java, PHP, Python, Ruby, .NET (C#, VB) and Bash.
If a tree has only other languages, the scan stops with an error. In a mixed tree they are listed
as not scanned.

Exit status: 0 nothing found, 1 findings, 2 error.

## Example

A Flask file that builds SQL from a request parameter, next to `jinja2==2.4.1` in
`requirements.txt` (shortened):

```
CRITICAL SQL statement built from variables  [CWE-89, PY-SQL]
  ./app.py:6:15
    return db.execute("SELECT * FROM users WHERE name = '" + name + "'")
  why: user input from line 5
  fix: Use parameterized queries; never build SQL from strings.

HIGH     jinja2 2.4.1  CVE-2019-10906  CVSS 8.6  EPSS 3.6%
  Jinja2 sandbox escape via string formatting
  ./requirements.txt:1
  fix: upgrade to 2.10.1 or later
```

## Build

You need a C compiler. SQLite and miniz are included.

- Linux, macOS: `make`, which creates `./scannito`
- Windows (or anywhere with CMake): `cmake -B build && cmake --build build --config Release`

`update` uses WinHTTP on Windows and the system's libcurl elsewhere, loaded when needed.

## What it checks

1. **Code**: injection, unsafe deserialization, path traversal, XSS, SSRF, memory errors, weak
   crypto, disabled TLS checks, hard-coded credentials and more. It follows user input through
   variables within a function. Findings marked `(review)` have no proven link to user input and
   are ranked one level lower.
2. **Dependencies**: versions are matched against known vulnerabilities, with exploitation status
   (CISA KEV), likelihood (EPSS), public exploits and Splunk detections. It reads
   requirements*.txt, poetry/uv/Pipfile locks, composer files, Gemfile.lock, pom.xml, Gradle files,
   .csproj/.vbproj, packages.config, NuGet locks, conanfile and vcpkg.json.
3. **Malicious indicators**: addresses, URLs and hashes in the code that threat feeds list as malicious.

To accept a finding, put `scannito:ignore` in a comment on that line.

## Sources

NVD, CISA KEV, EPSS, OSV, GitHub Advisories, Wazuh CTI, Splunk (advisories and detections),
MITRE CWE, MITRE ATT&CK, Exploit-DB, Metasploit, Nuclei, Red Hat, Ubuntu, Microsoft MSRC, CIRCL
and Feodo Tracker need no account.

Three more need a free key in the environment, and are skipped without one:
`ABUSECH_AUTH_KEY` for URLhaus and ThreatFox, `OTX_API_KEY` for AlienVault OTX. `GITHUB_TOKEN` is
optional and raises GitHub's rate limit.

NVD loads the current year plus recently changed entries; OSV covers all years for packages.

Nothing about your code leaves your machine: `scan` makes no network connections.

The database is in `~/.local/share/scannito` (Linux), `~/Library/Application Support/scannito`
(macOS) or `%LOCALAPPDATA%\scannito` (Windows). Set `SCANNITO_HOME` to move it.

## Limits

- Analysis stays within one function, so input passed between functions or files can be missed.
- C and C++ libraries are matched by NVD product name, which covers fewer issues than the other ecosystems.
- Skipped folders: vendor, third_party, node_modules, virtual environments, obj, version control.
- Files over 8 MB are skipped with a warning.
- Files with tens of thousands of nested, unclosed calls can take minutes or longer. Use a timeout on untrusted code.
- The Windows and macOS builds compile but have not been tested on those systems.

Run the tests with `make test`.
