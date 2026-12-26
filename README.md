# scannito

Finds security weaknesses in source code and AWS Terraform, using threat intelligence kept in a local database.

    scannito update         # get threat intelligence and the newest scannito (run it first, then daily or weekly)
    scannito scan <path>    # scan a source tree

Languages are detected automatically: C, C++, Java, PHP, Python, Ruby, .NET (C#, VB), Bash
and Terraform for AWS.
If a tree has only other languages, the scan stops with an error. In a mixed tree they are listed
as not scanned.

Exit status: 0 nothing found, 1 findings, 2 error.

## Example

A Flask file that builds SQL from a request parameter, next to `jinja2==2.4.1` in
`requirements.txt` (shortened):

```
CRITICAL (1) -------------------------------------------------------------------

  * SQL statement built from variables                          [CWE-89, PY-SQL]
    Fix  Use parameterized queries; never build SQL from strings.

    ./app.py:6:15
      return db.execute("SELECT * FROM users WHERE name = '" + name + "'")
      Why  user input from line 5

VULNERABLE DEPENDENCIES (1) ----------------------------------------------------

  * jinja2 2.4.1 (1)
    ./requirements.txt:1
    Fix  Upgrade to 2.10.1 or later.

    HIGH      CVE-2019-10906  CVSS 8.6  EPSS 3.6%
      Jinja2 sandbox escape via string formatting
```

The same problem in several places is listed once, with every place under it. A summary at the end
counts findings by severity and names the files to start with. Output fits the width of the terminal
and uses colour there; set `NO_COLOR` to turn colour off. When piped or saved to a file, it is plain
and long lines are not wrapped.

## Install on Linux

1. Install a C compiler, make, git and curl (`update` uses its library):

   Debian, Ubuntu:

   ```
   sudo apt install build-essential git curl
   ```

   Fedora, RHEL:

   ```
   sudo dnf install gcc make git curl
   ```

   Arch:

   ```
   sudo pacman -S --needed base-devel git curl
   ```

2. Build it and put it on your PATH:

   ```
   git clone https://github.com/Yacine101/scannito.git
   cd scannito
   make
   sudo install -m 755 scannito /usr/local/bin/scannito
   ```

   Without root: `install -D -m 755 scannito ~/.local/bin/scannito`, if `~/.local/bin` is on your PATH.

3. Download the threat data, then scan a project:

   ```
   scannito update
   scannito scan ~/my-project
   ```

`scannito update` also upgrades scannito itself, with its built-in rules, from the `master` branch of
this repository: it downloads the source over HTTPS, builds it, checks that it starts and replaces the
installed program. That needs make and a C compiler. If the program is in a system folder such as
`/usr/local/bin`, it prints the `sudo` command for the last step instead. Copies built with local
changes, or inside a source folder, are never replaced. On Windows it only tells you that a new version
is available. Set `SCANNITO_NO_SELF_UPDATE=1` to update the threat data only.

To uninstall,
delete `/usr/local/bin/scannito` and the database folder `~/.local/share/scannito`.

## Other systems

SQLite and miniz are included, so a C compiler is enough to build.

- macOS: `make`, which creates `./scannito`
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
3. **Terraform for AWS**: about 300 kinds of misconfiguration in `.tf`, `.tofu` and `.tfvars` files; see below.
4. **Malicious indicators**: addresses, URLs and hashes in the code that threat feeds list as malicious.

To accept a finding, put `scannito:ignore` in a comment on that line.

## Terraform

Files are evaluated together, the way Terraform does, so a setting is judged by its final value:
variables and `.tfvars`, locals, functions, `count`, `for_each`, `dynamic` blocks, local modules,
`jsonencode`, policy documents and `file()`. Other `.tfvars` files in a folder, such as
`prod.tfvars`, are each tried in turn, and the finding names the file.

```
  * Database has a public address                        [CWE-668, TF-DB-PUBLIC]
    Fix  Set publicly_accessible to false and keep it in private subnets.

    ./modules/db/main.tf:7:3
      publicly_accessible     = var.public
      Why  module.db.aws_db_instance.this: its security group is open to the
           internet, value set at ./terraform.tfvars:1
```

- **Access**: IAM, trust and resource policies (administrator rights, privilege escalation, public
  or cross-account access, GitHub OIDC trust), public buckets, snapshots, images and functions.
- **Network**: security groups, network ACLs, public addresses, databases and cluster APIs.
- **Data**: encryption at rest and in transit, TLS versions, backups, deletion protection.
- **Detection**: CloudTrail, GuardDuty, Config, flow logs and service logs.
- **Secrets**: credentials in arguments, defaults, `.tfvars`, container definitions and `user_data`,
  whose shell scripts are also checked.
- **Combinations**: for example an instance with a public address, an open security group and an
  administrator role.
- **Supply chain**: images without an owner, unpinned modules, state storage.

Coverage was compared with the AWS Security Hub controls and the Prowler check catalog. Checks that
need a live account, and most availability, tagging and cost checks, are left out.

Scan the project folder rather than one file, or settings made in other files count as missing.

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
- Terraform: only AWS resources have rules. Remote modules are not downloaded, only their arguments
  are checked. Values known only at apply time are not judged. `.tf.json` files are not read.
  Account state outside the code, such as root MFA, unused keys and patch status, is not visible.
- Skipped folders: .terraform, vendor, third_party, node_modules, virtual environments, obj, version control.
- Files over 8 MB are skipped with a warning.
- Files with tens of thousands of nested, unclosed calls can take minutes or longer. Use a timeout on untrusted code.
- The Windows and macOS builds compile but have not been tested on those systems.

Run the tests with `make test`.
