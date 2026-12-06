# CyberPro — Open-Source Vulnerability Manager

A Faraday-style vulnerability management platform built with **Spring Boot 3.5.6, Java 21, JSP and MySQL**.

[![Open in GitHub Codespaces](https://github.com/codespaces/badge.svg)](https://codespaces.new/sruja07/project)
[![Build](https://github.com/sruja07/project/actions/workflows/build.yml/badge.svg)](https://github.com/sruja07/project/actions/workflows/build.yml)

## Features

- **Workspaces** with customer, dates, scope and team assignment
- **Hosts, services and credentials** inventory
- **Findings** with CVSS, CVE/CWE, evidence uploads, comments, history and bulk edit
- **Report import**: Nmap, Nessus, OpenVAS, OWASP ZAP, Burp, Nuclei, Nikto, CSV, CyberPro JSON (auto-detected, de-duplicated)
- **Live scanner**: HTTP security-header audit and TCP port discovery
- **Knowledge Base** of reusable vulnerability templates
- **Executive report** (print to PDF), CSV / JSON export, activity feed and audit trail
- **REST API** (`/api/v3`) for scripts and CI pipelines
- Role-based access: `ADMIN` sees everything, `USER` sees only assigned workspaces

Full architecture and usage guide: [CyberPro-Project-Documentation.md](CyberPro-Project-Documentation.md)

## Run it on GitHub (Codespaces)

1. Click **Open in GitHub Codespaces** above (or *Code → Codespaces → Create codespace on main*).
2. Wait for the codespace to start. `.devcontainer/start.sh` then runs MySQL (`cyberpro-db`) and the app (`cyberpro-app`) as Docker containers on port **8081** (the first start downloads Maven dependencies and takes a few minutes).
3. Open the **Ports** tab and click the globe icon next to **8081 (CyberPro)**.
4. Sign in. Codespaces run in **public mode** (`CYBERPRO_PUBLIC_MODE=true`), so both accounts get random passwords on the first start. Read them in the codespace terminal with
   `docker logs cyberpro-app 2>&1 | grep "CYBERPRO:"`
   - `abc@abc.com` (ADMIN): or choose it yourself with a Codespaces secret named `CYBERPRO_ADMIN_PASSWORD` before creating the codespace
   - `user@abc.com` (USER)
5. Import the files in [`samples/`](samples) on **Import Reports** to see demo data.

Public mode also limits live network scans to administrators, and the documented `user123` demo password is never restored. Local runs (Eclipse / `mvn spring-boot:run`) are unchanged.

The forwarded port is **private** by default (only you, signed in to GitHub, can open it). To share a public link: `gh codespace ports visibility 8081:public`. Change both passwords under **Settings** before sharing it.

App log: `docker logs -f cyberpro-app`. Restart everything: `bash .devcontainer/start.sh`.

From your own computer with the GitHub CLI (`gh auth refresh -s codespace` once):

```powershell
gh codespace ssh -- docker logs --tail 50 cyberpro-app
gh codespace ports forward 8081:18081
```

The second command makes the app available at http://localhost:18081 while it runs.

## Run it locally

1. Start MySQL with a database named `miniproject` (credentials in `src/main/resources/application.properties`).
2. Run `CyberProApplication` from Eclipse/STS or `mvn spring-boot:run`, then open http://localhost:8081.
3. On Windows, if Tomcat fails with *Unable to establish loopback connection*, add the VM argument
   `-Djdk.net.unixdomain.tmpdir=C:\Users\Public\cptmp` (any folder whose path has no spaces).

## Build

Every push runs the **Build** workflow (GitHub Actions), which produces `CyberPro.war` as a downloadable artifact on the run page.
