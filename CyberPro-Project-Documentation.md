# CyberPro — End-to-End Architecture & CloudPro Handoff Guide

**Open-Source Vulnerability Manager** modelled on [Faraday](https://github.com/infobyte/faraday) ([docs](https://docs.faradaysec.com/))  
Spring Boot `3.5.6` · Java `21` · JSP + JSTL + Spring Security · MySQL (`miniproject`) · AegisSec UI/UX

---

## 1. Stack & Core Configuration

- **Framework:** Spring Boot `3.5.6`, Java `21`
- **Build & Packaging:** Maven, `war` packaging (`pom.xml`) — no new dependencies were added
- **Server Port:** `8081` (`src/main/resources/application.properties`)
- **Base Package:** `com.project.cyberpro` (sub-packages `config`, `entity`, `importer`)
- **Database:** MySQL `jdbc:mysql://localhost:3306/miniproject` (`spring.jpa.hibernate.ddl-auto=update`)
- **Views:** JSP + JSTL (`jakarta.tags.core`, `jakarta.tags.functions`) + `spring-security-taglibs` in `src/main/webapp/WEB-INF/views/`
- **Uploads:** `spring.servlet.multipart.max-file-size=25MB`, `max-request-size=60MB`

---

## 2. Faraday Feature Map

| Faraday concept | CyberPro implementation |
| :--- | :--- |
| Workspaces | **Projects** (`/admin/projects`, `/user/projects/{id}` workspace dashboard), with customer, dates, scope, team, archive & delete |
| Hosts / Assets | `/user/hosts`, `/user/hosts/{id}` (OS, MAC, owned / critical flags, services, findings, credentials, history) |
| Services | `/user/services` (port, protocol, status, banner) + add / edit / delete on the host page |
| Vulnerabilities (network + web) | `/user/vulnerabilities` list with filters, sort and **bulk edit**; `/user/vulnerabilities/{id}` full detail & edit (CVE, CWE, CVSS, impact, references, request/response, tags, confirmed) |
| Comments | Discussion thread on every finding |
| Evidence | File attachments on findings (images preview inline, others download) |
| Vulnerability templates / KB | `/user/templates` Knowledge Base (14 seeded templates, CSV import/export, "use template", "save finding as template") |
| Credentials | `/user/credentials` linked to workspace / host / service |
| Plugins (report import) | `/user/import`: Nmap, Nessus, OpenVAS, OWASP ZAP (XML+JSON), Burp, Nuclei, Nikto, generic CSV, CyberPro JSON — auto-detected, de-duplicated |
| Agents / executors | `/user/scan` built-in live agents: HTTP security audit and TCP port discovery (plus the original demo profiles) |
| Commands / Activity | `/user/activity` audit trail + tool-run history; per-object history on finding and host pages |
| Executive reports | `/user/reports/executive` printable report (Save as PDF), CSV and JSON export |
| REST API | `/api/v3/**` with HTTP Basic (docs page `/user/api-docs`) |
| Users & roles | `/admin/users`: create, change role, reset password, delete; workspace scoping for `USER` |

---

## 3. MySQL Database Schema (JPA Entities)

Existing tables were **not renamed or dropped**; only nullable columns and new tables were added.

| Table | Entity Class | Columns & Relationships |
| :--- | :--- | :--- |
| `users` | `entity/User.java` | `user_id` (PK, `BIGINT AUTO_INCREMENT`), `user_name` (email), `user_password` (BCrypt), `roles` (`@ManyToMany` EAGER) |
| `role` | `entity/Role.java` | `role_id` (PK: `1=ADMIN`, `2=USER`), `role_name` |
| `user_role_mapping` | Join table | Maps `user_id` ↔ `role_id` |
| `projects` | `entity/Project.java` | `id`, `name`, `description`, `targetUrl`, `createdAt`, `assignedUsers` + **new** `customer`, `start_date`, `end_date`, `scope`, `active` |
| `project_users` | Join table | Maps `project_id` ↔ `user_id` |
| `vulnerabilities` | `entity/vulnerability.java` | original columns + **new** `host_id`, `service_id`, `vuln_type`, `confirmed`, `cve`, `cwe`, `cvss_score`, `cvss_vector`, `refs`, `resolution` (TEXT), `ease_of_resolution`, `impact_*`, `evidence_data`, `website`, `path`, `method`, `params`, `request`/`response` (LONGTEXT), `status_code`, `tool_name`, `external_id`, `tags`, `created_by`, `updated_at` |
| `hosts` | `entity/Host.java` | `id`, `ip`, `hostname`, `os`, `mac`, `description`, `owned`, `important`, `project_id`, timestamps |
| `services` | `entity/NetService.java` | `id`, `host_id`, `port`, `protocol`, `name`, `status`, `version`, `description` |
| `credentials` | `entity/Credential.java` | `id`, `username`, `password`, `description`, `project_id`, `host_id`, `service_id`, `created_by` |
| `vuln_templates` | `entity/VulnTemplate.java` | Knowledge Base: `name`, `severity`, `cwe`, `description`, `resolution`, `refs`, `ease_of_resolution` |
| `vuln_comments` | `entity/VulnComment.java` | `vulnerability_id`, `author`, `text`, `created_at` |
| `vuln_evidence` | `entity/Evidence.java` | `vulnerability_id`, `file_name`, `content_type`, `file_size`, `data` (LONGBLOB), `uploaded_by` |
| `activity_log` | `entity/ActivityLog.java` | `username`, `action`, `object_type`, `object_id`, `details`, `project_id` |
| `commands` | `entity/CommandRun.java` | Tool runs (imports / scans / API uploads) with counts, status and message |

**Schema fix applied manually (2026-12-06):** `users.user_id` had no `AUTO_INCREMENT`, so "Create User" could not insert rows. It was changed in place (type unchanged, existing ids kept):

```sql
SET FOREIGN_KEY_CHECKS=0;
ALTER TABLE users MODIFY user_id BIGINT NOT NULL AUTO_INCREMENT;
SET FOREIGN_KEY_CHECKS=1;
```

Run the same statement on any other copy of the `miniproject` database. Known leftover: `project_users.user_id` is `INT` while `users.user_id` is `BIGINT`, so Hibernate logs a foreign-key warning for `project_users` at startup (harmless; assignments still work).

**Statuses:** Open, In Progress, Re-opened, Risk Accepted, Resolved, Closed.  
**Severities:** Critical, High, Medium, Low, Informational.

---

## 4. Authentication, Authorization & Workspace Scoping

1. **Main chain (`config/SecurityConfig.java`, unchanged rules):** `/admin/**` → `ADMIN`, `/user/**` → `USER`/`ADMIN`, form login, `/access-denied` for 403, BCrypt.
2. **API chain (new, `@Order(1)`):** `/api/**` uses HTTP Basic (or the browser session) and answers `401` instead of redirecting.
3. **`AccessService`:** `ADMIN` sees everything; `USER` sees only workspaces they are assigned to, plus shared data that has no workspace. Out-of-scope access throws 403.
4. **Seeded accounts:** `abc@abc.com` (`ADMIN`), `user@abc.com` (`USER`, password `user123` ensured at startup).

---

## 5. Modules & Endpoints

| Module | Controller | View(s) | Key endpoints |
| :--- | :--- | :--- | :--- |
| Dashboard | `LoginController` | `admin-dashboard.jsp`, `user-dashboard.jsp`, `fragments/overview-body.jsp` | KPIs, inventory strip, severity & status bars, top hosts/services, activity feed |
| Workspaces | `ProjectController` | `projects.jsp`, `project-detail.jsp` | `GET /user/projects/{id}`, `POST /admin/projects`, `/admin/projects/{id}/assign`, `/edit`, `/toggle`, `/delete` |
| Hosts & Services | `AssetController` | `hosts.jsp`, `host-detail.jsp`, `services.jsp` | `GET/POST /user/hosts`, `GET /user/hosts/{id}`, `POST /user/hosts/{id}/edit`, `/services`, `POST /user/services/{id}/edit`, `POST /admin/hosts/{id}/delete`, `/admin/services/{id}/delete`, `GET /user/services` |
| Findings | `VulnerabilityController` | `vulnerabilities.jsp`, `vulnerability-detail.jsp` | `GET/POST /user/vulnerabilities` (filters: `q, severity, status, projectId, hostId, tag, type, confirmed, sort, templateId`), `POST /user/vulnerabilities/bulk`, `GET /user/vulnerabilities/{id}`, `/edit`, `/status`, `/confirm`, `/comments`, `/evidence`, `/to-template`, `GET /user/evidence/{id}`, `POST /admin/vulnerabilities/{id}/delete` |
| Knowledge Base | `TemplateController` | `templates.jsp` | `GET/POST /user/templates`, `/user/templates/{id}/edit`, `/user/templates/export`, `/user/templates/import`, `/admin/templates/{id}/delete` |
| Credentials | `CredentialController` | `credentials.jsp` | `GET/POST /user/credentials`, `POST /user/credentials/{id}/delete` |
| Report Import | `ImportController`, `importer/*` | `import.jsp` | `GET/POST /user/import` (multi-file, auto-detect) |
| Security Scan | `ScanController`, `LiveScanner` | `scan.jsp` | `GET/POST /user/scan` — `Live: HTTP Security Audit`, `Live: TCP Port Discovery`, `Live: Full`, plus the 3 demo profiles |
| Reports | `ReportController` | `reports.jsp`, `executive-report.jsp` | `GET /user/reports`, `/user/reports/export` (CSV), `/user/reports/export/json`, `/user/reports/executive` |
| Activity | `ActivityController` | `activity.jsp`, `api-docs.jsp` | `GET /user/activity`, `GET /user/api-docs` |
| Users | `AdminUserController` | `admin-users.jsp` | `GET/POST /admin/users`, `/admin/users/{id}/role`, `/password`, `/delete` |
| REST API | `ApiController` | — | see section 7 |

---

## 6. Report Importer Engine (`com.project.cyberpro.importer`)

- `ReportParser` interface; every parser fills a tool-neutral `ParsedReport` (hosts → services → findings).
- `ImportService` auto-detects the format, parses, then stores everything in one transaction through `InventoryService`:
  - hosts are de-duplicated by IP per workspace, services by host + port + protocol;
  - a finding with the same title on the same host/service/path is **merged**, and a Resolved/Closed finding that re-appears becomes **Re-opened**;
  - every run is recorded in `commands` and the activity log.
- XML is parsed with external entities and external DTDs disabled (XXE-safe).
- Sample files for every format: `samples/` (documentation IP ranges and `example.*` domains only).

---

## 7. REST API (`/api/v3`, HTTP Basic)

| Method | Path | Purpose |
| :--- | :--- | :--- |
| GET | `/api/v3/info` | user, roles, parsers |
| GET | `/api/v3/ws`, `/api/v3/ws/{id}` | workspaces (+ stats) |
| GET / POST | `/api/v3/ws/{id}/hosts` | list / create hosts |
| GET | `/api/v3/ws/{id}/services` | services |
| GET / POST | `/api/v3/ws/{id}/vulns` | list (filter `severity`, `status`) / create findings |
| GET / PATCH / DELETE | `/api/v3/vulns/{id}` | read / update status, severity, confirmed, tags, resolution / delete (ADMIN) |
| POST | `/api/v3/ws/{id}/upload_report` | multipart report upload for CI pipelines |
| GET | `/api/v3/ws/{id}/commands`, `/api/v3/templates` | tool runs, KB |

```bash
curl -u user@abc.com:user123 http://localhost:8081/api/v3/ws
curl -u user@abc.com:user123 -F file=@samples/nmap-sample.xml http://localhost:8081/api/v3/ws/1/upload_report
```

---

## 8. UI / UX Design System (AegisSec Theme)

- **Shared Stylesheet:** `src/main/webapp/css/cyberpro.css` (Deep Navy `#0F1F3D` rail, Cobalt `#2563EB` actions, Slate-White `#F4F6FA` canvas, Space Grotesk / Instrument Sans / Space Mono). New utility classes: `badge-*`, `bar-row`, `timeline`, `detail-grid`, `meta-row`, `code-block`, `bulk-bar`, `details.panel`, `mini-stat`.
- **Shared Layout Shell:** `fragments/layout-start.jsp` / `layout-end.jsp`; set `pageTitle` and `activeNav` before including. Sidebar groups: Workspace, Assets, Vulnerabilities, Tools, Administration.
- All user data is escaped with `<c:out>` / `fn:escapeXml`.

---

## 9. Running Locally

1. Start the `MySQL80` service.
2. Run `CyberProApplication` from Eclipse/STS (or `mvn spring-boot:run`), open `http://localhost:8081`.
3. **Windows note:** if Tomcat fails with `Unable to establish loopback connection` (`Invalid argument: connect`), add the VM argument
   `-Djdk.net.unixdomain.tmpdir=C:\Users\Public\cptmp` (any existing folder whose path has no spaces). The JDK's NIO selector pipe fails when its socket file lives under a path with a space such as `C:\Users\Srujan M\...`.
4. Import files from `samples/` on **Import Reports** to populate a demo workspace.

---

## 10. Handoff Prompt for CloudPro

```text
You are taking over development of CyberPro, an open-source vulnerability manager modelled on Faraday, built with Spring Boot 3.5.6 + JSP + MySQL.

STRICT CONSTRAINTS (DO NOT BREAK):
1. Stack: Spring Boot 3.5.6, Java 21, Maven, WAR packaging, port 8081. Do NOT switch to Thymeleaf, React, or add new frameworks.
2. Views: JSP + JSTL (jakarta.tags.core / jakarta.tags.functions) + spring-security-taglibs in src/main/webapp/WEB-INF/views/. Escape user data with c:out / fn:escapeXml.
3. Database: MySQL "miniproject" via Spring Data JPA with ddl-auto=update. NEVER use create/create-drop, NEVER rename/drop existing tables or columns. New columns must be nullable; long text must be TEXT/LONGTEXT (MySQL 65,535-byte row limit).
4. Auth: keep CustomUserDetailsService, CustomUserDetails, SecurityConfig (/admin/** ADMIN, /user/** USER+ADMIN, /access-denied 403, separate /api/** HTTP Basic chain), BCrypt, seeded accounts.
5. Scoping: use AccessService for every read/write so USER only sees assigned workspaces + shared data.
6. Asset writes go through InventoryService (find-or-create hosts/services, saveOrMerge findings, cascade deletes).
7. Code style: simple, clean, lightly commented for demo explanation.

CODEBASE (src/main/java/com/project/cyberpro/):
- config/SecurityConfig.java, CustomUserDetails(.Service).java, CyberProApplication.java, DataSeeder.java (KB templates)
- entity/: User, Role, UserRoleMappingId, Project, vulnerability, Host, NetService, Credential, VulnTemplate, VulnComment, Evidence, ActivityLog, CommandRun
- Repositories: User, Role, Project, Vulnerability, Host, NetService, Credential, VulnTemplate, VulnComment, Evidence, ActivityLog, CommandRun
- Services: AccessService, ActivityService, InventoryService, LiveScanner, UserService
- Controllers: Login, Project, Asset, Vulnerability, Template, Credential, Import, Scan, Report, Activity, AdminUser, Profile, Api (REST), WebExceptionHandler
- importer/: ReportParser, ParsedReport, ParserUtil, ImportService + Nmap, Nessus, OpenVas, Zap, Burp, Nuclei, Nikto, Csv, CyberProJson parsers

NEXT TASK:
Inspect the relevant files first, preserve all constraints above, implement the feature step by step, and verify compilation:
[INSERT YOUR NEXT FEATURE HERE]
```

---

## 11. Ideas for Future Work

- Custom fields per workspace and saved filters.
- Scheduled scans (Spring `@Scheduled`) and e-mail / webhook notifications on new Critical findings.
- API tokens instead of HTTP Basic; read-only `CLIENT` role.
- DOCX/PDF export generated server-side.
