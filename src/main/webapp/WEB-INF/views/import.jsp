<%@ page contentType="text/html;charset=UTF-8" language="java" %>
<%@ taglib prefix="c" uri="jakarta.tags.core" %>
<%@ taglib prefix="fn" uri="jakarta.tags.functions" %>

<c:set var="pageTitle" value="Import Reports" scope="request"/>
<c:set var="activeNav" value="import" scope="request"/>
<c:set var="ctx" value="${pageContext.request.contextPath}"/>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>CyberPro — Import Reports</title>
    <link rel="stylesheet" href="${ctx}/css/cyberpro.css">
</head>
<body>
    <jsp:include page="/WEB-INF/views/fragments/layout-start.jsp"/>

    <div class="page-header">
        <div>
            <h1>Import Scanner Reports</h1>
            <p class="page-subtitle">Upload tool output and CyberPro normalises it into hosts, services and de-duplicated findings.</p>
        </div>
        <a href="${ctx}/user/api-docs" class="btn btn-secondary">Automate via API</a>
    </div>

    <c:if test="${not empty successMessage}">
        <div class="alert alert-success"><c:out value="${successMessage}"/></div>
    </c:if>
    <c:if test="${not empty errorMessage}">
        <div class="alert alert-error"><c:out value="${errorMessage}"/></div>
    </c:if>

    <c:if test="${not empty importResults}">
        <div class="card">
            <div class="card-header"><h2>Upload Results</h2></div>
            <c:forEach var="r" items="${importResults}">
                <div class="meta-row">
                    <span class="meta-label">
                        <span class="badge ${r.status == 'success' ? 'badge-confirmed' : 'badge-error'}"><c:out value="${r.status}"/></span>
                        <span class="mono"><c:out value="${r.fileName}"/></span>
                        <span class="badge badge-tool"><c:out value="${r.tool}"/></span>
                    </span>
                    <span class="meta-value small" style="font-weight: 500;"><c:out value="${r.message}"/></span>
                </div>
            </c:forEach>
        </div>
    </c:if>

    <div class="dashboard-grid">
        <div class="card">
            <div class="card-header"><h2>Upload</h2></div>
            <form action="${ctx}/user/import" method="post" enctype="multipart/form-data">
                <div class="form-grid">
                    <div>
                        <label>Target Workspace</label>
                        <select name="projectId">
                            <option value="">-- No Workspace (shared) --</option>
                            <c:forEach var="p" items="${projects}">
                                <option value="${p.id}" ${param.projectId == p.id ? 'selected' : ''}><c:out value="${p.name}"/><c:if test="${not p.activeFlag}"> (archived)</c:if></option>
                            </c:forEach>
                        </select>
                    </div>
                    <div>
                        <label>Report Format</label>
                        <select name="parser">
                            <option value="auto">Auto-detect (recommended)</option>
                            <c:forEach var="pa" items="${parsers}">
                                <option value="${pa.id}"><c:out value="${pa.name}"/></option>
                            </c:forEach>
                        </select>
                    </div>
                    <div class="form-full">
                        <label>Report File(s)</label>
                        <input type="file" name="files" multiple required
                               accept=".xml,.nessus,.json,.jsonl,.csv">
                    </div>
                </div>
                <p class="small text-muted" style="margin-bottom: 1rem;">
                    Up to 25 MB per file. Hosts and services are merged with existing ones; a finding that already exists
                    on the same host/service is updated instead of duplicated, and fixed findings that re-appear are marked
                    <span class="status-pill status-Re-opened">Re-opened</span>.
                </p>
                <button type="submit" class="btn btn-primary">Upload &amp; Import</button>
            </form>
        </div>

        <div class="card">
            <div class="card-header"><h2>Supported Tools</h2></div>
            <div class="parser-grid" style="grid-template-columns: 1fr;">
                <c:forEach var="pa" items="${parsers}">
                    <div class="parser-chip">
                        <strong><c:out value="${pa.name}"/></strong>
                        <span class="mono text-muted small"><c:out value="${pa.extensions}"/></span>
                    </div>
                </c:forEach>
            </div>
            <p class="small text-muted" style="margin-top: 0.75rem;">
                Sample files for every format are in the project's <span class="mono">samples/</span> folder.
            </p>
        </div>
    </div>

    <div class="card">
        <div class="card-header"><h2>Import &amp; Scan History</h2>
            <a href="${ctx}/user/activity" class="btn btn-secondary btn-sm">Activity Feed &rarr;</a>
        </div>
        <div class="table-wrap">
            <table>
                <thead><tr><th>#</th><th>Tool</th><th>File / Command</th><th>Workspace</th><th>User</th><th>Result</th><th>Hosts</th><th>Services</th><th>Findings</th><th>Duration</th></tr></thead>
                <tbody>
                <c:if test="${empty runs}">
                    <tr><td colspan="10" class="empty-state">Nothing imported yet.</td></tr>
                </c:if>
                <c:forEach var="r" items="${runs}">
                    <tr>
                        <td class="mono"><c:out value="${r.id}"/></td>
                        <td><span class="badge badge-tool"><c:out value="${r.tool}"/></span><div class="small text-muted"><c:out value="${r.importSource}"/></div></td>
                        <td class="mono small" style="max-width: 280px; word-break: break-all;"><c:out value="${empty r.fileName ? r.command : r.fileName}"/>
                            <div class="text-muted"><c:out value="${fn:substring(fn:replace(r.startedAt, 'T', ' '), 0, 16)}"/></div></td>
                        <td><c:if test="${not empty r.project}"><span class="role-pill"><c:out value="${r.project.name}"/></span></c:if></td>
                        <td class="small"><c:out value="${r.username}"/></td>
                        <td class="small" style="max-width: 300px;">
                            <span class="badge ${r.status == 'success' ? 'badge-confirmed' : 'badge-error'}"><c:out value="${r.status}"/></span>
                            <div class="text-muted"><c:out value="${r.message}"/></div>
                        </td>
                        <td class="mono"><c:out value="${r.hostsCreated}"/></td>
                        <td class="mono"><c:out value="${r.servicesCreated}"/></td>
                        <td class="mono"><c:out value="${r.vulnsCreated}"/></td>
                        <td class="mono small"><c:out value="${r.durationLabel}"/></td>
                    </tr>
                </c:forEach>
                </tbody>
            </table>
        </div>
    </div>

    <jsp:include page="/WEB-INF/views/fragments/layout-end.jsp"/>
</body>
</html>
