<%@ page contentType="text/html;charset=UTF-8" language="java" %>
<%@ taglib prefix="c" uri="jakarta.tags.core" %>
<%@ taglib prefix="fn" uri="jakarta.tags.functions" %>

<c:set var="pageTitle" value="Security Scan" scope="request"/>
<c:set var="activeNav" value="scan" scope="request"/>
<c:set var="ctx" value="${pageContext.request.contextPath}"/>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>CyberPro — Security Scan</title>
    <link rel="stylesheet" href="${ctx}/css/cyberpro.css">
</head>
<body>
    <jsp:include page="/WEB-INF/views/fragments/layout-start.jsp"/>

    <div class="page-header">
        <div>
            <h1>Security Scanner Agent</h1>
            <p class="page-subtitle">Run built-in live checks (HTTP security audit, TCP port discovery) or demo profiles, and ingest the results automatically.</p>
        </div>
        <a href="${ctx}/user/import" class="btn btn-secondary">Import external tool output</a>
    </div>

    <c:if test="${not empty successMessage}">
        <div class="alert alert-success"><c:out value="${successMessage}"/></div>
    </c:if>
    <c:if test="${not empty errorMessage}">
        <div class="alert alert-error"><c:out value="${errorMessage}"/></div>
    </c:if>

    <div class="dashboard-grid">
        <div class="card">
            <div class="card-header">
                <h2>Configure &amp; Launch Scan</h2>
                <span class="live-sync-pill" style="background: #F0FDFA; color: #115E59; border-color: #99F6E4;">
                    <span class="live-dot"></span>Agent Ready
                </span>
            </div>

            <div class="notice">
                Live scans send real network traffic. Only scan systems you own or have written permission to test.
            </div>
            <c:if test="${liveScansLocked}">
                <div class="alert alert-error">
                    This is a public deployment: live scans are limited to administrators. Demo profiles still work.
                </div>
            </c:if>

            <form action="${ctx}/user/scan" method="post" onsubmit="this.querySelector('button').textContent='Scanning...';">
                <div class="form-grid">
                    <div>
                        <label for="target">Target URL or Host</label>
                        <input type="text" id="target" name="target" required class="mono"
                               placeholder="e.g. http://localhost:8081 or 192.168.1.10">
                    </div>

                    <div>
                        <label for="scanType">Scan Profile</label>
                        <select id="scanType" name="scanType">
                            <optgroup label="Live agents (real checks)" ${liveScansLocked ? 'disabled' : ''}>
                                <option value="Live: HTTP Security Audit">Live: HTTP Security Audit</option>
                                <option value="Live: TCP Port Discovery">Live: TCP Port Discovery</option>
                                <option value="Live: Full (Ports + HTTP)">Live: Full (Ports + HTTP)</option>
                            </optgroup>
                            <optgroup label="Demo profiles (simulated data)">
                                <option value="Quick Web Scan" ${liveScansLocked ? 'selected' : ''}>Quick Web Scan</option>
                                <option value="Full OWASP Check">Full OWASP Check</option>
                                <option value="Network &amp; Headers">Network &amp; Headers</option>
                            </optgroup>
                        </select>
                    </div>

                    <div class="form-full">
                        <label for="projectId">Store Results in Workspace</label>
                        <select id="projectId" name="projectId">
                            <option value="">-- No Workspace (shared) --</option>
                            <c:forEach var="p" items="${projects}">
                                <option value="${p.id}"><c:out value="${p.name}"/></option>
                            </c:forEach>
                        </select>
                    </div>
                </div>

                <button type="submit" class="btn btn-primary">Run Scan</button>
            </form>
        </div>

        <div class="card">
            <div class="card-header"><h2>What each profile does</h2></div>
            <div class="meta-list small">
                <div class="meta-row"><span class="meta-label">HTTP Security Audit</span><span class="meta-value" style="font-weight:500;">HSTS, CSP, clickjacking, MIME sniffing, cookie flags, CORS, banner disclosure, TLS validation, directory listing</span></div>
                <div class="meta-row"><span class="meta-label">TCP Port Discovery</span><span class="meta-value" style="font-weight:500;">Connect scan of 35 common ports with banner grabbing; flags exposed databases, SMB, RDP, Telnet, Docker API...</span></div>
                <div class="meta-row"><span class="meta-label">Demo profiles</span><span class="meta-value" style="font-weight:500;">Create 3 sample findings without network traffic (for demos)</span></div>
            </div>
            <div class="section-title">Recent scans</div>
            <c:if test="${empty recentRuns}"><p class="text-muted small">No scans yet.</p></c:if>
            <c:forEach var="r" items="${recentRuns}">
                <div class="meta-row">
                    <span class="meta-label small mono" style="word-break: break-all;"><c:out value="${r.command}"/></span>
                    <span class="meta-value small"><c:out value="${r.vulnsCreated}"/> new</span>
                </div>
            </c:forEach>
        </div>
    </div>

    <c:if test="${not empty scanFindings}">
        <div class="card">
            <div class="card-header">
                <h2>Latest Scan Findings</h2>
                <a href="${ctx}/user/vulnerabilities" class="btn btn-secondary btn-sm">
                    Open Findings Table &rarr;
                </a>
            </div>

            <div class="table-wrap">
                <table>
                    <thead>
                    <tr>
                        <th>ID</th>
                        <th>Title</th>
                        <th>Target</th>
                        <th>Severity</th>
                        <th>Status</th>
                    </tr>
                    </thead>
                    <tbody>
                    <c:forEach var="f" items="${scanFindings}">
                        <tr>
                            <td class="mono">#<c:out value="${f.id}"/></td>
                            <td><a class="row-title" href="${ctx}/user/vulnerabilities/${f.id}"><c:out value="${f.title}"/></a></td>
                            <td class="mono" style="font-size: 0.82rem;"><c:out value="${f.assetLabel}"/></td>
                            <td>
                                <span class="sev-pill sev-${f.severity}">
                                    <span class="sev-dot"></span><c:out value="${f.severity}"/>
                                </span>
                            </td>
                            <td><span class="status-pill status-${f.status}"><c:out value="${f.status}"/></span></td>
                        </tr>
                    </c:forEach>
                    </tbody>
                </table>
            </div>
        </div>
    </c:if>

    <jsp:include page="/WEB-INF/views/fragments/layout-end.jsp"/>
</body>
</html>
