<%@ page contentType="text/html;charset=UTF-8" language="java" %>
<%@ taglib prefix="c" uri="jakarta.tags.core" %>
<%@ taglib prefix="fn" uri="jakarta.tags.functions" %>

<c:set var="pageTitle" value="Security Reports" scope="request"/>
<c:set var="activeNav" value="reports" scope="request"/>
<c:set var="ctx" value="${pageContext.request.contextPath}"/>
<c:set var="pq" value="${empty selectedProjectId ? '' : 'projectId='}${selectedProjectId}"/>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>CyberPro — Security Reports</title>
    <link rel="stylesheet" href="${ctx}/css/cyberpro.css">
</head>
<body>
    <jsp:include page="/WEB-INF/views/fragments/layout-start.jsp"/>

    <div class="page-header">
        <div>
            <h1>Security Assessment Reports</h1>
            <p class="page-subtitle">Executive breakdown by severity, printable executive report, CSV and JSON export.</p>
        </div>
        <div class="action-row">
            <a href="${ctx}/user/reports/export?${pq}" class="btn btn-secondary">Export CSV Report</a>
            <a href="${ctx}/user/reports/export/json?${pq}" class="btn btn-secondary">Export JSON (re-importable)</a>
        </div>
    </div>

    <form action="${ctx}/user/reports" method="get" class="filter-bar">
        <span class="small" style="font-weight: 600;">Workspace:</span>
        <select name="projectId" onchange="this.form.submit()">
            <option value="">All visible workspaces</option>
            <c:forEach var="p" items="${projects}">
                <option value="${p.id}" ${selectedProjectId == p.id ? 'selected' : ''}><c:out value="${p.name}"/></option>
            </c:forEach>
        </select>
    </form>

    <div class="kpi-grid" style="grid-template-columns: repeat(auto-fit, minmax(160px, 1fr));">
        <div class="kpi-card">
            <span class="kpi-label">Total Findings</span>
            <div class="kpi-value"><c:out value="${totalCount}"/></div>
        </div>
        <div class="kpi-card kpi-rose">
            <span class="kpi-label">Critical</span>
            <div class="kpi-value" style="color: #991B1B;"><c:out value="${criticalCount}"/></div>
        </div>
        <div class="kpi-card" style="background: #FFF7ED; border-color: #FED7AA;">
            <span class="kpi-label">High</span>
            <div class="kpi-value" style="color: #9A3412;"><c:out value="${highCount}"/></div>
        </div>
        <div class="kpi-card" style="background: #FEFCE8; border-color: #FDE68A;">
            <span class="kpi-label">Medium</span>
            <div class="kpi-value" style="color: #92400E;"><c:out value="${mediumCount}"/></div>
        </div>
        <div class="kpi-card kpi-teal">
            <span class="kpi-label">Low</span>
            <div class="kpi-value" style="color: #115E59;"><c:out value="${lowCount}"/></div>
        </div>
        <div class="kpi-card" style="background: #EFF6FF; border-color: #BFDBFE;">
            <span class="kpi-label">Informational</span>
            <div class="kpi-value" style="color: #1E40AF;"><c:out value="${infoCount}"/></div>
        </div>
    </div>

    <div class="card">
        <div class="card-header">
            <h2>Executive Report</h2>
            <span class="text-muted small">Printable summary for management &mdash; use your browser's <em>Save as PDF</em></span>
        </div>
        <form action="${ctx}/user/reports/executive" method="get" target="_blank" class="filter-bar mb-0">
            <select name="projectId">
                <option value="">All visible workspaces</option>
                <c:forEach var="p" items="${projects}">
                    <option value="${p.id}" ${selectedProjectId == p.id ? 'selected' : ''}><c:out value="${p.name}"/></option>
                </c:forEach>
            </select>
            <select name="minSeverity">
                <c:forEach var="s" items="${severities}">
                    <option value="${s}" ${s == 'Informational' ? 'selected' : ''}>Minimum: ${s}</option>
                </c:forEach>
            </select>
            <label class="checkbox-item" style="background: #fff;"><input type="checkbox" name="includeClosed" value="true"> Include resolved / closed</label>
            <button type="submit" class="btn btn-primary btn-sm">Generate Executive Report</button>
        </form>
    </div>

    <div class="card">
        <div class="card-header">
            <h2>All Findings Summary</h2>
        </div>

        <div class="table-wrap">
            <table>
                <thead>
                <tr>
                    <th>ID</th>
                    <th>Title</th>
                    <th>Workspace</th>
                    <th>Affected Asset</th>
                    <th>CVSS</th>
                    <th>Severity</th>
                    <th>Status</th>
                </tr>
                </thead>
                <tbody>
                <c:if test="${empty vulnerabilities}">
                    <tr>
                        <td colspan="7" style="text-align: center; color: #64748B;">No vulnerabilities recorded yet.</td>
                    </tr>
                </c:if>
                <c:forEach var="v" items="${vulnerabilities}">
                    <tr>
                        <td class="mono">#<c:out value="${v.id}"/></td>
                        <td><a class="row-title" href="${ctx}/user/vulnerabilities/${v.id}"><c:out value="${v.title}"/></a></td>
                        <td><c:out value="${not empty v.project ? v.project.name : '-'}"/></td>
                        <td class="mono" style="font-size: 0.82rem;"><c:out value="${v.assetLabel}"/></td>
                        <td class="mono"><c:out value="${empty v.cvssScore ? '-' : v.cvssScore}"/></td>
                        <td>
                            <span class="sev-pill sev-${v.severity}">
                                <span class="sev-dot"></span><c:out value="${v.severity}"/>
                            </span>
                        </td>
                        <td><span class="status-pill status-${v.status}"><c:out value="${v.status}"/></span></td>
                    </tr>
                </c:forEach>
                </tbody>
            </table>
        </div>
    </div>

    <jsp:include page="/WEB-INF/views/fragments/layout-end.jsp"/>
</body>
</html>
