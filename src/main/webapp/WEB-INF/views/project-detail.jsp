<%@ page contentType="text/html;charset=UTF-8" language="java" %>
<%@ taglib prefix="c" uri="jakarta.tags.core" %>
<%@ taglib prefix="fn" uri="jakarta.tags.functions" %>
<%@ taglib prefix="sec" uri="http://www.springframework.org/security/tags" %>

<c:set var="pageTitle" value="Workspace: ${project.name}" scope="request"/>
<c:set var="activeNav" value="projects" scope="request"/>
<c:set var="ctx" value="${pageContext.request.contextPath}"/>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>CyberPro — <c:out value="${project.name}"/></title>
    <link rel="stylesheet" href="${ctx}/css/cyberpro.css">
</head>
<body>
    <jsp:include page="/WEB-INF/views/fragments/layout-start.jsp"/>

    <div class="page-header">
        <div>
            <a href="${ctx}/user/projects" class="link small">&larr; All workspaces</a>
            <h1 style="margin-top: 0.25rem;"><c:out value="${project.name}"/>
                <span class="badge ${project.activeFlag ? 'badge-active' : 'badge-archived'}">${project.activeFlag ? 'ACTIVE' : 'ARCHIVED'}</span>
            </h1>
            <p class="page-subtitle">
                <c:if test="${not empty project.customer}">Customer: <strong><c:out value="${project.customer}"/></strong> &bull; </c:if>
                <c:if test="${not empty project.startDate or not empty project.endDate}">
                    <span class="mono"><c:out value="${project.startDate}"/> &rarr; <c:out value="${project.endDate}"/></span> &bull;
                </c:if>
                <span class="mono"><c:out value="${project.targetUrl}"/></span>
            </p>
        </div>
        <div class="action-row">
            <a href="${ctx}/user/import?projectId=${project.id}" class="btn btn-secondary">Import Report</a>
            <a href="${ctx}/user/reports/executive?projectId=${project.id}" class="btn btn-secondary" target="_blank">Executive Report</a>
            <a href="${ctx}/user/reports/export/json?projectId=${project.id}" class="btn btn-secondary">Export JSON</a>
            <a href="${ctx}/user/vulnerabilities?projectId=${project.id}" class="btn btn-primary">Open Findings</a>
        </div>
    </div>

    <c:if test="${not empty successMessage}">
        <div class="alert alert-success"><c:out value="${successMessage}"/></div>
    </c:if>

    <section class="kpi-grid">
        <div class="kpi-card">
            <span class="kpi-label">Findings</span>
            <div class="kpi-value"><c:out value="${vulnCount}"/></div>
            <span class="kpi-meta"><span class="mono"><c:out value="${openCount}"/></span> not yet fixed</span>
        </div>
        <div class="kpi-card kpi-rose">
            <span class="kpi-label">Critical &amp; High</span>
            <div class="kpi-value" style="color: #991B1B;"><c:out value="${severityCounts['Critical'] + severityCounts['High']}"/></div>
            <span class="kpi-meta"><span class="mono"><c:out value="${confirmedCount}"/></span> confirmed overall</span>
        </div>
        <a class="kpi-card kpi-teal" style="text-decoration:none; color:inherit;" href="${ctx}/user/hosts?projectId=${project.id}">
            <span class="kpi-label">Hosts / Services</span>
            <div class="kpi-value" style="color: #115E59;"><c:out value="${hostCount}"/> <span style="font-size: 1.1rem;">/ <c:out value="${serviceCount}"/></span></div>
            <span class="kpi-meta">Discovered assets</span>
        </a>
        <a class="kpi-card kpi-emerald" style="text-decoration:none; color:inherit;" href="${ctx}/user/credentials?projectId=${project.id}">
            <span class="kpi-label">Credentials</span>
            <div class="kpi-value" style="color: #065F46;"><c:out value="${credentialCount}"/></div>
            <span class="kpi-meta">Stored for this engagement</span>
        </a>
    </section>

    <div class="dashboard-grid">
        <div>
            <div class="card">
                <div class="card-header"><h2>Severity Breakdown</h2></div>
                <c:set var="maxSev" value="${vulnCount == 0 ? 1 : vulnCount}"/>
                <c:forEach var="s" items="${['Critical','High','Medium','Low','Informational']}">
                    <a class="bar-row" style="text-decoration:none; color:inherit;" href="${ctx}/user/vulnerabilities?projectId=${project.id}&severity=${s}">
                        <span class="bar-label">${s}</span>
                        <span class="bar-track"><span class="bar-fill fill-${s}" style="display:block; width: ${severityCounts[s] * 100 / maxSev}%"></span></span>
                        <span class="bar-value"><c:out value="${severityCounts[s]}"/></span>
                    </a>
                </c:forEach>
                <div class="section-title">Status</div>
                <c:forEach var="s" items="${statuses}">
                    <a class="bar-row" style="text-decoration:none; color:inherit;" href="${ctx}/user/vulnerabilities?projectId=${project.id}&status=${fn:escapeXml(s)}">
                        <span class="bar-label">${s}</span>
                        <span class="bar-track"><span class="bar-fill" style="display:block; width: ${statusCounts[s] * 100 / maxSev}%"></span></span>
                        <span class="bar-value"><c:out value="${statusCounts[s]}"/></span>
                    </a>
                </c:forEach>
            </div>

            <div class="card">
                <div class="card-header"><h2>Top Findings</h2>
                    <a href="${ctx}/user/vulnerabilities?projectId=${project.id}" class="btn btn-secondary btn-sm">All &rarr;</a></div>
                <div class="table-wrap">
                    <table>
                        <thead><tr><th>ID</th><th>Finding</th><th>Asset</th><th>Severity</th><th>Status</th></tr></thead>
                        <tbody>
                        <c:if test="${empty recentVulns}"><tr><td colspan="5" class="empty-state">No findings yet.</td></tr></c:if>
                        <c:forEach var="v" items="${recentVulns}">
                            <tr>
                                <td class="mono">#<c:out value="${v.id}"/></td>
                                <td><a class="row-title" href="${ctx}/user/vulnerabilities/${v.id}"><c:out value="${v.title}"/></a></td>
                                <td class="mono small"><c:out value="${v.assetLabel}"/></td>
                                <td><span class="sev-pill sev-${v.severity}"><span class="sev-dot"></span><c:out value="${v.severity}"/></span></td>
                                <td><span class="status-pill status-${v.status}"><c:out value="${v.status}"/></span></td>
                            </tr>
                        </c:forEach>
                        </tbody>
                    </table>
                </div>
            </div>

            <div class="card">
                <div class="card-header"><h2>Most Vulnerable Hosts</h2></div>
                <c:if test="${empty topHosts}"><p class="text-muted small">No hosts in this workspace yet.</p></c:if>
                <c:forEach var="h" items="${topHosts}">
                    <a class="bar-row" style="text-decoration:none; color:inherit; grid-template-columns: minmax(0,1fr) 44px;" href="${ctx}/user/hosts/${h.id}">
                        <span class="bar-label mono"><c:out value="${h.label}"/> <span class="text-muted small"><c:out value="${h.os}"/></span></span>
                        <span class="bar-value"><c:out value="${empty hostVulnCounts[h.id] ? 0 : hostVulnCounts[h.id]}"/></span>
                    </a>
                </c:forEach>
            </div>
        </div>

        <div>
            <div class="card">
                <div class="card-header"><h2>Scope</h2></div>
                <c:if test="${empty scopeLines}"><p class="text-muted small">No scope defined.</p></c:if>
                <ul class="scope-list">
                    <c:forEach var="line" items="${scopeLines}"><li><c:out value="${line}"/></li></c:forEach>
                </ul>
                <c:if test="${not empty project.description}">
                    <div class="section-title">Description</div>
                    <div class="prose small"><c:out value="${project.description}"/></div>
                </c:if>
                <div class="section-title">Team</div>
                <c:if test="${empty project.assignedUsers}"><span class="text-muted small">No users assigned.</span></c:if>
                <c:forEach var="u" items="${project.assignedUsers}"><span class="user-pill"><c:out value="${u.userName}"/></span></c:forEach>
            </div>

            <div class="card">
                <div class="card-header"><h2>Recent Activity</h2>
                    <a href="${ctx}/user/activity?projectId=${project.id}" class="btn btn-secondary btn-sm">All</a></div>
                <c:if test="${empty activity}"><p class="text-muted small">No activity yet.</p></c:if>
                <ul class="timeline">
                    <c:forEach var="a" items="${activity}">
                        <li class="act-${a.action}">
                            <div class="timeline-text"><c:out value="${a.details}"/></div>
                            <div class="timeline-meta"><c:out value="${a.username}"/> &bull; <c:out value="${fn:substring(fn:replace(a.createdAt, 'T', ' '), 0, 16)}"/></div>
                        </li>
                    </c:forEach>
                </ul>
            </div>

            <div class="card">
                <div class="card-header"><h2>Tool Runs</h2></div>
                <c:if test="${empty runs}"><p class="text-muted small">No imports or scans yet.</p></c:if>
                <c:forEach var="r" items="${runs}">
                    <div class="meta-row">
                        <span class="meta-label"><span class="badge badge-tool"><c:out value="${r.tool}"/></span></span>
                        <span class="meta-value small"><c:out value="${r.vulnsCreated}"/> new findings
                            <div class="text-muted mono"><c:out value="${fn:substring(fn:replace(r.startedAt, 'T', ' '), 0, 16)}"/></div></span>
                    </div>
                </c:forEach>
            </div>

            <sec:authorize access="hasRole('ADMIN')">
                <details class="card panel" id="edit">
                    <summary><h2>Edit Workspace</h2></summary>
                    <form action="${ctx}/admin/projects/${project.id}/edit" method="post">
                        <label>Name</label><input type="text" name="name" required value="${fn:escapeXml(project.name)}">
                        <label>Customer</label><input type="text" name="customer" value="${fn:escapeXml(project.customer)}">
                        <label>Target URL</label><input type="text" name="targetUrl" class="mono" value="${fn:escapeXml(project.targetUrl)}">
                        <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 0 0.75rem;">
                            <div><label>Start</label><input type="date" name="startDate" value="${project.startDate}"></div>
                            <div><label>End</label><input type="date" name="endDate" value="${project.endDate}"></div>
                        </div>
                        <label>Description</label><textarea name="description" rows="3"><c:out value="${project.description}"/></textarea>
                        <label>Scope (one per line)</label><textarea name="scope" rows="3" class="mono"><c:out value="${project.scope}"/></textarea>
                        <button type="submit" class="btn btn-primary">Save Workspace</button>
                    </form>
                    <div class="section-title">Team</div>
                    <form action="${ctx}/admin/projects/${project.id}/assign" method="post">
                        <input type="hidden" name="returnTo" value="detail">
                        <div class="checkbox-list">
                            <c:forEach var="u" items="${allUsers}">
                                <label class="checkbox-item">
                                    <input type="checkbox" name="userIds" value="${u.userId}" ${project.hasUser(u.userId) ? 'checked' : ''}>
                                    <span><c:out value="${u.userName}"/></span>
                                </label>
                            </c:forEach>
                        </div>
                        <button type="submit" class="btn btn-secondary btn-sm">Save Team</button>
                    </form>
                </details>
            </sec:authorize>
        </div>
    </div>

    <script>
        if (location.hash === '#edit' && document.getElementById('edit')) document.getElementById('edit').open = true;
    </script>

    <jsp:include page="/WEB-INF/views/fragments/layout-end.jsp"/>
</body>
</html>
