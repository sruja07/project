<%@ page contentType="text/html;charset=UTF-8" language="java" %>
<%@ taglib prefix="c" uri="jakarta.tags.core" %>
<%@ taglib prefix="fn" uri="jakarta.tags.functions" %>
<%@ taglib prefix="sec" uri="http://www.springframework.org/security/tags" %>

<c:set var="pageTitle" value="Hosts" scope="request"/>
<c:set var="activeNav" value="hosts" scope="request"/>
<c:set var="ctx" value="${pageContext.request.contextPath}"/>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>CyberPro — Hosts</title>
    <link rel="stylesheet" href="${ctx}/css/cyberpro.css">
</head>
<body>
    <jsp:include page="/WEB-INF/views/fragments/layout-start.jsp"/>

    <div class="page-header">
        <div>
            <h1>Host Inventory</h1>
            <p class="page-subtitle">Every IP / hostname discovered by imports, scans or analysts, with its services and findings.</p>
        </div>
        <div class="action-row">
            <a href="${ctx}/user/services" class="btn btn-secondary">View Services</a>
            <a href="${ctx}/user/import" class="btn btn-secondary">Import Nmap / Nessus</a>
        </div>
    </div>

    <c:if test="${not empty successMessage}">
        <div class="alert alert-success"><c:out value="${successMessage}"/></div>
    </c:if>
    <c:if test="${not empty errorMessage}">
        <div class="alert alert-error"><c:out value="${errorMessage}"/></div>
    </c:if>

    <details class="card panel">
        <summary><h2>Add Host</h2><span class="text-muted small">Manually register an asset</span></summary>
        <form action="${ctx}/user/hosts" method="post">
            <div class="form-grid-3">
                <div><label>IP Address / Hostname *</label><input type="text" name="ip" required class="mono" placeholder="10.0.0.15"></div>
                <div><label>Hostname</label><input type="text" name="hostname" class="mono" placeholder="web01.corp.local"></div>
                <div><label>Operating System</label><input type="text" name="os" placeholder="Ubuntu 22.04"></div>
                <div><label>MAC Address</label><input type="text" name="mac" class="mono" placeholder="00:1A:2B:3C:4D:5E"></div>
                <div>
                    <label>Workspace</label>
                    <select name="projectId">
                        <option value="">-- No Workspace (shared) --</option>
                        <c:forEach var="p" items="${projects}">
                            <option value="${p.id}" ${selectedProjectId == p.id ? 'selected' : ''}><c:out value="${p.name}"/></option>
                        </c:forEach>
                    </select>
                </div>
                <div><label>Description</label><input type="text" name="description" placeholder="Role of the asset"></div>
            </div>
            <div class="checkbox-row">
                <label><input type="checkbox" name="owned" value="true"> Owned (compromised)</label>
                <label><input type="checkbox" name="important" value="true"> Business-critical</label>
            </div>
            <button type="submit" class="btn btn-primary">Add Host</button>
        </form>
    </details>

    <div class="card">
        <div class="card-header">
            <h2>Hosts <span class="text-muted small mono">(${fn:length(hosts)})</span></h2>
            <div class="chip-row">
                <a href="${ctx}/user/hosts" class="filter-chip ${empty selectedFlag ? 'active' : ''}">All</a>
                <a href="${ctx}/user/hosts?flag=owned" class="filter-chip ${selectedFlag == 'owned' ? 'active' : ''}">Owned</a>
                <a href="${ctx}/user/hosts?flag=important" class="filter-chip ${selectedFlag == 'important' ? 'active' : ''}">Critical assets</a>
            </div>
        </div>

        <form action="${ctx}/user/hosts" method="get" class="filter-bar">
            <input type="text" name="q" value="${fn:escapeXml(searchQuery)}" placeholder="IP, hostname, OS...">
            <select name="projectId">
                <option value="">All Workspaces</option>
                <c:forEach var="p" items="${projects}">
                    <option value="${p.id}" ${selectedProjectId == p.id ? 'selected' : ''}><c:out value="${p.name}"/></option>
                </c:forEach>
            </select>
            <button type="submit" class="btn btn-primary btn-sm">Filter</button>
            <a href="${ctx}/user/hosts" class="btn btn-secondary btn-sm">Reset</a>
        </form>

        <div class="table-wrap">
            <table>
                <thead>
                <tr>
                    <th>Host</th>
                    <th>Operating System</th>
                    <th>Workspace</th>
                    <th>Services</th>
                    <th>Findings</th>
                    <th>Worst Severity</th>
                    <sec:authorize access="hasRole('ADMIN')"><th></th></sec:authorize>
                </tr>
                </thead>
                <tbody>
                <c:if test="${empty hosts}">
                    <tr><td colspan="7" class="empty-state">No hosts yet. Add one above, import a scanner report or run a live scan.</td></tr>
                </c:if>
                <c:forEach var="h" items="${hosts}">
                    <tr>
                        <td>
                            <a class="row-title mono" href="${ctx}/user/hosts/${h.id}"><c:out value="${h.ip}"/></a>
                            <c:if test="${not empty h.hostname and h.hostname != h.ip}">
                                <div class="small text-muted mono"><c:out value="${h.hostname}"/></div>
                            </c:if>
                            <c:if test="${h.ownedFlag}"><span class="badge badge-owned">OWNED</span></c:if>
                            <c:if test="${h.importantFlag}"><span class="badge badge-important">CRITICAL ASSET</span></c:if>
                        </td>
                        <td class="small"><c:out value="${empty h.os ? '-' : h.os}"/></td>
                        <td>
                            <c:choose>
                                <c:when test="${not empty h.project}"><span class="role-pill"><c:out value="${h.project.name}"/></span></c:when>
                                <c:otherwise><span class="text-muted">-</span></c:otherwise>
                            </c:choose>
                        </td>
                        <td class="mono"><c:out value="${empty serviceCounts[h.id] ? 0 : serviceCounts[h.id]}"/></td>
                        <td class="mono">
                            <a class="link" href="${ctx}/user/vulnerabilities?hostId=${h.id}"><c:out value="${empty vulnCounts[h.id] ? 0 : vulnCounts[h.id]}"/></a>
                        </td>
                        <td>
                            <c:choose>
                                <c:when test="${not empty topSeverity[h.id]}">
                                    <span class="sev-pill sev-${topSeverity[h.id]}"><span class="sev-dot"></span><c:out value="${topSeverity[h.id]}"/></span>
                                </c:when>
                                <c:otherwise><span class="text-muted small">None</span></c:otherwise>
                            </c:choose>
                        </td>
                        <sec:authorize access="hasRole('ADMIN')">
                            <td>
                                <form action="${ctx}/admin/hosts/${h.id}/delete" method="post"
                                      onsubmit="return confirm('Delete this host with all its services, findings and credentials?');">
                                    <button type="submit" class="btn btn-danger btn-sm">Delete</button>
                                </form>
                            </td>
                        </sec:authorize>
                    </tr>
                </c:forEach>
                </tbody>
            </table>
        </div>
    </div>

    <jsp:include page="/WEB-INF/views/fragments/layout-end.jsp"/>
</body>
</html>
