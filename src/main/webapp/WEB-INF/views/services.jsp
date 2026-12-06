<%@ page contentType="text/html;charset=UTF-8" language="java" %>
<%@ taglib prefix="c" uri="jakarta.tags.core" %>
<%@ taglib prefix="fn" uri="jakarta.tags.functions" %>
<%@ taglib prefix="sec" uri="http://www.springframework.org/security/tags" %>

<c:set var="pageTitle" value="Services" scope="request"/>
<c:set var="activeNav" value="services" scope="request"/>
<c:set var="ctx" value="${pageContext.request.contextPath}"/>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>CyberPro — Services</title>
    <link rel="stylesheet" href="${ctx}/css/cyberpro.css">
</head>
<body>
    <jsp:include page="/WEB-INF/views/fragments/layout-start.jsp"/>

    <div class="page-header">
        <div>
            <h1>Service Inventory</h1>
            <p class="page-subtitle">Open ports and running software across all hosts in your workspaces.</p>
        </div>
        <a href="${ctx}/user/hosts" class="btn btn-secondary">View Hosts</a>
    </div>

    <c:if test="${not empty successMessage}">
        <div class="alert alert-success"><c:out value="${successMessage}"/></div>
    </c:if>

    <div class="dashboard-grid">
        <div class="card">
            <div class="card-header"><h2>Services <span class="text-muted small mono">(${fn:length(services)})</span></h2></div>

            <form action="${ctx}/user/services" method="get" class="filter-bar">
                <input type="text" name="q" value="${fn:escapeXml(searchQuery)}" placeholder="Port, name, banner or host...">
                <select name="status">
                    <option value="">Any Status</option>
                    <c:forEach var="st" items="${['open','closed','filtered']}">
                        <option value="${st}" ${selectedStatus == st ? 'selected' : ''}>${st}</option>
                    </c:forEach>
                </select>
                <select name="projectId">
                    <option value="">All Workspaces</option>
                    <c:forEach var="p" items="${projects}">
                        <option value="${p.id}" ${selectedProjectId == p.id ? 'selected' : ''}><c:out value="${p.name}"/></option>
                    </c:forEach>
                </select>
                <button type="submit" class="btn btn-primary btn-sm">Filter</button>
                <a href="${ctx}/user/services" class="btn btn-secondary btn-sm">Reset</a>
            </form>

            <div class="table-wrap">
                <table>
                    <thead><tr><th>Host</th><th>Port</th><th>Name</th><th>Status</th><th>Version / Banner</th><th>Findings</th>
                        <sec:authorize access="hasRole('ADMIN')"><th></th></sec:authorize></tr></thead>
                    <tbody>
                    <c:if test="${empty services}">
                        <tr><td colspan="7" class="empty-state">No services found.</td></tr>
                    </c:if>
                    <c:forEach var="s" items="${services}">
                        <tr>
                            <td><a class="link mono" href="${ctx}/user/hosts/${s.host.id}"><c:out value="${s.host.label}"/></a></td>
                            <td class="mono"><strong><c:out value="${s.port}"/></strong>/<c:out value="${s.protocol}"/></td>
                            <td><c:out value="${s.name}"/></td>
                            <td><span class="badge ${s.status == 'open' ? 'badge-active' : ''}"><c:out value="${s.status}"/></span></td>
                            <td class="small mono"><c:out value="${s.version}"/></td>
                            <td class="mono"><c:out value="${empty vulnCounts[s.id] ? 0 : vulnCounts[s.id]}"/></td>
                            <sec:authorize access="hasRole('ADMIN')">
                                <td>
                                    <form action="${ctx}/admin/services/${s.id}/delete" method="post"
                                          onsubmit="return confirm('Delete this service and its findings?');">
                                        <input type="hidden" name="returnTo" value="services">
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

        <div class="card">
            <div class="card-header"><h2>Most Exposed Ports</h2></div>
            <c:if test="${empty topPorts}"><p class="text-muted small">Nothing discovered yet.</p></c:if>
            <c:set var="maxPort" value="${empty topPorts ? 1 : topPorts[0].value}"/>
            <c:forEach var="e" items="${topPorts}">
                <div class="bar-row" style="grid-template-columns: 110px minmax(0,1fr) 36px;">
                    <span class="bar-label mono small"><c:out value="${e.key}"/></span>
                    <span class="bar-track"><span class="bar-fill" style="display:block; width: ${e.value * 100 / maxPort}%"></span></span>
                    <span class="bar-value"><c:out value="${e.value}"/></span>
                </div>
            </c:forEach>
        </div>
    </div>

    <jsp:include page="/WEB-INF/views/fragments/layout-end.jsp"/>
</body>
</html>
