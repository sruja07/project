<%@ page contentType="text/html;charset=UTF-8" language="java" %>
<%@ taglib prefix="c" uri="jakarta.tags.core" %>
<%@ taglib prefix="fn" uri="jakarta.tags.functions" %>
<%@ taglib prefix="sec" uri="http://www.springframework.org/security/tags" %>

<c:set var="pageTitle" value="Credentials" scope="request"/>
<c:set var="activeNav" value="credentials" scope="request"/>
<c:set var="ctx" value="${pageContext.request.contextPath}"/>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>CyberPro — Credentials</title>
    <link rel="stylesheet" href="${ctx}/css/cyberpro.css">
</head>
<body>
    <jsp:include page="/WEB-INF/views/fragments/layout-start.jsp"/>

    <div class="page-header">
        <div>
            <h1>Credentials Vault</h1>
            <p class="page-subtitle">Usernames, passwords and hashes recovered during the engagement, linked to hosts and services.</p>
        </div>
    </div>

    <div class="notice">
        Credentials are visible to everyone assigned to the workspace. Store only data covered by your rules of engagement
        and remove it when the assessment ends.
    </div>

    <c:if test="${not empty successMessage}">
        <div class="alert alert-success"><c:out value="${successMessage}"/></div>
    </c:if>
    <c:if test="${not empty errorMessage}">
        <div class="alert alert-error"><c:out value="${errorMessage}"/></div>
    </c:if>

    <details class="card panel">
        <summary><h2>Add Credential</h2><span class="text-muted small">Link it to a host (and service) or a workspace</span></summary>
        <form action="${ctx}/user/credentials" method="post">
            <div class="form-grid-3">
                <div><label>Username *</label><input type="text" name="username" required class="mono"></div>
                <div><label>Password / Hash</label><input type="text" name="password" class="mono"></div>
                <div>
                    <label>Workspace</label>
                    <select name="projectId">
                        <option value="">-- No Workspace (shared) --</option>
                        <c:forEach var="p" items="${projects}"><option value="${p.id}"><c:out value="${p.name}"/></option></c:forEach>
                    </select>
                </div>
                <div>
                    <label>Host</label>
                    <select name="hostId">
                        <option value="">-- None --</option>
                        <c:forEach var="h" items="${hosts}"><option value="${h.id}"><c:out value="${h.label}"/></option></c:forEach>
                    </select>
                </div>
                <div class="form-full" style="grid-column: span 2;">
                    <label>Notes</label><input type="text" name="description" placeholder="e.g. Found in /var/www/config.php, valid for SSH">
                </div>
            </div>
            <button type="submit" class="btn btn-primary">Save Credential</button>
        </form>
    </details>

    <div class="card">
        <div class="card-header"><h2>Stored Credentials <span class="text-muted small mono">(${fn:length(credentials)})</span></h2></div>

        <form action="${ctx}/user/credentials" method="get" class="filter-bar">
            <select name="projectId">
                <option value="">All Workspaces</option>
                <c:forEach var="p" items="${projects}">
                    <option value="${p.id}" ${selectedProjectId == p.id ? 'selected' : ''}><c:out value="${p.name}"/></option>
                </c:forEach>
            </select>
            <select name="hostId">
                <option value="">All Hosts</option>
                <c:forEach var="h" items="${hosts}">
                    <option value="${h.id}" ${selectedHostId == h.id ? 'selected' : ''}><c:out value="${h.label}"/></option>
                </c:forEach>
            </select>
            <button type="submit" class="btn btn-primary btn-sm">Filter</button>
            <a href="${ctx}/user/credentials" class="btn btn-secondary btn-sm">Reset</a>
        </form>

        <div class="table-wrap">
            <table>
                <thead><tr><th>Username</th><th>Password</th><th>Host / Service</th><th>Workspace</th><th>Notes</th><th>Added</th><th></th></tr></thead>
                <tbody>
                <c:if test="${empty credentials}">
                    <tr><td colspan="7" class="empty-state">No credentials stored.</td></tr>
                </c:if>
                <sec:authentication property="name" var="me"/>
                <c:forEach var="cr" items="${credentials}">
                    <tr>
                        <td class="mono"><strong><c:out value="${cr.username}"/></strong></td>
                        <td class="mono nowrap">
                            <span data-secret="${fn:escapeXml(cr.password)}">&bull;&bull;&bull;&bull;&bull;&bull;</span>
                            <button type="button" class="btn btn-ghost btn-sm" onclick="reveal(this)">Show</button>
                        </td>
                        <td class="mono small">
                            <c:choose>
                                <c:when test="${not empty cr.host}">
                                    <a class="link" href="${ctx}/user/hosts/${cr.host.id}"><c:out value="${cr.host.ip}"/></a>
                                    <c:if test="${not empty cr.service}"> &middot; <c:out value="${cr.service.label}"/></c:if>
                                </c:when>
                                <c:otherwise>-</c:otherwise>
                            </c:choose>
                        </td>
                        <td><c:if test="${not empty cr.project}"><span class="role-pill"><c:out value="${cr.project.name}"/></span></c:if></td>
                        <td class="small"><c:out value="${cr.description}"/></td>
                        <td class="small text-muted"><c:out value="${cr.createdBy}"/><br><span class="mono"><c:out value="${fn:substring(fn:replace(cr.createdAt, 'T', ' '), 0, 16)}"/></span></td>
                        <td>
                            <c:if test="${isAdmin or cr.createdBy == me}">
                                <form action="${ctx}/user/credentials/${cr.id}/delete" method="post"
                                      onsubmit="return confirm('Delete this credential?');">
                                    <button type="submit" class="btn btn-danger btn-sm">Delete</button>
                                </form>
                            </c:if>
                        </td>
                    </tr>
                </c:forEach>
                </tbody>
            </table>
        </div>
    </div>

    <script>
        function reveal(btn) {
            var span = btn.previousElementSibling;
            if (btn.textContent === 'Show') {
                span.textContent = span.getAttribute('data-secret') || '(empty)';
                btn.textContent = 'Hide';
            } else {
                span.innerHTML = '&bull;&bull;&bull;&bull;&bull;&bull;';
                btn.textContent = 'Show';
            }
        }
    </script>

    <jsp:include page="/WEB-INF/views/fragments/layout-end.jsp"/>
</body>
</html>
