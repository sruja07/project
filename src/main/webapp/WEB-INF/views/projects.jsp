<%@ page contentType="text/html;charset=UTF-8" language="java" %>
<%@ taglib prefix="c" uri="jakarta.tags.core" %>
<%@ taglib prefix="fn" uri="jakarta.tags.functions" %>
<%@ taglib prefix="sec" uri="http://www.springframework.org/security/tags" %>

<c:set var="pageTitle" value="Workspaces" scope="request"/>
<c:set var="activeNav" value="projects" scope="request"/>
<c:set var="ctx" value="${pageContext.request.contextPath}"/>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>CyberPro — Workspaces</title>
    <link rel="stylesheet" href="${ctx}/css/cyberpro.css">
</head>
<body>
    <jsp:include page="/WEB-INF/views/fragments/layout-start.jsp"/>

    <div class="page-header">
        <div>
            <h1>Workspaces</h1>
            <p class="page-subtitle">Each engagement / project keeps its own hosts, services, findings, credentials and team.</p>
        </div>
    </div>

    <c:if test="${not empty successMessage}">
        <div class="alert alert-success"><c:out value="${successMessage}"/></div>
    </c:if>
    <c:if test="${not empty errorMessage}">
        <div class="alert alert-error"><c:out value="${errorMessage}"/></div>
    </c:if>

    <sec:authorize access="hasRole('ADMIN')">
        <details class="card panel">
            <summary><h2>Create Workspace</h2><span class="text-muted small">New engagement with scope, dates and team</span></summary>
            <form action="${ctx}/admin/projects" method="post">
                <div class="form-grid">
                    <div>
                        <label for="name">Workspace Name *</label>
                        <input type="text" id="name" name="name" required placeholder="e.g. Student Portal Web App">
                    </div>

                    <div>
                        <label for="customer">Customer / Owner</label>
                        <input type="text" id="customer" name="customer" placeholder="e.g. College IT Department">
                    </div>

                    <div>
                        <label for="targetUrl">Primary Target URL / Asset</label>
                        <input type="text" id="targetUrl" name="targetUrl" class="mono"
                               placeholder="e.g. https://portal.college.edu">
                    </div>

                    <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 0 1rem;">
                        <div><label for="startDate">Start Date</label><input type="date" id="startDate" name="startDate"></div>
                        <div><label for="endDate">End Date</label><input type="date" id="endDate" name="endDate"></div>
                    </div>

                    <div>
                        <label for="description">Description</label>
                        <textarea id="description" name="description" rows="3" placeholder="Assessment goals and notes"></textarea>
                    </div>

                    <div>
                        <label for="scope">In-Scope Targets (one per line)</label>
                        <textarea id="scope" name="scope" rows="3" class="mono" placeholder="10.0.0.0/24&#10;portal.college.edu"></textarea>
                    </div>
                </div>

                <label>Assign Team Members</label>
                <div class="checkbox-list">
                    <c:forEach var="u" items="${allUsers}">
                        <label class="checkbox-item">
                            <input type="checkbox" name="userIds" value="${u.userId}">
                            <span><c:out value="${u.userName}"/></span>
                        </label>
                    </c:forEach>
                </div>

                <button type="submit" class="btn btn-primary">Create Workspace</button>
            </form>
        </details>
    </sec:authorize>

    <div class="card">
        <div class="card-header">
            <h2>
                <sec:authorize access="hasRole('ADMIN')">All Workspaces</sec:authorize>
                <sec:authorize access="!hasRole('ADMIN')">My Assigned Workspaces</sec:authorize>
            </h2>
        </div>

        <div class="table-wrap">
            <table>
                <thead>
                <tr>
                    <th>ID</th>
                    <th>Workspace</th>
                    <th>Target</th>
                    <th>Team</th>
                    <th>Hosts</th>
                    <th>Findings</th>
                    <sec:authorize access="hasRole('ADMIN')">
                        <th>Manage</th>
                    </sec:authorize>
                </tr>
                </thead>
                <tbody>
                <c:if test="${empty projects}">
                    <tr>
                        <td colspan="7" class="empty-state">No workspaces found.</td>
                    </tr>
                </c:if>
                <c:forEach var="p" items="${projects}">
                    <tr>
                        <td class="mono">#<c:out value="${p.id}"/></td>
                        <td>
                            <a class="row-title" href="${ctx}/user/projects/${p.id}"><c:out value="${p.name}"/></a>
                            <span class="badge ${p.activeFlag ? 'badge-active' : 'badge-archived'}">${p.activeFlag ? 'ACTIVE' : 'ARCHIVED'}</span>
                            <c:if test="${not empty p.customer}">
                                <div class="small text-muted">Customer: <c:out value="${p.customer}"/></div>
                            </c:if>
                            <c:if test="${not empty p.description}">
                                <div style="font-size: 0.82rem; color: #64748B;"><c:out value="${p.description}"/></div>
                            </c:if>
                            <c:if test="${not empty p.startDate or not empty p.endDate}">
                                <div class="small mono text-muted"><c:out value="${p.startDate}"/> &rarr; <c:out value="${p.endDate}"/></div>
                            </c:if>
                        </td>
                        <td class="mono" style="font-size: 0.82rem;"><c:out value="${p.targetUrl}"/></td>
                        <td>
                            <c:if test="${empty p.assignedUsers}">
                                <span style="color: #94A3B8; font-size: 0.85rem;">Unassigned</span>
                            </c:if>
                            <c:forEach var="au" items="${p.assignedUsers}">
                                <span class="user-pill"><c:out value="${au.userName}"/></span>
                            </c:forEach>
                        </td>
                        <td class="mono">
                            <a class="link" href="${ctx}/user/hosts?projectId=${p.id}"><c:out value="${empty hostCounts[p.id] ? 0 : hostCounts[p.id]}"/></a>
                        </td>
                        <td>
                            <a href="${ctx}/user/vulnerabilities?projectId=${p.id}" class="btn btn-secondary btn-sm">
                                <c:out value="${empty vulnCounts[p.id] ? 0 : vulnCounts[p.id]}"/> findings &rarr;
                            </a>
                            <c:if test="${not empty criticalCounts[p.id]}">
                                <div class="small" style="color:#991B1B; margin-top: 0.2rem;"><c:out value="${criticalCounts[p.id]}"/> critical/high</div>
                            </c:if>
                        </td>
                        <sec:authorize access="hasRole('ADMIN')">
                            <td style="min-width: 210px;">
                                <details class="inline-edit">
                                    <summary>Team</summary>
                                    <form action="${ctx}/admin/projects/${p.id}/assign" method="post">
                                        <div style="display: flex; flex-direction: column; gap: 0.25rem; margin-bottom: 0.5rem;">
                                            <c:forEach var="u" items="${allUsers}">
                                                <label style="font-weight: 400; font-size: 0.84rem; margin-bottom: 0; display: flex; align-items: center; gap: 0.35rem;">
                                                    <input type="checkbox" name="userIds" value="${u.userId}"
                                                           ${p.hasUser(u.userId) ? 'checked' : ''}>
                                                    <span><c:out value="${u.userName}"/></span>
                                                </label>
                                            </c:forEach>
                                        </div>
                                        <button type="submit" class="btn btn-primary btn-sm">Save Users</button>
                                    </form>
                                </details>
                                <div class="action-row" style="margin-top: 0.4rem;">
                                    <a href="${ctx}/user/projects/${p.id}#edit" class="btn btn-secondary btn-sm">Edit</a>
                                    <form action="${ctx}/admin/projects/${p.id}/toggle" method="post">
                                        <button type="submit" class="btn btn-secondary btn-sm">${p.activeFlag ? 'Archive' : 'Re-activate'}</button>
                                    </form>
                                    <form action="${ctx}/admin/projects/${p.id}/delete" method="post"
                                          onsubmit="return confirm('Delete this workspace and ALL its hosts, services, findings and credentials? This cannot be undone.');">
                                        <button type="submit" class="btn btn-danger btn-sm">Delete</button>
                                    </form>
                                </div>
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
