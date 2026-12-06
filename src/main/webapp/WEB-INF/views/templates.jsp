<%@ page contentType="text/html;charset=UTF-8" language="java" %>
<%@ taglib prefix="c" uri="jakarta.tags.core" %>
<%@ taglib prefix="fn" uri="jakarta.tags.functions" %>
<%@ taglib prefix="sec" uri="http://www.springframework.org/security/tags" %>

<c:set var="pageTitle" value="Knowledge Base" scope="request"/>
<c:set var="activeNav" value="templates" scope="request"/>
<c:set var="ctx" value="${pageContext.request.contextPath}"/>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>CyberPro — Knowledge Base</title>
    <link rel="stylesheet" href="${ctx}/css/cyberpro.css">
</head>
<body>
    <jsp:include page="/WEB-INF/views/fragments/layout-start.jsp"/>

    <div class="page-header">
        <div>
            <h1>Vulnerability Knowledge Base</h1>
            <p class="page-subtitle">Reusable templates with standard descriptions and remediation advice, so every report is consistent.</p>
        </div>
        <div class="action-row">
            <a href="${ctx}/user/templates/export" class="btn btn-secondary">Export CSV</a>
        </div>
    </div>

    <c:if test="${not empty successMessage}">
        <div class="alert alert-success"><c:out value="${successMessage}"/></div>
    </c:if>
    <c:if test="${not empty errorMessage}">
        <div class="alert alert-error"><c:out value="${errorMessage}"/></div>
    </c:if>

    <div class="dashboard-grid">
        <div>
            <div class="card">
                <div class="card-header"><h2>Templates <span class="text-muted small mono">(${fn:length(templates)})</span></h2></div>
                <form action="${ctx}/user/templates" method="get" class="filter-bar">
                    <input type="text" name="q" value="${fn:escapeXml(searchQuery)}" placeholder="Search name, CWE, text...">
                    <select name="severity">
                        <option value="">All Severities</option>
                        <c:forEach var="s" items="${severities}">
                            <option value="${s}" ${selectedSeverity == s ? 'selected' : ''}>${s}</option>
                        </c:forEach>
                    </select>
                    <button type="submit" class="btn btn-primary btn-sm">Filter</button>
                    <a href="${ctx}/user/templates" class="btn btn-secondary btn-sm">Reset</a>
                </form>

                <c:if test="${empty templates}"><p class="empty-state">No templates match.</p></c:if>
                <c:forEach var="t" items="${templates}">
                    <div style="border: 1px solid #E2E8F0; border-radius: 12px; padding: 0.9rem 1rem; margin-bottom: 0.75rem;">
                        <div style="display: flex; justify-content: space-between; gap: 1rem; flex-wrap: wrap; align-items: center;">
                            <div>
                                <strong><c:out value="${t.name}"/></strong>
                                <span class="sev-pill sev-${t.severity}" style="margin-left: 0.4rem;"><span class="sev-dot"></span><c:out value="${t.severity}"/></span>
                                <c:if test="${not empty t.cwe}"><span class="badge mono"><c:out value="${t.cwe}"/></span></c:if>
                                <c:if test="${not empty t.easeOfResolution}"><span class="badge">fix: <c:out value="${t.easeOfResolution}"/></span></c:if>
                            </div>
                            <div class="action-row">
                                <a href="${ctx}/user/vulnerabilities?templateId=${t.id}#new" class="btn btn-primary btn-sm">Use Template</a>
                                <sec:authorize access="hasRole('ADMIN')">
                                    <form action="${ctx}/admin/templates/${t.id}/delete" method="post"
                                          onsubmit="return confirm('Delete this template?');">
                                        <button type="submit" class="btn btn-danger btn-sm">Delete</button>
                                    </form>
                                </sec:authorize>
                            </div>
                        </div>
                        <div class="small text-muted" style="margin-top: 0.35rem;"><c:out value="${t.description}"/></div>
                        <details class="inline-edit" style="margin-top: 0.4rem;">
                            <summary>View / edit</summary>
                            <form action="${ctx}/user/templates/${t.id}/edit" method="post">
                                <label class="small">Name</label><input type="text" name="name" required value="${fn:escapeXml(t.name)}">
                                <div class="form-grid-3">
                                    <div>
                                        <label class="small">Severity</label>
                                        <select name="severity">
                                            <c:forEach var="s" items="${severities}"><option value="${s}" ${t.severity == s ? 'selected' : ''}>${s}</option></c:forEach>
                                        </select>
                                    </div>
                                    <div><label class="small">CWE</label><input type="text" name="cwe" class="mono" value="${fn:escapeXml(t.cwe)}"></div>
                                    <div>
                                        <label class="small">Ease of Resolution</label>
                                        <select name="easeOfResolution">
                                            <option value="">--</option>
                                            <c:forEach var="e" items="${['trivial','simple','moderate','difficult','infeasible']}">
                                                <option value="${e}" ${t.easeOfResolution == e ? 'selected' : ''}>${e}</option>
                                            </c:forEach>
                                        </select>
                                    </div>
                                </div>
                                <label class="small">Description</label><textarea name="description" rows="3"><c:out value="${t.description}"/></textarea>
                                <label class="small">Resolution</label><textarea name="resolution" rows="3"><c:out value="${t.resolution}"/></textarea>
                                <label class="small">References (one per line)</label><textarea name="refs" rows="2" class="mono"><c:out value="${t.refs}"/></textarea>
                                <button type="submit" class="btn btn-primary btn-sm">Save Template</button>
                            </form>
                        </details>
                    </div>
                </c:forEach>
            </div>
        </div>

        <div>
            <div class="card">
                <div class="card-header"><h2>New Template</h2></div>
                <form action="${ctx}/user/templates" method="post">
                    <label>Name *</label><input type="text" name="name" required placeholder="e.g. Exposed .git Directory">
                    <label>Severity</label>
                    <select name="severity">
                        <c:forEach var="s" items="${severities}"><option value="${s}" ${s == 'Medium' ? 'selected' : ''}>${s}</option></c:forEach>
                    </select>
                    <label>CWE</label><input type="text" name="cwe" class="mono" placeholder="CWE-538">
                    <label>Ease of Resolution</label>
                    <select name="easeOfResolution">
                        <option value="">--</option>
                        <c:forEach var="e" items="${['trivial','simple','moderate','difficult','infeasible']}"><option value="${e}">${e}</option></c:forEach>
                    </select>
                    <label>Description</label><textarea name="description" rows="3"></textarea>
                    <label>Resolution</label><textarea name="resolution" rows="3"></textarea>
                    <label>References</label><textarea name="refs" rows="2" class="mono" placeholder="https://..."></textarea>
                    <button type="submit" class="btn btn-primary">Create Template</button>
                </form>
            </div>

            <div class="card">
                <div class="card-header"><h2>Import Templates</h2></div>
                <p class="small text-muted" style="margin-bottom: 0.75rem;">
                    CSV with columns <span class="mono">Name, Severity, CWE, Ease of Resolution, Description, Resolution, References</span>
                    (the same format as Export CSV). Existing names are skipped.
                </p>
                <form action="${ctx}/user/templates/import" method="post" enctype="multipart/form-data">
                    <input type="file" name="file" accept=".csv" required>
                    <button type="submit" class="btn btn-secondary">Import CSV</button>
                </form>
            </div>
        </div>
    </div>

    <jsp:include page="/WEB-INF/views/fragments/layout-end.jsp"/>
</body>
</html>
