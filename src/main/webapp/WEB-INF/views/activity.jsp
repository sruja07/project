<%@ page contentType="text/html;charset=UTF-8" language="java" %>
<%@ taglib prefix="c" uri="jakarta.tags.core" %>
<%@ taglib prefix="fn" uri="jakarta.tags.functions" %>

<c:set var="pageTitle" value="Activity Feed" scope="request"/>
<c:set var="activeNav" value="activity" scope="request"/>
<c:set var="ctx" value="${pageContext.request.contextPath}"/>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>CyberPro — Activity Feed</title>
    <link rel="stylesheet" href="${ctx}/css/cyberpro.css">
</head>
<body>
    <jsp:include page="/WEB-INF/views/fragments/layout-start.jsp"/>

    <div class="page-header">
        <div>
            <h1>Activity Feed &amp; Audit Trail</h1>
            <p class="page-subtitle">Who changed what and when: findings, hosts, imports, scans, exports and user administration.</p>
        </div>
    </div>

    <form action="${ctx}/user/activity" method="get" class="filter-bar">
        <select name="projectId">
            <option value="">All Workspaces</option>
            <c:forEach var="p" items="${projects}">
                <option value="${p.id}" ${selectedProjectId == p.id ? 'selected' : ''}><c:out value="${p.name}"/></option>
            </c:forEach>
        </select>
        <select name="action">
            <option value="">All Actions</option>
            <c:forEach var="a" items="${['CREATE','UPDATE','DELETE','COMMENT','UPLOAD','IMPORT','SCAN','EXPORT','BULK']}">
                <option value="${a}" ${selectedAction == a ? 'selected' : ''}>${a}</option>
            </c:forEach>
        </select>
        <input type="text" name="username" value="${fn:escapeXml(selectedUser)}" placeholder="User e-mail">
        <button type="submit" class="btn btn-primary btn-sm">Filter</button>
        <a href="${ctx}/user/activity" class="btn btn-secondary btn-sm">Reset</a>
    </form>

    <div class="dashboard-grid">
        <div class="card">
            <div class="card-header"><h2>Timeline <span class="text-muted small mono">(latest ${fn:length(entries)})</span></h2></div>
            <c:if test="${empty entries}"><p class="empty-state">No activity matches.</p></c:if>
            <ul class="timeline">
                <c:forEach var="a" items="${entries}">
                    <li class="act-${a.action}">
                        <div class="timeline-text">
                            <span class="badge">${a.action}</span>
                            <c:choose>
                                <c:when test="${a.objectType == 'Vulnerability' and not empty a.objectId}">
                                    <a class="link" href="${ctx}/user/vulnerabilities/${a.objectId}"><c:out value="${a.details}"/></a>
                                </c:when>
                                <c:when test="${a.objectType == 'Host' and not empty a.objectId}">
                                    <a class="link" href="${ctx}/user/hosts/${a.objectId}"><c:out value="${a.details}"/></a>
                                </c:when>
                                <c:otherwise><c:out value="${a.details}"/></c:otherwise>
                            </c:choose>
                        </div>
                        <div class="timeline-meta">
                            <c:out value="${a.username}"/> &bull;
                            <c:out value="${fn:substring(fn:replace(a.createdAt, 'T', ' '), 0, 19)}"/>
                            <c:if test="${not empty a.project}"> &bull; <c:out value="${a.project.name}"/></c:if>
                        </div>
                    </li>
                </c:forEach>
            </ul>
        </div>

        <div class="card">
            <div class="card-header"><h2>Tool Runs</h2>
                <a href="${ctx}/user/import" class="btn btn-secondary btn-sm">Import</a></div>
            <c:if test="${empty runs}"><p class="text-muted small">No imports or scans yet.</p></c:if>
            <c:forEach var="r" items="${runs}">
                <div class="comment">
                    <div class="comment-head">
                        <span><span class="badge badge-tool"><c:out value="${r.tool}"/></span>
                            <span class="badge ${r.status == 'success' ? 'badge-confirmed' : 'badge-error'}"><c:out value="${r.status}"/></span></span>
                        <span class="mono"><c:out value="${fn:substring(fn:replace(r.startedAt, 'T', ' '), 0, 16)}"/></span>
                    </div>
                    <div class="small mono" style="word-break: break-all;"><c:out value="${r.command}"/></div>
                    <div class="small text-muted"><c:out value="${r.message}"/></div>
                    <div class="small text-muted">by <c:out value="${r.username}"/> &bull; <c:out value="${r.durationLabel}"/></div>
                </div>
            </c:forEach>
        </div>
    </div>

    <jsp:include page="/WEB-INF/views/fragments/layout-end.jsp"/>
</body>
</html>
