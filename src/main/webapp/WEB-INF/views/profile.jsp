<%@ page contentType="text/html;charset=UTF-8" language="java" %>
<%@ taglib prefix="c" uri="jakarta.tags.core" %>

<c:set var="pageTitle" value="My Profile" scope="request"/>
<c:set var="activeNav" value="profile" scope="request"/>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>CyberPro — My Profile</title>
    <link rel="stylesheet" href="${pageContext.request.contextPath}/css/cyberpro.css">
</head>
<body>
    <jsp:include page="/WEB-INF/views/fragments/layout-start.jsp"/>

    <div class="page-header">
        <div>
            <h1>My Profile</h1>
            <p class="page-subtitle">Authenticated CyberPro identity and active role assignment.</p>
        </div>
        <a href="${pageContext.request.contextPath}/user/settings" class="btn btn-secondary">Security Settings</a>
    </div>

    <div class="card" style="max-width: 720px;">
        <div class="card-header">
            <h2>Account Summary</h2>
        </div>

        <c:if test="${not empty userId}">
            <div class="kv-row">
                <span class="kv-label">User ID</span>
                <span class="kv-value mono">#<c:out value="${userId}"/></span>
            </div>
        </c:if>

        <div class="kv-row">
            <span class="kv-label">Email</span>
            <span class="kv-value"><c:out value="${email}"/></span>
        </div>

        <div class="kv-row">
            <span class="kv-label">Role</span>
            <span>
                <c:forEach var="r" items="${roles}">
                    <span class="role-pill"><c:out value="${r}"/></span>
                </c:forEach>
            </span>
        </div>
    </div>

    <jsp:include page="/WEB-INF/views/fragments/layout-end.jsp"/>
</body>
</html>
