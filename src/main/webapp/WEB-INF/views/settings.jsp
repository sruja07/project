<%@ page contentType="text/html;charset=UTF-8" language="java" %>
<%@ taglib prefix="c" uri="jakarta.tags.core" %>

<c:set var="pageTitle" value="Account Settings" scope="request"/>
<c:set var="activeNav" value="settings" scope="request"/>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>CyberPro — Settings</title>
    <link rel="stylesheet" href="${pageContext.request.contextPath}/css/cyberpro.css">
</head>
<body>
    <jsp:include page="/WEB-INF/views/fragments/layout-start.jsp"/>

    <div class="page-header">
        <div>
            <h1>Account &amp; Security Settings</h1>
            <p class="page-subtitle">Manage credentials and view runtime environment details for <c:out value="${email}"/>.</p>
        </div>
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
                <h2>Change Password</h2>
            </div>

            <form action="${pageContext.request.contextPath}/user/settings/password" method="post">
                <label for="currentPassword">Current Password</label>
                <input type="password" id="currentPassword" name="currentPassword" required>

                <label for="newPassword">New Password</label>
                <input type="password" id="newPassword" name="newPassword" required>

                <button type="submit" class="btn btn-primary">Update Password</button>
            </form>
        </div>

        <div class="card">
            <div class="card-header">
                <h2>Environment Details</h2>
            </div>

            <div class="kv-row">
                <span class="kv-label">Application</span>
                <span class="kv-value">CyberPro Vuln Manager</span>
            </div>
            <div class="kv-row">
                <span class="kv-label">Port</span>
                <span class="kv-value mono">8081</span>
            </div>
            <div class="kv-row">
                <span class="kv-label">Database</span>
                <span class="kv-value mono">miniproject (MySQL)</span>
            </div>
            <div class="kv-row">
                <span class="kv-label">Password Hashing</span>
                <span class="kv-value">BCrypt</span>
            </div>
        </div>
    </div>

    <jsp:include page="/WEB-INF/views/fragments/layout-end.jsp"/>
</body>
</html>
