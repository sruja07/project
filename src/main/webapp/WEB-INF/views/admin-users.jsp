<%@ page contentType="text/html;charset=UTF-8" language="java" %>
<%@ taglib prefix="c" uri="jakarta.tags.core" %>
<%@ taglib prefix="sec" uri="http://www.springframework.org/security/tags" %>

<c:set var="pageTitle" value="Manage Users" scope="request"/>
<c:set var="activeNav" value="users" scope="request"/>
<c:set var="ctx" value="${pageContext.request.contextPath}"/>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>CyberPro — Manage Users</title>
    <link rel="stylesheet" href="${ctx}/css/cyberpro.css">
</head>
<body>
    <jsp:include page="/WEB-INF/views/fragments/layout-start.jsp"/>

    <div class="page-header">
        <div>
            <h1>User Access Management</h1>
            <p class="page-subtitle">Provision CyberPro accounts with BCrypt passwords, change roles, reset passwords and review workspace access.</p>
        </div>
    </div>

    <c:if test="${not empty successMessage}">
        <div class="alert alert-success"><c:out value="${successMessage}"/></div>
    </c:if>
    <c:if test="${not empty errorMessage}">
        <div class="alert alert-error"><c:out value="${errorMessage}"/></div>
    </c:if>

    <div class="card">
        <div class="card-header">
            <h2>Create New User</h2>
        </div>

        <form action="${ctx}/admin/users" method="post">
            <div class="form-grid">
                <div>
                    <label for="userName">Email (User ID)</label>
                    <input type="email" id="userName" name="userName" required placeholder="e.g. analyst@abc.com">
                </div>

                <div>
                    <label for="password">Password</label>
                    <input type="password" id="password" name="password" required placeholder="Enter password">
                </div>

                <div>
                    <label for="roleId">Role</label>
                    <select id="roleId" name="roleId" required>
                        <c:forEach var="r" items="${roles}">
                            <option value="${r.roleId}"><c:out value="${r.roleName}"/></option>
                        </c:forEach>
                    </select>
                </div>
            </div>

            <button type="submit" class="btn btn-primary">Create User</button>
        </form>
    </div>

    <div class="card">
        <div class="card-header">
            <h2>Registered Users</h2>
        </div>

        <sec:authentication property="name" var="me"/>
        <div class="table-wrap">
            <table>
                <thead>
                <tr>
                    <th>ID</th>
                    <th>Email / Username</th>
                    <th>Assigned Roles</th>
                    <th>Workspaces</th>
                    <th>Manage</th>
                </tr>
                </thead>
                <tbody>
                <c:forEach var="u" items="${users}">
                    <tr>
                        <td class="mono">#<c:out value="${u.userId}"/></td>
                        <td>
                            <strong><c:out value="${u.userName}"/></strong>
                            <c:if test="${u.userName == me}"><span class="badge badge-active">YOU</span></c:if>
                        </td>
                        <td>
                            <c:forEach var="r" items="${u.roles}">
                                <span class="role-pill"><c:out value="${r.roleName}"/></span>
                            </c:forEach>
                        </td>
                        <td class="small">
                            <c:forEach var="p" items="${projects}">
                                <c:if test="${p.hasUser(u.userId)}"><span class="user-pill"><c:out value="${p.name}"/></span></c:if>
                            </c:forEach>
                        </td>
                        <td style="min-width: 220px;">
                            <c:choose>
                                <c:when test="${u.userName == me}">
                                    <span class="text-muted small">Use Settings to change your own password.</span>
                                </c:when>
                                <c:otherwise>
                                    <form action="${ctx}/admin/users/${u.userId}/role" method="post" class="inline-form" style="margin-bottom: 0.4rem;">
                                        <select name="roleId">
                                            <c:forEach var="r" items="${roles}">
                                                <c:set var="hasRole" value="false"/>
                                                <c:forEach var="ur" items="${u.roles}"><c:if test="${ur.roleId == r.roleId}"><c:set var="hasRole" value="true"/></c:if></c:forEach>
                                                <option value="${r.roleId}" ${hasRole ? 'selected' : ''}><c:out value="${r.roleName}"/></option>
                                            </c:forEach>
                                        </select>
                                        <button type="submit" class="btn btn-secondary btn-sm">Set Role</button>
                                    </form>
                                    <details class="inline-edit">
                                        <summary>Reset password / delete</summary>
                                        <form action="${ctx}/admin/users/${u.userId}/password" method="post" class="inline-form" style="margin-bottom: 0.5rem;">
                                            <input type="password" name="newPassword" minlength="6" required placeholder="New password" style="margin-bottom: 0;">
                                            <button type="submit" class="btn btn-primary btn-sm">Reset</button>
                                        </form>
                                        <form action="${ctx}/admin/users/${u.userId}/delete" method="post"
                                              onsubmit="return confirm('Delete this user account?');">
                                            <button type="submit" class="btn btn-danger btn-sm">Delete User</button>
                                        </form>
                                    </details>
                                </c:otherwise>
                            </c:choose>
                        </td>
                    </tr>
                </c:forEach>
                </tbody>
            </table>
        </div>
    </div>

    <jsp:include page="/WEB-INF/views/fragments/layout-end.jsp"/>
</body>
</html>
