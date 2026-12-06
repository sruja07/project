<%@ page contentType="text/html;charset=UTF-8" language="java" %>
<%@ taglib prefix="c" uri="jakarta.tags.core" %>

<c:set var="pageTitle" value="Access Denied" scope="request"/>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>CyberPro — Access Denied</title>
    <link rel="stylesheet" href="${pageContext.request.contextPath}/css/cyberpro.css">
</head>
<body>
    <jsp:include page="/WEB-INF/views/fragments/layout-start.jsp"/>

    <div class="card" style="max-width: 560px; margin: 2.5rem auto; text-align: center; padding: 2.5rem;">
        <div class="mono" style="font-size: 3rem; font-weight: 700; color: #DC2626; margin-bottom: 0.35rem;">403</div>
        <h1 style="font-size: 1.45rem; margin-bottom: 0.6rem;">Access Denied</h1>
        <p class="page-subtitle" style="margin-bottom: 1.5rem;">
            Your current role does not have permission to access this resource.
        </p>
        <a href="${pageContext.request.contextPath}/dashboard" class="btn btn-primary">Return to Overview</a>
    </div>

    <jsp:include page="/WEB-INF/views/fragments/layout-end.jsp"/>
</body>
</html>
