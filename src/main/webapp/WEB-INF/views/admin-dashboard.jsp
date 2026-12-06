<%@ page contentType="text/html;charset=UTF-8" language="java" %>
<%@ taglib prefix="c" uri="jakarta.tags.core" %>

<c:set var="pageTitle" value="Admin Security Overview" scope="request"/>
<c:set var="activeNav" value="overview" scope="request"/>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>CyberPro — Admin Overview</title>
    <link rel="stylesheet" href="${pageContext.request.contextPath}/css/cyberpro.css">
</head>
<body>
    <jsp:include page="/WEB-INF/views/fragments/layout-start.jsp"/>
    <jsp:include page="/WEB-INF/views/fragments/overview-body.jsp"/>
    <jsp:include page="/WEB-INF/views/fragments/layout-end.jsp"/>
</body>
</html>
