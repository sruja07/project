<%@ page contentType="text/html;charset=UTF-8" language="java" %>
<%@ taglib prefix="c" uri="jakarta.tags.core" %>
<c:set var="ctx" value="${pageContext.request.contextPath}"/>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>CyberPro — <c:out value="${empty error ? 'Error' : error}"/></title>
    <link rel="stylesheet" href="${ctx}/css/cyberpro.css">
</head>
<body style="display: flex; align-items: center; justify-content: center; min-height: 100vh; padding: 1.5rem;">
    <div class="card" style="max-width: 520px; width: 100%; text-align: center;">
        <div class="brand-mark" style="margin: 0 auto 1rem;">CP</div>
        <div class="mono text-muted" style="font-size: 2.2rem; font-weight: 700;"><c:out value="${empty status ? 'Error' : status}"/></div>
        <h1 style="font-size: 1.3rem; margin: 0.35rem 0;"><c:out value="${empty error ? 'Something went wrong' : error}"/></h1>
        <p class="text-muted" style="margin-bottom: 1.25rem;">
            <c:out value="${empty message ? 'The request could not be completed.' : message}"/>
        </p>
        <a href="${ctx}/dashboard" class="btn btn-primary">Back to Dashboard</a>
    </div>
</body>
</html>
