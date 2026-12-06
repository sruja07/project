<%@ page contentType="text/html;charset=UTF-8" language="java" %>
<%@ taglib prefix="c" uri="jakarta.tags.core" %>
<%@ taglib prefix="sec" uri="http://www.springframework.org/security/tags" %>

<c:set var="pageTitle" value="REST API" scope="request"/>
<c:set var="activeNav" value="api" scope="request"/>
<c:set var="ctx" value="${pageContext.request.contextPath}"/>
<c:set var="base" value="${pageContext.request.scheme}://${pageContext.request.serverName}:${pageContext.request.serverPort}${ctx}"/>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>CyberPro — REST API</title>
    <link rel="stylesheet" href="${ctx}/css/cyberpro.css">
</head>
<body>
    <jsp:include page="/WEB-INF/views/fragments/layout-start.jsp"/>

    <div class="page-header">
        <div>
            <h1>REST API v3</h1>
            <p class="page-subtitle">Automate CyberPro from scripts and CI/CD pipelines. Modelled on Faraday's API (workspaces = projects).</p>
        </div>
        <a href="${ctx}/api/v3/info" target="_blank" class="btn btn-secondary">Try /api/v3/info</a>
    </div>

    <div class="detail-grid">
        <div>
            <div class="card">
                <div class="card-header"><h2>Endpoints</h2></div>
                <div class="api-endpoint"><span class="http-verb verb-GET">GET</span><div><span class="mono">/api/v3/info</span><div class="small text-muted">Current user, roles and available report parsers</div></div></div>
                <div class="api-endpoint"><span class="http-verb verb-GET">GET</span><div><span class="mono">/api/v3/ws</span><div class="small text-muted">Workspaces you can access</div></div></div>
                <div class="api-endpoint"><span class="http-verb verb-GET">GET</span><div><span class="mono">/api/v3/ws/{id}</span><div class="small text-muted">Workspace with host / service / finding statistics</div></div></div>
                <div class="api-endpoint"><span class="http-verb verb-GET">GET</span><div><span class="mono">/api/v3/ws/{id}/hosts</span><div class="small text-muted">Hosts in the workspace</div></div></div>
                <div class="api-endpoint"><span class="http-verb verb-POST">POST</span><div><span class="mono">/api/v3/ws/{id}/hosts</span><div class="small text-muted">Create (or find) a host &mdash; JSON <span class="mono">{"ip","hostname","os","mac","description"}</span></div></div></div>
                <div class="api-endpoint"><span class="http-verb verb-GET">GET</span><div><span class="mono">/api/v3/ws/{id}/services</span><div class="small text-muted">Services in the workspace</div></div></div>
                <div class="api-endpoint"><span class="http-verb verb-GET">GET</span><div><span class="mono">/api/v3/ws/{id}/vulns?severity=&amp;status=</span><div class="small text-muted">Findings, optionally filtered</div></div></div>
                <div class="api-endpoint"><span class="http-verb verb-POST">POST</span><div><span class="mono">/api/v3/ws/{id}/vulns</span><div class="small text-muted">Create a finding &mdash; JSON <span class="mono">{"title","severity","description","host","port","protocol","cve","cvss","path","tags"}</span>. Duplicates are merged.</div></div></div>
                <div class="api-endpoint"><span class="http-verb verb-GET">GET</span><div><span class="mono">/api/v3/vulns/{vulnId}</span><div class="small text-muted">Full finding including evidence, request and response</div></div></div>
                <div class="api-endpoint"><span class="http-verb verb-PATCH">PATCH</span><div><span class="mono">/api/v3/vulns/{vulnId}</span><div class="small text-muted">Update <span class="mono">status, severity, confirmed, tags, resolution</span></div></div></div>
                <div class="api-endpoint"><span class="http-verb verb-DELETE">DELETE</span><div><span class="mono">/api/v3/vulns/{vulnId}</span><div class="small text-muted">Delete a finding (ADMIN only)</div></div></div>
                <div class="api-endpoint"><span class="http-verb verb-POST">POST</span><div><span class="mono">/api/v3/ws/{id}/upload_report</span><div class="small text-muted">Multipart upload of any supported scanner report (<span class="mono">file</span>, optional <span class="mono">parser</span>)</div></div></div>
                <div class="api-endpoint"><span class="http-verb verb-GET">GET</span><div><span class="mono">/api/v3/ws/{id}/commands</span><div class="small text-muted">Import / scan history of the workspace</div></div></div>
                <div class="api-endpoint" style="border-bottom: none;"><span class="http-verb verb-GET">GET</span><div><span class="mono">/api/v3/templates</span><div class="small text-muted">Knowledge-base templates</div></div></div>
            </div>
        </div>

        <div>
            <div class="card">
                <div class="card-header"><h2>Authentication</h2></div>
                <p class="small" style="margin-bottom: 0.75rem;">
                    Use HTTP Basic with your CyberPro e-mail and password. In the browser, your logged-in session also works.
                    Unauthenticated calls get <span class="mono">401</span>, and workspaces you are not assigned to return <span class="mono">403</span>.
                </p>
                <div class="section-title">List workspaces</div>
                <pre class="code-block">curl -u <sec:authentication property="name"/>:PASSWORD \
  ${base}/api/v3/ws</pre>
                <div class="section-title">Upload an Nmap report (CI pipeline)</div>
                <pre class="code-block">curl -u <sec:authentication property="name"/>:PASSWORD \
  -F file=@scan.xml \
  ${base}/api/v3/ws/1/upload_report</pre>
                <div class="section-title">Create a finding</div>
                <pre class="code-block">curl -u <sec:authentication property="name"/>:PASSWORD \
  -H "Content-Type: application/json" \
  -d '{"title":"Weak SSH ciphers","severity":"medium",
       "host":"10.0.0.5","port":22,"cve":"CVE-2008-5161"}' \
  ${base}/api/v3/ws/1/vulns</pre>
                <div class="section-title">Close a finding</div>
                <pre class="code-block">curl -u <sec:authentication property="name"/>:PASSWORD \
  -X PATCH -H "Content-Type: application/json" \
  -d '{"status":"Resolved"}' \
  ${base}/api/v3/vulns/42</pre>
            </div>
        </div>
    </div>

    <jsp:include page="/WEB-INF/views/fragments/layout-end.jsp"/>
</body>
</html>
