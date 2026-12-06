<%@ page contentType="text/html;charset=UTF-8" language="java" %>
<%@ taglib prefix="c" uri="jakarta.tags.core" %>
<%@ taglib prefix="fn" uri="jakarta.tags.functions" %>
<%@ taglib prefix="sec" uri="http://www.springframework.org/security/tags" %>

<c:set var="pageTitle" value="Host ${host.ip}" scope="request"/>
<c:set var="activeNav" value="hosts" scope="request"/>
<c:set var="ctx" value="${pageContext.request.contextPath}"/>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>CyberPro — Host <c:out value="${host.ip}"/></title>
    <link rel="stylesheet" href="${ctx}/css/cyberpro.css">
</head>
<body>
    <jsp:include page="/WEB-INF/views/fragments/layout-start.jsp"/>

    <div class="page-header">
        <div>
            <a href="${ctx}/user/hosts" class="link small">&larr; All hosts</a>
            <h1 class="mono" style="margin-top: 0.25rem;"><c:out value="${host.ip}"/></h1>
            <p class="page-subtitle">
                <c:out value="${empty host.hostname ? 'No hostname' : host.hostname}"/> &bull;
                <c:out value="${empty host.os ? 'Unknown OS' : host.os}"/>
                <c:if test="${host.ownedFlag}"><span class="badge badge-owned">OWNED</span></c:if>
                <c:if test="${host.importantFlag}"><span class="badge badge-important">CRITICAL ASSET</span></c:if>
            </p>
        </div>
        <div class="action-row">
            <a href="${ctx}/user/vulnerabilities?hostId=${host.id}" class="btn btn-secondary">Findings for this host</a>
            <sec:authorize access="hasRole('ADMIN')">
                <form action="${ctx}/admin/hosts/${host.id}/delete" method="post"
                      onsubmit="return confirm('Delete this host with all its services, findings and credentials?');">
                    <button type="submit" class="btn btn-danger">Delete Host</button>
                </form>
            </sec:authorize>
        </div>
    </div>

    <c:if test="${not empty successMessage}">
        <div class="alert alert-success"><c:out value="${successMessage}"/></div>
    </c:if>
    <c:if test="${not empty errorMessage}">
        <div class="alert alert-error"><c:out value="${errorMessage}"/></div>
    </c:if>

    <div class="mini-stats">
        <c:forEach var="s" items="${['Critical','High','Medium','Low','Informational']}">
            <a class="mini-stat" href="${ctx}/user/vulnerabilities?hostId=${host.id}&severity=${s}">
                <div class="mini-stat-label">${s}</div>
                <div class="mini-stat-value"><span class="sev-pill sev-${s}" style="font-size: 1.1rem;"><c:out value="${severityCounts[s]}"/></span></div>
            </a>
        </c:forEach>
    </div>

    <div class="detail-grid">
        <div>
            <!-- Services -->
            <div class="card">
                <div class="card-header"><h2>Services <span class="text-muted small mono">(${fn:length(services)})</span></h2></div>
                <div class="table-wrap">
                    <table>
                        <thead><tr><th>Port</th><th>Name</th><th>Status</th><th>Version / Banner</th><th>Findings</th><th></th></tr></thead>
                        <tbody>
                        <c:if test="${empty services}">
                            <tr><td colspan="6" class="empty-state">No services recorded.</td></tr>
                        </c:if>
                        <c:forEach var="s" items="${services}">
                            <tr>
                                <td class="mono"><strong><c:out value="${s.port}"/></strong>/<c:out value="${s.protocol}"/></td>
                                <td><c:out value="${s.name}"/></td>
                                <td><span class="badge ${s.status == 'open' ? 'badge-active' : ''}"><c:out value="${s.status}"/></span></td>
                                <td class="small mono"><c:out value="${s.version}"/></td>
                                <td class="mono"><c:out value="${empty serviceVulnCounts[s.id] ? 0 : serviceVulnCounts[s.id]}"/></td>
                                <td>
                                    <details class="inline-edit">
                                        <summary>Edit</summary>
                                        <form action="${ctx}/user/services/${s.id}/edit" method="post">
                                            <label class="small">Port</label><input type="number" name="port" value="${s.port}" min="0" max="65535" required>
                                            <label class="small">Protocol</label>
                                            <select name="protocol">
                                                <option value="tcp" ${s.protocol == 'tcp' ? 'selected' : ''}>tcp</option>
                                                <option value="udp" ${s.protocol == 'udp' ? 'selected' : ''}>udp</option>
                                            </select>
                                            <label class="small">Name</label><input type="text" name="name" value="${fn:escapeXml(s.name)}">
                                            <label class="small">Status</label>
                                            <select name="status">
                                                <c:forEach var="st" items="${['open','closed','filtered']}">
                                                    <option value="${st}" ${s.status == st ? 'selected' : ''}>${st}</option>
                                                </c:forEach>
                                            </select>
                                            <label class="small">Version</label><input type="text" name="version" value="${fn:escapeXml(s.version)}">
                                            <label class="small">Description</label><input type="text" name="description" value="${fn:escapeXml(s.description)}">
                                            <button type="submit" class="btn btn-primary btn-sm">Save</button>
                                        </form>
                                        <sec:authorize access="hasRole('ADMIN')">
                                            <form action="${ctx}/admin/services/${s.id}/delete" method="post" style="margin-top: 0.5rem;"
                                                  onsubmit="return confirm('Delete this service and its findings?');">
                                                <button type="submit" class="btn btn-danger btn-sm">Delete service</button>
                                            </form>
                                        </sec:authorize>
                                    </details>
                                </td>
                            </tr>
                        </c:forEach>
                        </tbody>
                    </table>
                </div>

                <details class="panel" style="margin-top: 1rem;">
                    <summary><h2 style="font-size: 0.95rem;">Add Service</h2></summary>
                    <form action="${ctx}/user/hosts/${host.id}/services" method="post">
                        <div class="form-grid-3">
                            <div><label>Port *</label><input type="number" name="port" min="0" max="65535" required></div>
                            <div><label>Protocol</label><select name="protocol"><option value="tcp">tcp</option><option value="udp">udp</option></select></div>
                            <div><label>Name</label><input type="text" name="name" placeholder="https"></div>
                            <div><label>Status</label><select name="status"><option value="open">open</option><option value="closed">closed</option><option value="filtered">filtered</option></select></div>
                            <div><label>Version / Banner</label><input type="text" name="version" placeholder="nginx 1.24.0"></div>
                            <div><label>Description</label><input type="text" name="description"></div>
                        </div>
                        <button type="submit" class="btn btn-primary btn-sm">Add Service</button>
                    </form>
                </details>
            </div>

            <!-- Findings -->
            <div class="card">
                <div class="card-header">
                    <h2>Findings <span class="text-muted small mono">(${fn:length(vulns)})</span></h2>
                    <a href="${ctx}/user/vulnerabilities#new" class="btn btn-secondary btn-sm">+ Add Finding</a>
                </div>
                <div class="table-wrap">
                    <table>
                        <thead><tr><th>ID</th><th>Finding</th><th>Service</th><th>Severity</th><th>Status</th></tr></thead>
                        <tbody>
                        <c:if test="${empty vulns}">
                            <tr><td colspan="5" class="empty-state">No findings on this host.</td></tr>
                        </c:if>
                        <c:forEach var="v" items="${vulns}">
                            <tr>
                                <td class="mono">#<c:out value="${v.id}"/></td>
                                <td>
                                    <a class="row-title" href="${ctx}/user/vulnerabilities/${v.id}"><c:out value="${v.title}"/></a>
                                    <c:if test="${v.confirmedFlag}"><span class="badge badge-confirmed">&#10003;</span></c:if>
                                    <c:if test="${v.web and not empty v.path}"><div class="small mono text-muted"><c:out value="${v.path}"/></div></c:if>
                                </td>
                                <td class="mono small"><c:out value="${empty v.service ? 'host' : v.service.label}"/></td>
                                <td><span class="sev-pill sev-${v.severity}"><span class="sev-dot"></span><c:out value="${v.severity}"/></span></td>
                                <td><span class="status-pill status-${v.status}"><c:out value="${v.status}"/></span></td>
                            </tr>
                        </c:forEach>
                        </tbody>
                    </table>
                </div>
            </div>

            <!-- Credentials -->
            <div class="card">
                <div class="card-header"><h2>Credentials <span class="text-muted small mono">(${fn:length(credentials)})</span></h2></div>
                <c:if test="${empty credentials}"><p class="text-muted small" style="margin-bottom: 0.75rem;">No credentials stored for this host.</p></c:if>
                <c:forEach var="cr" items="${credentials}">
                    <div class="meta-row">
                        <span class="meta-label mono"><c:out value="${cr.username}"/></span>
                        <span class="meta-value mono">
                            <span class="secret" data-secret="${fn:escapeXml(cr.password)}">&bull;&bull;&bull;&bull;&bull;&bull;</span>
                            <button type="button" class="btn btn-ghost btn-sm" onclick="reveal(this)">Show</button>
                            <c:if test="${not empty cr.service}"><span class="badge"><c:out value="${cr.service.label}"/></span></c:if>
                        </span>
                    </div>
                </c:forEach>
                <details class="panel" style="margin-top: 0.75rem;">
                    <summary><h2 style="font-size: 0.95rem;">Add Credential</h2></summary>
                    <form action="${ctx}/user/credentials" method="post">
                        <input type="hidden" name="hostId" value="${host.id}">
                        <input type="hidden" name="returnTo" value="host">
                        <div class="form-grid-3">
                            <div><label>Username *</label><input type="text" name="username" required></div>
                            <div><label>Password / Hash</label><input type="text" name="password" class="mono"></div>
                            <div>
                                <label>Service</label>
                                <select name="serviceId">
                                    <option value="">-- Host-wide --</option>
                                    <c:forEach var="s" items="${services}"><option value="${s.id}"><c:out value="${s.label}"/></option></c:forEach>
                                </select>
                            </div>
                        </div>
                        <label>Notes</label><input type="text" name="description" placeholder="Where / how it was found">
                        <button type="submit" class="btn btn-primary btn-sm">Save Credential</button>
                    </form>
                </details>
            </div>
        </div>

        <div>
            <div class="card">
                <div class="card-header"><h2>Edit Host</h2></div>
                <form action="${ctx}/user/hosts/${host.id}/edit" method="post">
                    <label>IP Address</label><input type="text" name="ip" required class="mono" value="${fn:escapeXml(host.ip)}">
                    <label>Hostname</label><input type="text" name="hostname" class="mono" value="${fn:escapeXml(host.hostname)}">
                    <label>Operating System</label><input type="text" name="os" value="${fn:escapeXml(host.os)}">
                    <label>MAC Address</label><input type="text" name="mac" class="mono" value="${fn:escapeXml(host.mac)}">
                    <label>Workspace</label>
                    <select name="projectId">
                        <option value="">-- No Workspace (shared) --</option>
                        <c:forEach var="p" items="${projects}">
                            <option value="${p.id}" ${host.project.id == p.id ? 'selected' : ''}><c:out value="${p.name}"/></option>
                        </c:forEach>
                    </select>
                    <label>Description</label><textarea name="description" rows="2" maxlength="1000"><c:out value="${host.description}"/></textarea>
                    <div class="checkbox-row">
                        <label><input type="checkbox" name="owned" value="true" ${host.ownedFlag ? 'checked' : ''}> Owned</label>
                        <label><input type="checkbox" name="important" value="true" ${host.importantFlag ? 'checked' : ''}> Business-critical</label>
                    </div>
                    <button type="submit" class="btn btn-primary">Save Host</button>
                </form>
            </div>

            <div class="card">
                <div class="card-header"><h2>History</h2></div>
                <div class="meta-row"><span class="meta-label">Created</span><span class="meta-value mono small"><c:out value="${fn:substring(fn:replace(host.createdAt, 'T', ' '), 0, 16)}"/></span></div>
                <div class="meta-row" style="margin-bottom: 0.75rem;"><span class="meta-label">Updated</span><span class="meta-value mono small"><c:out value="${fn:substring(fn:replace(host.updatedAt, 'T', ' '), 0, 16)}"/></span></div>
                <ul class="timeline">
                    <c:forEach var="a" items="${history}">
                        <li class="act-${a.action}">
                            <div class="timeline-text"><c:out value="${a.details}"/></div>
                            <div class="timeline-meta"><c:out value="${a.username}"/> &bull; <c:out value="${fn:substring(fn:replace(a.createdAt, 'T', ' '), 0, 16)}"/></div>
                        </li>
                    </c:forEach>
                </ul>
            </div>
        </div>
    </div>

    <script>
        // Reveal a masked credential
        function reveal(btn) {
            var span = btn.previousElementSibling;
            if (btn.textContent === 'Show') {
                span.textContent = span.getAttribute('data-secret') || '(empty)';
                btn.textContent = 'Hide';
            } else {
                span.innerHTML = '&bull;&bull;&bull;&bull;&bull;&bull;';
                btn.textContent = 'Show';
            }
        }
    </script>

    <jsp:include page="/WEB-INF/views/fragments/layout-end.jsp"/>
</body>
</html>
