<%@ page contentType="text/html;charset=UTF-8" language="java" %>
<%@ taglib prefix="c" uri="jakarta.tags.core" %>
<%@ taglib prefix="fn" uri="jakarta.tags.functions" %>
<%@ taglib prefix="sec" uri="http://www.springframework.org/security/tags" %>

<c:set var="pageTitle" value="Findings & Triage" scope="request"/>
<c:set var="activeNav" value="vulnerabilities" scope="request"/>
<c:set var="ctx" value="${pageContext.request.contextPath}"/>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>CyberPro — Findings</title>
    <link rel="stylesheet" href="${ctx}/css/cyberpro.css">
</head>
<body>
    <jsp:include page="/WEB-INF/views/fragments/layout-start.jsp"/>

    <div class="page-header">
        <div>
            <h1>Findings &amp; Vulnerability Triage</h1>
            <p class="page-subtitle">Record, filter, bulk-edit and track remediation across workspaces, hosts and services.</p>
        </div>
        <div class="action-row">
            <a href="${ctx}/user/import" class="btn btn-secondary">Import Report</a>
            <a href="${ctx}/user/reports/export${empty selectedProjectId ? '' : '?projectId='}${selectedProjectId}" class="btn btn-secondary">Export CSV</a>
        </div>
    </div>

    <c:if test="${not empty successMessage}">
        <div class="alert alert-success"><c:out value="${successMessage}"/></div>
    </c:if>
    <c:if test="${not empty errorMessage}">
        <div class="alert alert-error"><c:out value="${errorMessage}"/></div>
    </c:if>

    <!-- Create finding (collapsible) -->
    <details class="card panel" id="newFinding" ${not empty template ? 'open' : ''}>
        <summary>
            <h2>Add New Finding</h2>
            <span class="text-muted small">Manual entry, optionally pre-filled from the Knowledge Base</span>
        </summary>

        <form action="${ctx}/user/vulnerabilities" method="get" class="filter-bar" style="margin-bottom: 1rem;">
            <span class="small" style="font-weight: 600;">Start from template:</span>
            <select name="templateId" onchange="this.form.submit()">
                <option value="">-- Knowledge Base --</option>
                <c:forEach var="t" items="${templates}">
                    <option value="${t.id}" ${template.id == t.id ? 'selected' : ''}><c:out value="${t.name}"/></option>
                </c:forEach>
            </select>
            <a href="${ctx}/user/templates" class="link small">Manage templates &rarr;</a>
        </form>

        <form action="${ctx}/user/vulnerabilities" method="post">
            <div class="form-grid">
                <div>
                    <label for="title">Finding Title</label>
                    <input type="text" id="title" name="title" required maxlength="255"
                           value="${fn:escapeXml(template.name)}"
                           placeholder="e.g. SQL Injection in Login Endpoint">
                </div>

                <div>
                    <label for="severity">Severity</label>
                    <select id="severity" name="severity" required>
                        <c:forEach var="s" items="${severities}">
                            <option value="${s}" ${(not empty template and template.severity == s) or (empty template and s == 'Medium') ? 'selected' : ''}>${s}</option>
                        </c:forEach>
                    </select>
                </div>

                <div>
                    <label for="projectId">Workspace</label>
                    <select id="projectId" name="projectId">
                        <option value="">-- No Workspace (shared) --</option>
                        <c:forEach var="p" items="${projects}">
                            <option value="${p.id}" ${selectedProjectId == p.id ? 'selected' : ''}>
                                <c:out value="${p.name}"/>
                            </option>
                        </c:forEach>
                    </select>
                </div>

                <div>
                    <label for="hostId">Host (optional)</label>
                    <select id="hostId" name="hostId" onchange="loadServices(this.value)">
                        <option value="">-- No host / free-text asset --</option>
                        <c:forEach var="h" items="${hosts}">
                            <option value="${h.id}"><c:out value="${h.label}"/><c:if test="${not empty h.project}"> [<c:out value="${h.project.name}"/>]</c:if></option>
                        </c:forEach>
                    </select>
                </div>

                <div>
                    <label for="serviceId">Service (optional)</label>
                    <select id="serviceId" name="serviceId">
                        <option value="">-- Select a host first --</option>
                    </select>
                </div>

                <div>
                    <label for="affectedAsset">Affected Asset (free text)</label>
                    <input type="text" id="affectedAsset" name="affectedAsset" class="mono"
                           placeholder="e.g. 10.0.1.24:8081/login">
                </div>

                <div class="form-full">
                    <label for="description">Description &amp; Impact</label>
                    <textarea id="description" name="description" rows="3" maxlength="2000"
                              placeholder="Technical details, reproduction notes"><c:out value="${template.description}"/></textarea>
                </div>

                <div class="form-full">
                    <label for="resolution">Resolution</label>
                    <textarea id="resolution" name="resolution" rows="2" maxlength="4000"
                              placeholder="How to fix it"><c:out value="${template.resolution}"/></textarea>
                </div>
            </div>

            <div class="form-grid-3">
                <div>
                    <label for="cve">CVE</label>
                    <input type="text" id="cve" name="cve" class="mono" placeholder="CVE-2024-12345">
                </div>
                <div>
                    <label for="cwe">CWE</label>
                    <input type="text" id="cwe" name="cwe" class="mono" value="${fn:escapeXml(template.cwe)}" placeholder="CWE-89">
                </div>
                <div>
                    <label for="cvssScore">CVSS Score</label>
                    <input type="number" id="cvssScore" name="cvssScore" min="0" max="10" step="0.1" placeholder="7.5">
                </div>
                <div>
                    <label for="vulnType">Type</label>
                    <select id="vulnType" name="vulnType">
                        <option value="Vulnerability">Network / Host</option>
                        <option value="VulnerabilityWeb">Web Application</option>
                    </select>
                </div>
                <div>
                    <label for="path">Web Path (web findings)</label>
                    <input type="text" id="path" name="path" class="mono" placeholder="/login?user=">
                </div>
                <div>
                    <label for="tags">Tags (comma separated)</label>
                    <input type="text" id="tags" name="tags" placeholder="owasp-a03, pci">
                </div>
            </div>
            <input type="hidden" name="refs" value="${fn:escapeXml(template.refs)}">
            <input type="hidden" name="easeOfResolution" value="${fn:escapeXml(template.easeOfResolution)}">

            <div class="checkbox-row">
                <label><input type="checkbox" name="confirmed" value="true"> Confirmed by analyst</label>
            </div>

            <button type="submit" class="btn btn-primary">Save Vulnerability</button>
        </form>
    </details>

    <div class="card">
        <div class="card-header">
            <h2>Recorded Vulnerabilities
                <span class="text-muted small mono">(<c:out value="${fn:length(vulnerabilities)}"/> of <c:out value="${visibleCount}"/>)</span>
            </h2>
            <div class="chip-row">
                <a href="${ctx}/user/vulnerabilities"
                   class="filter-chip ${empty selectedSeverity ? 'active' : ''}">All</a>
                <c:forEach var="s" items="${severities}">
                    <a href="${ctx}/user/vulnerabilities?severity=${s}"
                       class="filter-chip ${selectedSeverity == s ? 'active' : ''}">${s == 'Informational' ? 'Info' : s}</a>
                </c:forEach>
            </div>
        </div>

        <form action="${ctx}/user/vulnerabilities" method="get" class="filter-bar">
            <input type="text" name="q" value="${fn:escapeXml(searchQuery)}" placeholder="Search title, CVE, host, tag...">
            <select name="severity">
                <option value="">All Severities</option>
                <c:forEach var="s" items="${severities}">
                    <option value="${s}" ${selectedSeverity == s ? 'selected' : ''}>${s}</option>
                </c:forEach>
            </select>
            <select name="status">
                <option value="">All Statuses</option>
                <option value="active" ${selectedStatus == 'active' ? 'selected' : ''}>Active (not fixed)</option>
                <c:forEach var="s" items="${statuses}">
                    <option value="${s}" ${selectedStatus == s ? 'selected' : ''}>${s}</option>
                </c:forEach>
            </select>
            <select name="projectId">
                <option value="">All Workspaces</option>
                <c:forEach var="p" items="${projects}">
                    <option value="${p.id}" ${selectedProjectId == p.id ? 'selected' : ''}><c:out value="${p.name}"/></option>
                </c:forEach>
            </select>
            <select name="hostId">
                <option value="">All Hosts</option>
                <c:forEach var="h" items="${hosts}">
                    <option value="${h.id}" ${selectedHostId == h.id ? 'selected' : ''}><c:out value="${h.label}"/></option>
                </c:forEach>
            </select>
            <select name="type">
                <option value="">Any Type</option>
                <option value="network" ${selectedType == 'network' ? 'selected' : ''}>Network</option>
                <option value="web" ${selectedType == 'web' ? 'selected' : ''}>Web</option>
            </select>
            <select name="confirmed">
                <option value="">Confirmed?</option>
                <option value="true" ${selectedConfirmed == 'true' ? 'selected' : ''}>Confirmed</option>
                <option value="false" ${selectedConfirmed == 'false' ? 'selected' : ''}>Unconfirmed</option>
            </select>
            <c:if test="${not empty allTags}">
                <select name="tag">
                    <option value="">Any Tag</option>
                    <c:forEach var="t" items="${allTags}">
                        <option value="${fn:escapeXml(t)}" ${selectedTag == t ? 'selected' : ''}><c:out value="${t}"/></option>
                    </c:forEach>
                </select>
            </c:if>
            <select name="sort">
                <option value="severity" ${selectedSort == 'severity' ? 'selected' : ''}>Sort: Severity</option>
                <option value="newest" ${selectedSort == 'newest' ? 'selected' : ''}>Sort: Newest</option>
                <option value="oldest" ${selectedSort == 'oldest' ? 'selected' : ''}>Sort: Oldest</option>
                <option value="cvss" ${selectedSort == 'cvss' ? 'selected' : ''}>Sort: CVSS</option>
                <option value="title" ${selectedSort == 'title' ? 'selected' : ''}>Sort: Title</option>
            </select>
            <button type="submit" class="btn btn-primary btn-sm">Apply Filter</button>
            <a href="${ctx}/user/vulnerabilities" class="btn btn-secondary btn-sm">Reset</a>
        </form>

        <!-- Bulk edit: checkboxes in the table point to this form via the form="bulkForm" attribute -->
        <form id="bulkForm" action="${ctx}/user/vulnerabilities/bulk" method="post" class="bulk-bar"
              onsubmit="return confirmBulk(this);">
            <span><strong id="selCount">0</strong> selected</span>
            <select name="bulkAction" id="bulkAction" onchange="toggleBulkValue()">
                <option value="status">Set status</option>
                <option value="severity">Set severity</option>
                <option value="confirm">Mark confirmed</option>
                <option value="unconfirm">Mark unconfirmed</option>
                <option value="tag">Add tag</option>
                <sec:authorize access="hasRole('ADMIN')">
                    <option value="delete">Delete (admin)</option>
                </sec:authorize>
            </select>
            <select name="value" id="bulkStatus">
                <c:forEach var="s" items="${statuses}"><option value="${s}">${s}</option></c:forEach>
            </select>
            <select id="bulkSeverity" disabled style="display:none;">
                <c:forEach var="s" items="${severities}"><option value="${s}">${s}</option></c:forEach>
            </select>
            <input type="text" id="bulkTag" placeholder="tag" disabled style="display:none;">
            <button type="submit" class="btn btn-primary btn-sm">Apply to selected</button>
        </form>

        <div class="table-wrap">
            <table>
                <thead>
                <tr>
                    <th style="width: 32px;"><input type="checkbox" onclick="toggleAll(this)" title="Select all"></th>
                    <th>ID</th>
                    <th>Finding</th>
                    <th>Workspace</th>
                    <th>Asset</th>
                    <th>Severity</th>
                    <th>Status</th>
                    <sec:authorize access="hasRole('ADMIN')">
                        <th>Actions</th>
                    </sec:authorize>
                </tr>
                </thead>
                <tbody>
                <c:if test="${empty vulnerabilities}">
                    <tr>
                        <td colspan="8" class="empty-state">No vulnerabilities match the current filter.</td>
                    </tr>
                </c:if>
                <c:forEach var="v" items="${vulnerabilities}">
                    <tr>
                        <td><input type="checkbox" name="ids" value="${v.id}" form="bulkForm" class="row-check" onchange="countSel()"></td>
                        <td class="mono">#<c:out value="${v.id}"/></td>
                        <td style="min-width: 260px;">
                            <a class="row-title" href="${ctx}/user/vulnerabilities/${v.id}"><c:out value="${v.title}"/></a>
                            <div style="margin-top: 0.2rem;">
                                <span class="badge ${v.web ? 'badge-web' : 'badge-net'}">${v.web ? 'WEB' : 'NET'}</span>
                                <c:if test="${v.confirmedFlag}"><span class="badge badge-confirmed">&#10003; Confirmed</span></c:if>
                                <c:if test="${not empty v.cve}"><span class="badge mono"><c:out value="${fn:substring(v.cve, 0, 40)}"/></span></c:if>
                                <c:if test="${not empty v.cvssScore}"><span class="badge mono">CVSS <c:out value="${v.cvssScore}"/></span></c:if>
                                <c:if test="${not empty v.toolName and v.toolName != 'manual'}"><span class="badge badge-tool"><c:out value="${v.toolName}"/></span></c:if>
                                <c:forEach var="t" items="${v.tagList}">
                                    <a class="badge badge-tag" href="${ctx}/user/vulnerabilities?tag=${fn:escapeXml(t)}"><c:out value="${t}"/></a>
                                </c:forEach>
                            </div>
                            <c:if test="${not empty v.description}">
                                <div style="font-size: 0.8rem; color: #64748B; margin-top: 0.2rem;"><c:out value="${v.shortDescription}"/></div>
                            </c:if>
                        </td>
                        <td>
                            <c:choose>
                                <c:when test="${not empty v.project}">
                                    <a class="role-pill" style="text-decoration:none;" href="${ctx}/user/projects/${v.project.id}"><c:out value="${v.project.name}"/></a>
                                </c:when>
                                <c:otherwise>
                                    <span style="color: #94A3B8;">-</span>
                                </c:otherwise>
                            </c:choose>
                        </td>
                        <td class="mono" style="font-size: 0.8rem;">
                            <c:choose>
                                <c:when test="${not empty v.host}">
                                    <a class="link" href="${ctx}/user/hosts/${v.host.id}"><c:out value="${v.assetLabel}"/></a>
                                </c:when>
                                <c:otherwise><c:out value="${v.affectedAsset}"/></c:otherwise>
                            </c:choose>
                        </td>
                        <td>
                            <span class="sev-pill sev-${v.severity}">
                                <span class="sev-dot"></span><c:out value="${v.severity}"/>
                            </span>
                        </td>
                        <td>
                            <form action="${ctx}/user/vulnerabilities/${v.id}/status"
                                  method="post" class="inline-form">
                                <select name="status">
                                    <c:forEach var="s" items="${statuses}">
                                        <option value="${s}" ${v.status == s ? 'selected' : ''}>${s}</option>
                                    </c:forEach>
                                </select>
                                <button type="submit" class="btn btn-primary btn-sm">Update</button>
                            </form>
                        </td>
                        <sec:authorize access="hasRole('ADMIN')">
                            <td>
                                <form action="${ctx}/admin/vulnerabilities/${v.id}/delete"
                                      method="post"
                                      onsubmit="return confirm('Delete this vulnerability?');">
                                    <button type="submit" class="btn btn-danger btn-sm">Delete</button>
                                </form>
                            </td>
                        </sec:authorize>
                    </tr>
                </c:forEach>
                </tbody>
            </table>
        </div>
    </div>

    <script>
        var ctx = '${ctx}';

        // Open the create form when coming from "+ Add Finding"
        if (location.hash === '#new') {
            document.getElementById('newFinding').open = true;
        }

        // Fill the service dropdown for the chosen host
        function loadServices(hostId) {
            var select = document.getElementById('serviceId');
            select.innerHTML = '<option value="">-- Host-level finding --</option>';
            if (!hostId) return;
            fetch(ctx + '/user/hosts/' + hostId + '/services.json')
                .then(function (r) { return r.json(); })
                .then(function (list) {
                    list.forEach(function (s) {
                        var o = document.createElement('option');
                        o.value = s.id;
                        o.textContent = s.label;
                        select.appendChild(o);
                    });
                });
        }

        function countSel() {
            document.getElementById('selCount').textContent =
                document.querySelectorAll('.row-check:checked').length;
        }

        function toggleAll(box) {
            document.querySelectorAll('.row-check').forEach(function (c) { c.checked = box.checked; });
            countSel();
        }

        // Only one "value" input is active depending on the chosen bulk action
        function toggleBulkValue() {
            var action = document.getElementById('bulkAction').value;
            var fields = { status: 'bulkStatus', severity: 'bulkSeverity', tag: 'bulkTag' };
            ['bulkStatus', 'bulkSeverity', 'bulkTag'].forEach(function (id) {
                var el = document.getElementById(id);
                var active = fields[action] === id;
                el.style.display = active ? '' : 'none';
                el.disabled = !active;
                if (active) { el.setAttribute('name', 'value'); } else { el.removeAttribute('name'); }
            });
        }

        function confirmBulk(form) {
            var n = document.querySelectorAll('.row-check:checked').length;
            if (n === 0) { alert('Select at least one finding.'); return false; }
            if (document.getElementById('bulkAction').value === 'delete') {
                return confirm('Permanently delete ' + n + ' finding(s)?');
            }
            return true;
        }
    </script>

    <jsp:include page="/WEB-INF/views/fragments/layout-end.jsp"/>
</body>
</html>
