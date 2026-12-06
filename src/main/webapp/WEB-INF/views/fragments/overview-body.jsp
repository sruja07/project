<%@ page contentType="text/html;charset=UTF-8" language="java" %>
<%@ taglib prefix="c" uri="jakarta.tags.core" %>
<%@ taglib prefix="fn" uri="jakarta.tags.functions" %>
<%@ taglib prefix="sec" uri="http://www.springframework.org/security/tags" %>
<c:set var="ctx" value="${pageContext.request.contextPath}"/>

<div class="page-header">
    <div>
        <h1>
            <sec:authorize access="hasRole('ADMIN')">Security Operations Overview</sec:authorize>
            <sec:authorize access="!hasRole('ADMIN')">Analyst Workspace Overview</sec:authorize>
        </h1>
        <p class="page-subtitle">
            Real-time vulnerability posture, asset inventory, and remediation progress.
        </p>
    </div>
    <div style="display: flex; gap: 0.6rem; flex-wrap: wrap;">
        <a href="${ctx}/user/import" class="btn btn-secondary">Import Report</a>
        <a href="${ctx}/user/vulnerabilities#new" class="btn btn-secondary">+ Add Finding</a>
        <a href="${ctx}/user/scan" class="btn btn-primary">Launch Scan</a>
    </div>
</div>

<!-- 4-Column KPI Row -->
<section class="kpi-grid">
    <div class="kpi-card">
        <span class="kpi-label">Open Findings</span>
        <div class="kpi-value"><c:out value="${openVulns}"/></div>
        <span class="kpi-meta"><span class="mono"><c:out value="${totalVulns}"/></span> total recorded</span>
    </div>

    <div class="kpi-card kpi-rose">
        <span class="kpi-label">Critical &amp; High</span>
        <div class="kpi-value" style="color: #991B1B;"><c:out value="${criticalHighCount}"/></div>
        <span class="kpi-meta"><span class="mono"><c:out value="${criticalCount}"/></span> Critical &bull; <span class="mono"><c:out value="${highCount}"/></span> High</span>
    </div>

    <div class="kpi-card kpi-teal">
        <span class="kpi-label">
            <sec:authorize access="hasRole('ADMIN')">Total Workspaces</sec:authorize>
            <sec:authorize access="!hasRole('ADMIN')">Assigned Workspaces</sec:authorize>
        </span>
        <div class="kpi-value" style="color: #115E59;"><c:out value="${projectCount}"/></div>
        <span class="kpi-meta">
            <sec:authorize access="hasRole('ADMIN')"><span class="mono"><c:out value="${userCount}"/></span> registered users</sec:authorize>
            <sec:authorize access="!hasRole('ADMIN')">Active scoped targets</sec:authorize>
        </span>
    </div>

    <div class="kpi-card kpi-emerald">
        <span class="kpi-label">Remediation Rate</span>
        <div class="kpi-value" style="color: #065F46;"><c:out value="${remediationRate}"/>%</div>
        <span class="kpi-meta">Resolved or closed findings</span>
    </div>
</section>

<!-- Asset inventory strip -->
<section class="mini-stats">
    <a class="mini-stat" href="${ctx}/user/hosts">
        <div class="mini-stat-label">Hosts</div>
        <div class="mini-stat-value"><c:out value="${hostCount}"/></div>
    </a>
    <a class="mini-stat" href="${ctx}/user/services">
        <div class="mini-stat-label">Services</div>
        <div class="mini-stat-value"><c:out value="${serviceCount}"/></div>
    </a>
    <a class="mini-stat" href="${ctx}/user/vulnerabilities?confirmed=true">
        <div class="mini-stat-label">Confirmed Findings</div>
        <div class="mini-stat-value"><c:out value="${confirmedVulns}"/></div>
    </a>
    <a class="mini-stat" href="${ctx}/user/credentials">
        <div class="mini-stat-label">Credentials</div>
        <div class="mini-stat-value"><c:out value="${credentialCount}"/></div>
    </a>
</section>

<!-- Asymmetric 8 / 4 Grid -->
<div class="dashboard-grid">
    <!-- Left 8 Cols -->
    <div>
        <!-- Severity Distribution Card -->
        <div class="card">
            <div class="card-header">
                <h2>Severity Distribution</h2>
                <a href="${ctx}/user/reports" class="btn btn-secondary btn-sm">Full Report &rarr;</a>
            </div>

            <div class="dist-bar" title="Severity distribution">
                <c:if test="${criticalPct > 0}"><div class="dist-seg-critical" style="width: ${criticalPct}%"></div></c:if>
                <c:if test="${highPct > 0}"><div class="dist-seg-high" style="width: ${highPct}%"></div></c:if>
                <c:if test="${mediumPct > 0}"><div class="dist-seg-medium" style="width: ${mediumPct}%"></div></c:if>
                <c:if test="${lowPct > 0}"><div class="dist-seg-low" style="width: ${lowPct}%"></div></c:if>
                <c:if test="${infoPct > 0}"><div class="dist-seg-info" style="width: ${infoPct}%"></div></c:if>
            </div>

            <div class="sev-tiles">
                <a class="sev-tile tile-Critical" style="text-decoration:none;" href="${ctx}/user/vulnerabilities?severity=Critical">
                    <div class="sev-tile-num"><c:out value="${criticalCount}"/></div>
                    <div class="sev-tile-name">Critical</div>
                </a>
                <a class="sev-tile tile-High" style="text-decoration:none;" href="${ctx}/user/vulnerabilities?severity=High">
                    <div class="sev-tile-num"><c:out value="${highCount}"/></div>
                    <div class="sev-tile-name">High</div>
                </a>
                <a class="sev-tile tile-Medium" style="text-decoration:none;" href="${ctx}/user/vulnerabilities?severity=Medium">
                    <div class="sev-tile-num"><c:out value="${mediumCount}"/></div>
                    <div class="sev-tile-name">Medium</div>
                </a>
                <a class="sev-tile tile-Low" style="text-decoration:none;" href="${ctx}/user/vulnerabilities?severity=Low">
                    <div class="sev-tile-num"><c:out value="${lowCount}"/></div>
                    <div class="sev-tile-name">Low</div>
                </a>
                <a class="sev-tile tile-Info" style="text-decoration:none;" href="${ctx}/user/vulnerabilities?severity=Informational">
                    <div class="sev-tile-num"><c:out value="${infoCount}"/></div>
                    <div class="sev-tile-name">Info</div>
                </a>
            </div>
        </div>

        <!-- Priority Findings Table -->
        <div class="card">
            <div class="card-header">
                <h2>Latest Findings</h2>
                <div class="chip-row">
                    <a href="${ctx}/user/vulnerabilities" class="filter-chip active">All</a>
                    <a href="${ctx}/user/vulnerabilities?severity=Critical" class="filter-chip">Critical</a>
                    <a href="${ctx}/user/vulnerabilities?severity=High" class="filter-chip">High</a>
                    <a href="${ctx}/user/vulnerabilities?severity=Medium" class="filter-chip">Medium</a>
                </div>
            </div>

            <div class="table-wrap">
                <table>
                    <thead>
                    <tr>
                        <th>ID</th>
                        <th>Finding</th>
                        <th>Asset</th>
                        <th>Severity</th>
                        <th>Status</th>
                    </tr>
                    </thead>
                    <tbody>
                    <c:if test="${empty recentVulns}">
                        <tr>
                            <td colspan="5" style="text-align: center; color: #64748B;">
                                No vulnerabilities recorded yet. Import a report, run a scan or add a finding.
                            </td>
                        </tr>
                    </c:if>
                    <c:forEach var="v" items="${recentVulns}">
                        <tr>
                            <td class="mono">#<c:out value="${v.id}"/></td>
                            <td>
                                <a class="row-title" href="${ctx}/user/vulnerabilities/${v.id}"><c:out value="${v.title}"/></a>
                                <c:if test="${not empty v.project}">
                                    <div style="font-size: 0.78rem; color: #64748B;">
                                        Workspace: <c:out value="${v.project.name}"/>
                                    </div>
                                </c:if>
                            </td>
                            <td class="mono" style="font-size: 0.82rem;"><c:out value="${v.assetLabel}"/></td>
                            <td>
                                <span class="sev-pill sev-${v.severity}">
                                    <span class="sev-dot"></span><c:out value="${v.severity}"/>
                                </span>
                            </td>
                            <td>
                                <span class="status-pill status-${v.status}"><c:out value="${v.status}"/></span>
                            </td>
                        </tr>
                    </c:forEach>
                    </tbody>
                </table>
            </div>
        </div>

        <!-- Status + top hosts -->
        <div class="card">
            <div class="card-header">
                <h2>Findings by Status</h2>
                <a href="${ctx}/user/vulnerabilities?status=active" class="btn btn-secondary btn-sm">Active only &rarr;</a>
            </div>
            <c:forEach var="entry" items="${statusCounts}">
                <a class="bar-row" style="text-decoration:none; color:inherit;"
                   href="${ctx}/user/vulnerabilities?status=${fn:escapeXml(entry.key)}">
                    <span class="bar-label"><c:out value="${entry.key}"/></span>
                    <span class="bar-track">
                        <span class="bar-fill" style="display:block; width: ${statusMax == 0 ? 0 : entry.value * 100 / statusMax}%"></span>
                    </span>
                    <span class="bar-value"><c:out value="${entry.value}"/></span>
                </a>
            </c:forEach>
        </div>
    </div>

    <!-- Right 4 Cols -->
    <div>
        <!-- Most vulnerable hosts -->
        <div class="card">
            <div class="card-header">
                <h2>Most Vulnerable Hosts</h2>
                <a href="${ctx}/user/hosts" class="btn btn-secondary btn-sm">All Hosts</a>
            </div>
            <c:if test="${empty topHosts}">
                <p class="text-muted small">No hosts with findings yet. Import an Nmap / Nessus report or run a live scan.</p>
            </c:if>
            <c:forEach var="h" items="${topHosts}">
                <a href="${ctx}/user/hosts/${h.id}" class="bar-row" style="text-decoration:none; color:inherit; grid-template-columns: minmax(0,1fr) 44px;">
                    <span class="bar-label mono"><c:out value="${h.label}"/></span>
                    <span class="bar-value"><c:out value="${hostVulnCounts[h.id]}"/></span>
                </a>
            </c:forEach>
        </div>

        <!-- Top services -->
        <div class="card">
            <div class="card-header">
                <h2>Top Services</h2>
                <a href="${ctx}/user/services" class="btn btn-secondary btn-sm">All Services</a>
            </div>
            <c:if test="${empty topServices}">
                <p class="text-muted small">No services discovered yet.</p>
            </c:if>
            <c:forEach var="s" items="${topServices}">
                <div class="bar-row" style="grid-template-columns: minmax(0,1fr) 44px;">
                    <span class="bar-label mono"><c:out value="${s.key}"/></span>
                    <span class="bar-value"><c:out value="${s.value}"/></span>
                </div>
            </c:forEach>
        </div>

        <!-- Activity feed -->
        <div class="card">
            <div class="card-header">
                <h2>Activity Feed</h2>
                <a href="${ctx}/user/activity" class="btn btn-secondary btn-sm">View All</a>
            </div>
            <c:if test="${empty activity}">
                <p class="text-muted small">No activity recorded yet.</p>
            </c:if>
            <ul class="timeline">
                <c:forEach var="a" items="${activity}">
                    <li class="act-${a.action}">
                        <div class="timeline-text"><c:out value="${a.details}"/></div>
                        <div class="timeline-meta">
                            <c:out value="${a.username}"/> &bull;
                            <c:out value="${fn:substring(fn:replace(a.createdAt, 'T', ' '), 0, 16)}"/>
                        </div>
                    </li>
                </c:forEach>
            </ul>
        </div>

        <!-- Projects Summary Card -->
        <div class="card">
            <div class="card-header">
                <h2>Workspaces</h2>
                <sec:authorize access="hasRole('ADMIN')">
                    <a href="${ctx}/admin/projects" class="btn btn-secondary btn-sm">Manage</a>
                </sec:authorize>
                <sec:authorize access="!hasRole('ADMIN')">
                    <a href="${ctx}/user/projects" class="btn btn-secondary btn-sm">View All</a>
                </sec:authorize>
            </div>

            <c:if test="${empty projects}">
                <p style="font-size: 0.88rem; color: #64748B;">No workspaces available yet.</p>
            </c:if>

            <div style="display: flex; flex-direction: column; gap: 0.65rem;">
                <c:forEach var="p" items="${projects}">
                    <a href="${ctx}/user/projects/${p.id}"
                       style="text-decoration: none; color: inherit; padding: 0.7rem 0.85rem; border-radius: 10px; background: #F8FAFC; border: 1px solid #E2E8F0; display: block;">
                        <div style="font-weight: 600; font-size: 0.9rem;">
                            <c:out value="${p.name}"/>
                            <c:if test="${not p.activeFlag}"><span class="badge badge-archived">Archived</span></c:if>
                        </div>
                        <div class="mono" style="font-size: 0.78rem; color: #64748B;"><c:out value="${not empty p.targetUrl ? p.targetUrl : 'No target set'}"/></div>
                    </a>
                </c:forEach>
            </div>
        </div>
    </div>
</div>
