<%@ page contentType="text/html;charset=UTF-8" language="java" %>
<%@ taglib prefix="c" uri="jakarta.tags.core" %>
<%@ taglib prefix="fn" uri="jakarta.tags.functions" %>
<c:set var="ctx" value="${pageContext.request.contextPath}"/>
<c:set var="reportName" value="${empty project ? 'All Workspaces' : project.name}"/>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Executive Report — <c:out value="${reportName}"/></title>
    <link rel="stylesheet" href="${ctx}/css/cyberpro.css">
    <style>
        body { background: #E2E8F0; }
        .report { max-width: 960px; margin: 1.5rem auto; background: #FFFFFF; border-radius: 16px;
                  box-shadow: 0 10px 30px rgba(15, 31, 61, 0.12); overflow: hidden; }
        .cover { background: linear-gradient(135deg, #0F1F3D 0%, #1E3A8A 100%); color: #FFFFFF; padding: 2.5rem 2.75rem; }
        .cover h1 { font-size: 2rem; margin: 0.4rem 0; }
        .cover .kicker { text-transform: uppercase; letter-spacing: 0.12em; font-size: 0.75rem; color: #93C5FD; font-weight: 700; }
        .cover-meta { display: flex; flex-wrap: wrap; gap: 1.5rem; margin-top: 1.25rem; font-size: 0.85rem; color: #CBD5E1; }
        .cover-meta strong { display: block; color: #FFFFFF; font-size: 0.95rem; }
        .section { padding: 1.75rem 2.75rem; border-bottom: 1px solid #E2E8F0; }
        .section h2 { font-size: 1.2rem; margin-bottom: 0.9rem; }
        .risk-banner { display: flex; align-items: center; gap: 1.25rem; padding: 1rem 1.25rem; border-radius: 14px; margin-bottom: 1.25rem; }
        .risk-score { font-family: 'Space Grotesk', sans-serif; font-size: 1.6rem; font-weight: 700; }
        .stat-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 0.9rem; }
        .stat { border: 1px solid #E2E8F0; border-radius: 12px; padding: 0.85rem 1rem; }
        .stat-num { font-family: 'Space Grotesk', sans-serif; font-size: 1.6rem; font-weight: 700; }
        .stat-lbl { font-size: 0.72rem; text-transform: uppercase; letter-spacing: 0.05em; color: #64748B; font-weight: 700; }
        .finding { border: 1px solid #E2E8F0; border-left-width: 5px; border-radius: 12px; padding: 1rem 1.2rem; margin-bottom: 0.9rem; page-break-inside: avoid; }
        .finding.f-Critical { border-left-color: #DC2626; }
        .finding.f-High { border-left-color: #EA580C; }
        .finding.f-Medium { border-left-color: #D97706; }
        .finding.f-Low { border-left-color: #0EA5A4; }
        .finding.f-Informational { border-left-color: #2563EB; }
        .finding h3 { font-size: 1rem; margin-bottom: 0.35rem; }
        .finding .lbl { font-size: 0.72rem; text-transform: uppercase; letter-spacing: 0.05em; color: #64748B; font-weight: 700; margin-top: 0.6rem; }
        .toolbar { max-width: 960px; margin: 1rem auto 0; display: flex; gap: 0.6rem; justify-content: flex-end; }
        @media print {
            body { background: #FFFFFF; }
            .toolbar { display: none; }
            .report { box-shadow: none; margin: 0; border-radius: 0; max-width: none; }
            .cover { -webkit-print-color-adjust: exact; print-color-adjust: exact; }
            .sev-pill, .bar-fill, .finding, .risk-banner { -webkit-print-color-adjust: exact; print-color-adjust: exact; }
        }
        @media (max-width: 760px) {
            .stat-grid { grid-template-columns: repeat(2, 1fr); }
            .section, .cover { padding-left: 1.25rem; padding-right: 1.25rem; }
        }
    </style>
</head>
<body>
    <div class="toolbar">
        <a href="${ctx}/user/reports" class="btn btn-secondary">&larr; Back to Reports</a>
        <button type="button" class="btn btn-primary" onclick="window.print()">Print / Save as PDF</button>
    </div>

    <div class="report">
        <div class="cover">
            <div class="kicker">CyberPro &bull; Executive Security Report</div>
            <h1><c:out value="${reportName}"/></h1>
            <c:if test="${not empty project.customer}"><div>Prepared for <strong><c:out value="${project.customer}"/></strong></div></c:if>
            <div class="cover-meta">
                <div><strong><c:out value="${generatedAt}"/></strong>Generated</div>
                <div><strong><c:out value="${generatedBy}"/></strong>Prepared by</div>
                <c:if test="${not empty project.startDate}">
                    <div><strong class="mono"><c:out value="${project.startDate}"/> &rarr; <c:out value="${project.endDate}"/></strong>Assessment window</div>
                </c:if>
                <div><strong>${minSeverity}+ ${includeClosed ? '(incl. closed)' : '(open issues)'}</strong>Scope of findings</div>
            </div>
        </div>

        <div class="section">
            <h2>1. Executive Summary</h2>
            <div class="risk-banner sev-${overallRisk}">
                <div>
                    <div class="stat-lbl">Overall Risk Rating</div>
                    <div class="risk-score"><c:out value="${overallRisk}"/></div>
                </div>
                <div style="font-size: 0.9rem;">
                    The assessment identified <strong><c:out value="${fn:length(vulns)}"/></strong> finding(s) across
                    <strong><c:out value="${assetCount}"/></strong> asset(s).
                    <c:if test="${severityCounts['Critical'] + severityCounts['High'] > 0}">
                        <strong><c:out value="${severityCounts['Critical'] + severityCounts['High']}"/></strong> of them are rated
                        Critical or High and should be remediated as a priority.
                    </c:if>
                    <c:if test="${severityCounts['Critical'] + severityCounts['High'] == 0}">
                        No Critical or High issues are outstanding.
                    </c:if>
                </div>
            </div>
            <div class="stat-grid">
                <div class="stat"><div class="stat-num"><c:out value="${fn:length(vulns)}"/></div><div class="stat-lbl">Findings</div></div>
                <div class="stat"><div class="stat-num" style="color:#991B1B;"><c:out value="${severityCounts['Critical'] + severityCounts['High']}"/></div><div class="stat-lbl">Critical + High</div></div>
                <div class="stat"><div class="stat-num"><c:out value="${assetCount}"/></div><div class="stat-lbl">Affected Assets</div></div>
                <div class="stat"><div class="stat-num"><c:out value="${avgCvss}"/></div><div class="stat-lbl">Avg. CVSS</div></div>
            </div>
            <c:if test="${not empty project.scope}">
                <div class="section-title">Scope</div>
                <div class="prose mono small"><c:out value="${project.scope}"/></div>
            </c:if>
        </div>

        <div class="section">
            <h2>2. Risk Distribution</h2>
            <div class="detail-grid" style="grid-template-columns: 1fr 1fr;">
                <div>
                    <div class="section-title" style="margin-top: 0;">By Severity</div>
                    <c:forEach var="s" items="${severities}">
                        <div class="bar-row">
                            <span class="bar-label">${s}</span>
                            <span class="bar-track"><span class="bar-fill fill-${s}" style="display:block; width: ${maxSeverityCount == 0 ? 0 : severityCounts[s] * 100 / maxSeverityCount}%"></span></span>
                            <span class="bar-value"><c:out value="${severityCounts[s]}"/></span>
                        </div>
                    </c:forEach>
                </div>
                <div>
                    <div class="section-title" style="margin-top: 0;">By Status</div>
                    <c:forEach var="e" items="${statusCounts}">
                        <div class="meta-row"><span class="meta-label"><c:out value="${e.key}"/></span><span class="meta-value mono"><c:out value="${e.value}"/></span></div>
                    </c:forEach>
                </div>
            </div>
        </div>

        <div class="section">
            <h2>3. Most Affected Assets &amp; Recurring Issues</h2>
            <div class="detail-grid" style="grid-template-columns: 1fr 1fr;">
                <div>
                    <table>
                        <thead><tr><th>Asset</th><th>Findings</th><th>Worst</th></tr></thead>
                        <tbody>
                        <c:if test="${empty topAssets}"><tr><td colspan="3" class="text-muted">-</td></tr></c:if>
                        <c:forEach var="a" items="${topAssets}">
                            <tr>
                                <td class="mono small"><c:out value="${a.asset}"/></td>
                                <td class="mono"><c:out value="${a.count}"/></td>
                                <td><span class="sev-pill sev-${a.worst}"><c:out value="${a.worst}"/></span></td>
                            </tr>
                        </c:forEach>
                        </tbody>
                    </table>
                </div>
                <div>
                    <table>
                        <thead><tr><th>Issue</th><th>Count</th></tr></thead>
                        <tbody>
                        <c:if test="${empty topIssues}"><tr><td colspan="2" class="text-muted">-</td></tr></c:if>
                        <c:forEach var="i" items="${topIssues}">
                            <tr>
                                <td class="small"><span class="sev-dot" style="display:inline-block; background: var(--sev-${fn:toLowerCase(i.severity == 'Informational' ? 'info' : i.severity)}-dot);"></span>
                                    <c:out value="${i.title}"/></td>
                                <td class="mono"><c:out value="${i.count}"/></td>
                            </tr>
                        </c:forEach>
                        </tbody>
                    </table>
                </div>
            </div>
        </div>

        <div class="section" style="border-bottom: none;">
            <h2>4. Detailed Findings</h2>
            <c:if test="${empty vulns}"><p class="text-muted">No findings match the selected criteria.</p></c:if>
            <c:forEach var="v" items="${vulns}" varStatus="st">
                <div class="finding f-${v.severity}">
                    <h3>${st.index + 1}. <c:out value="${v.title}"/></h3>
                    <div class="action-row">
                        <span class="sev-pill sev-${v.severity}"><span class="sev-dot"></span><c:out value="${v.severity}"/></span>
                        <span class="status-pill status-${v.status}"><c:out value="${v.status}"/></span>
                        <c:if test="${not empty v.cvssScore}"><span class="badge mono">CVSS <c:out value="${v.cvssScore}"/></span></c:if>
                        <c:if test="${not empty v.cve}"><span class="badge mono"><c:out value="${v.cve}"/></span></c:if>
                        <c:if test="${not empty v.cwe}"><span class="badge mono"><c:out value="${v.cwe}"/></span></c:if>
                        <c:if test="${v.confirmedFlag}"><span class="badge badge-confirmed">Confirmed</span></c:if>
                    </div>
                    <div class="lbl">Affected Asset</div>
                    <div class="mono small"><c:out value="${v.assetLabel}"/><c:if test="${not empty v.service}"> (<c:out value="${v.service.label}"/>)</c:if></div>
                    <c:if test="${not empty v.description}">
                        <div class="lbl">Description</div>
                        <div class="prose small"><c:out value="${v.description}"/></div>
                    </c:if>
                    <c:if test="${not empty v.resolution}">
                        <div class="lbl">Recommendation</div>
                        <div class="prose small"><c:out value="${v.resolution}"/></div>
                    </c:if>
                    <c:if test="${not empty v.refList}">
                        <div class="lbl">References</div>
                        <div class="small mono" style="word-break: break-all;">
                            <c:forEach var="r" items="${v.refList}"><c:out value="${r}"/><br></c:forEach>
                        </div>
                    </c:if>
                </div>
            </c:forEach>
        </div>
    </div>
</body>
</html>
