<%@ page contentType="text/html;charset=UTF-8" language="java" %>
<%@ taglib prefix="c" uri="jakarta.tags.core" %>
<%@ taglib prefix="fn" uri="jakarta.tags.functions" %>
<%@ taglib prefix="sec" uri="http://www.springframework.org/security/tags" %>

<c:set var="ctx" value="${pageContext.request.contextPath}" scope="request"/>

<div class="app-shell">
    <!-- Deep Navy 240px Left Navigation Rail -->
    <aside class="sidebar" id="cyberSidebar">
        <div class="sidebar-brand">
            <div class="brand-row">
                <div class="brand-mark">CP</div>
                <div>
                    <div class="brand-title">CyberPro</div>
                    <div class="brand-sub">Vuln Manager</div>
                </div>
            </div>
        </div>

        <nav class="sidebar-nav">
            <div class="nav-section-label">Workspace</div>

            <a href="${ctx}/dashboard"
               class="nav-link ${activeNav == 'overview' ? 'active' : ''}">
                <svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                    <rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/>
                    <rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/>
                </svg>
                Overview
            </a>

            <sec:authorize access="hasRole('ADMIN')">
                <a href="${ctx}/admin/projects"
                   class="nav-link ${activeNav == 'projects' ? 'active' : ''}">
                    <svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                        <path d="M3 7v10a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2V9a2 2 0 0 0-2-2h-6l-2-2H5a2 2 0 0 0-2 2z"/>
                    </svg>
                    Workspaces
                </a>
            </sec:authorize>
            <sec:authorize access="!hasRole('ADMIN')">
                <a href="${ctx}/user/projects"
                   class="nav-link ${activeNav == 'projects' ? 'active' : ''}">
                    <svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                        <path d="M3 7v10a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2V9a2 2 0 0 0-2-2h-6l-2-2H5a2 2 0 0 0-2 2z"/>
                    </svg>
                    Workspaces
                </a>
            </sec:authorize>

            <a href="${ctx}/user/activity"
               class="nav-link ${activeNav == 'activity' ? 'active' : ''}">
                <svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                    <polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/>
                </svg>
                Activity Feed
            </a>

            <div class="nav-section-label">Assets</div>

            <a href="${ctx}/user/hosts"
               class="nav-link ${activeNav == 'hosts' ? 'active' : ''}">
                <svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                    <rect x="2" y="3" width="20" height="7" rx="2"/><rect x="2" y="14" width="20" height="7" rx="2"/>
                    <line x1="6" y1="6.5" x2="6.01" y2="6.5"/><line x1="6" y1="17.5" x2="6.01" y2="17.5"/>
                </svg>
                Hosts
            </a>

            <a href="${ctx}/user/services"
               class="nav-link ${activeNav == 'services' ? 'active' : ''}">
                <svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                    <circle cx="12" cy="12" r="3"/><path d="M12 2v4M12 18v4M2 12h4M18 12h4"/>
                </svg>
                Services
            </a>

            <a href="${ctx}/user/credentials"
               class="nav-link ${activeNav == 'credentials' ? 'active' : ''}">
                <svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                    <circle cx="7.5" cy="15.5" r="4.5"/><path d="M10.7 12.3 21 2M16 7l3 3M18 5l2 2"/>
                </svg>
                Credentials
            </a>

            <div class="nav-section-label">Vulnerabilities</div>

            <a href="${ctx}/user/vulnerabilities"
               class="nav-link ${activeNav == 'vulnerabilities' ? 'active' : ''}">
                <svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                    <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
                    <line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/>
                </svg>
                Findings
            </a>

            <a href="${ctx}/user/templates"
               class="nav-link ${activeNav == 'templates' ? 'active' : ''}">
                <svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                    <path d="M4 19.5A2.5 2.5 0 0 1 6.5 17H20"/><path d="M6.5 2H20v20H6.5A2.5 2.5 0 0 1 4 19.5v-15A2.5 2.5 0 0 1 6.5 2z"/>
                </svg>
                Knowledge Base
            </a>

            <div class="nav-section-label">Tools</div>

            <a href="${ctx}/user/import"
               class="nav-link ${activeNav == 'import' ? 'active' : ''}">
                <svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                    <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/>
                    <line x1="12" y1="3" x2="12" y2="15"/>
                </svg>
                Import Reports
            </a>

            <a href="${ctx}/user/scan"
               class="nav-link ${activeNav == 'scan' ? 'active' : ''}">
                <svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                    <circle cx="12" cy="12" r="9"/><path d="M12 3v9l6 3"/>
                </svg>
                Security Scan
            </a>

            <a href="${ctx}/user/reports"
               class="nav-link ${activeNav == 'reports' ? 'active' : ''}">
                <svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                    <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/>
                    <polyline points="14 2 14 8 20 8"/><line x1="8" y1="13" x2="16" y2="13"/>
                    <line x1="8" y1="17" x2="13" y2="17"/>
                </svg>
                Reports
            </a>

            <a href="${ctx}/user/api-docs"
               class="nav-link ${activeNav == 'api' ? 'active' : ''}">
                <svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                    <polyline points="16 18 22 12 16 6"/><polyline points="8 6 2 12 8 18"/>
                </svg>
                REST API
            </a>

            <div class="nav-section-label">Administration</div>

            <sec:authorize access="hasRole('ADMIN')">
                <a href="${ctx}/admin/users"
                   class="nav-link ${activeNav == 'users' ? 'active' : ''}">
                    <svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                        <path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/>
                        <circle cx="9" cy="7" r="4"/><path d="M23 21v-2a4 4 0 0 0-3-3.87"/>
                        <path d="M16 3.13a4 4 0 0 1 0 7.75"/>
                    </svg>
                    Manage Users
                </a>
            </sec:authorize>

            <a href="${ctx}/user/profile"
               class="nav-link ${activeNav == 'profile' ? 'active' : ''}">
                <svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                    <path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/>
                </svg>
                My Profile
            </a>

            <a href="${ctx}/user/settings"
               class="nav-link ${activeNav == 'settings' ? 'active' : ''}">
                <svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                    <circle cx="12" cy="12" r="3"/>
                    <path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9c.26.6.85 1 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/>
                </svg>
                Settings
            </a>
        </nav>

        <div class="sidebar-footer">
            <div class="user-chip">
                <div style="min-width: 0;">
                    <div class="user-chip-email"><sec:authentication property="name"/></div>
                    <div class="user-chip-role">
                        <sec:authorize access="hasRole('ADMIN')">ADMIN</sec:authorize>
                        <sec:authorize access="!hasRole('ADMIN')">USER</sec:authorize>
                    </div>
                </div>
            </div>
            <a href="${ctx}/logout" class="logout-link">Sign Out</a>
        </div>
    </aside>

    <!-- Main Workspace Column -->
    <div class="main-wrap">
        <header class="topbar">
            <div class="topbar-left">
                <button type="button" class="mobile-menu-btn"
                        onclick="document.getElementById('cyberSidebar').classList.toggle('open')">
                    &#9776;
                </button>
                <span class="topbar-title"><c:out value="${empty pageTitle ? 'CyberPro Workspace' : pageTitle}"/></span>
                <span class="live-sync-pill"><span class="live-dot"></span>Live sync</span>
            </div>

            <div class="topbar-right">
                <form action="${ctx}/user/vulnerabilities" method="get" class="topbar-search">
                    <input type="text" name="q" value="${fn:escapeXml(param.q)}" placeholder="Search finding, CVE or host...">
                </form>
                <a href="${ctx}/user/import" class="btn-top-secondary">Import</a>
                <a href="${ctx}/user/reports/export" class="btn-top-secondary">Export CSV</a>
                <a href="${ctx}/user/scan" class="btn-top-primary">+ New Scan</a>
            </div>
        </header>

        <main class="page-content">
