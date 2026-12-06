<%@ page contentType="text/html;charset=UTF-8" language="java" %>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>CyberPro — Sign In</title>
    <link rel="stylesheet" href="${pageContext.request.contextPath}/css/cyberpro.css">
    <style>
        body.login-page {
            min-height: 100vh;
            display: flex;
            align-items: center;
            justify-content: center;
            background:
                radial-gradient(circle at 20% 20%, rgba(37, 99, 235, 0.28), transparent 45%),
                radial-gradient(circle at 80% 80%, rgba(14, 165, 164, 0.2), transparent 45%),
                #0F1F3D;
            padding: 1.5rem;
        }
        .login-card {
            width: 100%;
            max-width: 430px;
            background: #FFFFFF;
            border-radius: 16px;
            border: 1px solid #E2E8F0;
            box-shadow: 0 24px 48px rgba(0, 12, 36, 0.35);
            padding: 2.25rem;
        }
        .login-brand {
            display: flex;
            align-items: center;
            gap: 0.75rem;
            margin-bottom: 1.5rem;
        }
        .login-brand h1 {
            font-size: 1.45rem;
            font-weight: 700;
            color: #1E293B;
            line-height: 1.15;
        }
        .login-brand p {
            font-size: 0.84rem;
            color: #64748B;
        }
        .login-submit {
            width: 100%;
            padding: 0.75rem 1rem;
            font-size: 0.95rem;
            margin-top: 0.35rem;
        }
        .login-footer-note {
            margin-top: 1.25rem;
            padding-top: 1rem;
            border-top: 1px solid #E2E8F0;
            font-size: 0.78rem;
            color: #64748B;
            text-align: center;
        }
    </style>
</head>
<body class="login-page">

    <div class="login-card">
        <div class="login-brand">
            <div class="brand-mark" style="width: 42px; height: 42px; font-size: 1.05rem;">CP</div>
            <div>
                <h1>CyberPro</h1>
                <p>Open-Source Vulnerability Manager</p>
            </div>
        </div>

        <% if (request.getParameter("error") != null) { %>
            <div class="alert alert-error">
                Invalid User ID or Password.
            </div>
        <% } %>

        <% if (request.getParameter("logout") != null) { %>
            <div class="alert alert-success">
                You have been logged out successfully.
            </div>
        <% } %>

        <form action="${pageContext.request.contextPath}/process-login" method="post">
            <label for="username">Email / User ID</label>
            <input type="text" id="username" name="username" placeholder="analyst@abc.com" required autofocus>

            <label for="password">Password</label>
            <input type="password" id="password" name="password" placeholder="Enter your password" required>

            <button type="submit" class="btn btn-primary login-submit">Sign In to Workspace</button>
        </form>

        <div class="login-footer-note">
            Faraday-inspired vulnerability tracking &bull; Role-based access control
        </div>
    </div>

</body>
</html>
