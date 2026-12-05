<%@ page contentType="text/html;charset=UTF-8" language="java" %>

<!DOCTYPE html>
<html lang="en">

<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">

    <title>CyberPro - User Dashboard</title>

    <style>
        :root {
            --primary: #4f46e5;
            --primary-dark: #3730a3;
            --bg-primary: #f8fafc;
            --bg-card: #ffffff;
            --text-primary: #1e293b;
            --text-secondary: #64748b;
            --border-color: #e2e8f0;
            --shadow-sm: 0 1px 2px 0 rgb(0 0 0 / 0.05);
            --shadow-md: 0 4px 6px -1px rgb(0 0 0 / 0.1), 0 2px 4px -2px rgb(0 0 0 / 0.1);
            --shadow-lg: 0 10px 15px -3px rgb(0 0 0 / 0.1), 0 4px 6px -4px rgb(0 0 0 / 0.1);
            --radius-sm: 0.375rem;
            --radius-md: 0.5rem;
            --radius-lg: 0.75rem;
        }

        * {
            box-sizing: border-box;
            margin: 0;
            padding: 0;
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Oxygen, Ubuntu, Cantarell, sans-serif;
        }

        body {
            background: var(--bg-primary);
            min-height: 100vh;
            color: var(--text-primary);
            line-height: 1.6;
        }

        .navbar {
            background: linear-gradient(135deg, var(--primary) 0%, var(--primary-dark) 100%);
            color: white;
            padding: 1rem 2rem;
            display: flex;
            justify-content: space-between;
            align-items: center;
            box-shadow: var(--shadow-md);
            position: sticky;
            top: 0;
            z-index: 10;
        }

        .navbar h1 {
            font-size: 1.5rem;
            font-weight: 700;
            letter-spacing: -0.025em;
        }

        .logout {
            background: white;
            color: var(--primary);
            padding: 0.625rem 1.25rem;
            border-radius: var(--radius-md);
            text-decoration: none;
            font-weight: 600;
            transition: all 0.2s ease;
            box-shadow: var(--shadow-sm);
        }

        .logout:hover {
            background: #f1f5f9;
            transform: translateY(-1px);
            box-shadow: var(--shadow-md);
        }

        .container {
            padding: 2.5rem 2rem;
            max-width: 1280px;
            margin: 0 auto;
        }

        .container h2 {
            color: var(--text-primary);
            margin-bottom: 0.5rem;
            font-size: 2.25rem;
            font-weight: 800;
            letter-spacing: -0.025em;
        }

        .container p {
            color: var(--text-secondary);
            margin-bottom: 2.5rem;
            font-size: 1.125rem;
        }

        .cards {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(320px, 1fr));
            gap: 1.5rem;
        }

        .card {
            background: var(--bg-card);
            padding: 2rem;
            border-radius: var(--radius-lg);
            box-shadow: var(--shadow-sm);
            border: 1px solid var(--border-color);
            transition: all 0.2s ease;
            display: flex;
            flex-direction: column;
        }

        .card:hover {
            transform: translateY(-2px);
            box-shadow: var(--shadow-lg);
            border-color: var(--primary);
        }

        .card h3 {
            color: var(--primary);
            margin-bottom: 0.75rem;
            font-size: 1.25rem;
            font-weight: 700;
        }

        .card p {
            color: var(--text-secondary);
            line-height: 1.6;
            flex-grow: 1;
            margin-bottom: 0;
        }

        .btn {
            display: inline-flex;
            align-items: center;
            margin-top: 1.5rem;
            color: var(--primary);
            font-weight: 600;
            text-decoration: none;
            transition: all 0.2s ease;
            gap: 0.25rem;
        }

        .btn:hover {
            color: var(--primary-dark);
            gap: 0.5rem;
        }

        @media (max-width: 768px) {
            .container {
                padding: 1.5rem 1rem;
            }
            .container h2 {
                font-size: 1.875rem;
            }
            .cards {
                grid-template-columns: 1fr;
            }
        }
    </style>

</head>

<body>

    <div class="navbar">

        <h1>CyberPro</h1>

        <a href="${pageContext.request.contextPath}/logout"
           class="logout">
            Logout
        </a>

    </div>

    <div class="container">

        <h2>Welcome to CyberPro</h2>

        <p>
            User Dashboard - Open Source Vulnerability Management
        </p>

        <div class="cards">

            <div class="card">
                <h3>Vulnerabilities</h3>
                <p>
                    View and track vulnerabilities identified in your projects.
                </p>
				
				<a href="${pageContext.request.contextPath}/user/vulnerabilities"
				   class="btn">View Vulnerabilities →</a>

            </div>

            <div class="card">
                <h3>Projects</h3>
                <p>
                    View projects and security information assigned to you.
                </p>
                <a href="#" class="btn">View Projects →</a>
            </div>

            <div class="card">
                <h3>Security Reports</h3>
                <p>
                    View vulnerability and security assessment reports.
                </p>
                <a href="#" class="btn">View Reports →</a>
            </div>

            <div class="card">
                <h3>Scan</h3>
                <p>
                    Start a security scan and identify potential vulnerabilities.
                </p>
                <a href="#" class="btn">Start Scan →</a>
            </div>

            <div class="card">
                <h3>My Profile</h3>
                <p>
                    View your CyberPro account information.
                </p>
                <a href="#" class="btn">View Profile →</a>
            </div>

            <div class="card">
                <h3>Settings</h3>
                <p>
                    Configure your account and security settings.
                </p>
                <a href="#" class="btn">Open Settings →</a>
            </div>

        </div>

    </div>

</body>

</html>