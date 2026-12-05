<%@ page contentType="text/html;charset=UTF-8" language="java" %>

<!DOCTYPE html>
<html lang="en">
<head>

    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">

    <title>CyberPro - Dashboard</title>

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
            color: var(--text-primary);
            line-height: 1.6;
            min-height: 100vh;
        }

        .navbar {
            height: 70px;
            background: linear-gradient(135deg, var(--primary) 0%, var(--primary-dark) 100%);
            color: white;
            display: flex;
            align-items: center;
            justify-content: space-between;
            padding: 0 2rem;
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

        .logout-btn {
            background: white;
            color: var(--primary);
            text-decoration: none;
            padding: 0.625rem 1.25rem;
            border-radius: var(--radius-md);
            font-weight: 600;
            transition: all 0.2s ease;
            box-shadow: var(--shadow-sm);
            border: none;
            cursor: pointer;
        }

        .logout-btn:hover {
            background: #f1f5f9;
            transform: translateY(-1px);
            box-shadow: var(--shadow-md);
        }

        .container {
            padding: 2.5rem 2rem;
            max-width: 1280px;
            margin: 0 auto;
        }

        .welcome {
            margin-bottom: 2.5rem;
        }

        .welcome h2 {
            font-size: 2.25rem;
            color: var(--text-primary);
            font-weight: 800;
            letter-spacing: -0.025em;
            margin-bottom: 0.5rem;
        }

        .welcome p {
            color: var(--text-secondary);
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
        }

        .card a {
            display: inline-flex;
            align-items: center;
            margin-top: 1.5rem;
            text-decoration: none;
            color: var(--primary);
            font-weight: 600;
            transition: all 0.2s ease;
            gap: 0.25rem;
        }

        .card a:hover {
            color: var(--primary-dark);
            gap: 0.5rem;
        }

        @media (max-width: 768px) {
            .container {
                padding: 1.5rem 1rem;
            }
            .welcome h2 {
                font-size: 1.875rem;
            }
            .cards {
                grid-template-columns: 1fr;
            }
        }
    </style>

</head>

<body>

    <nav class="navbar">

        <h1>CyberPro</h1>

        <form action="${pageContext.request.contextPath}/logout" method="post">
            <button type="submit" class="logout-btn">
                Logout
            </button>
        </form>

    </nav>


    <main class="container">

        <div class="welcome">
            <h2>Welcome to CyberPro</h2>
            <p>
                Open Source Vulnerability Management Dashboard
            </p>
        </div>


        <div class="cards">

            <div class="card">
                <h3>Vulnerabilities</h3>
                <p>
                    View, track and manage security vulnerabilities
                    identified in your projects.
                </p>
                <a href="#">View Vulnerabilities →</a>
            </div>


            <div class="card">
                <h3>Projects</h3>
                <p>
                    Manage your applications, repositories and
                    security projects.
                </p>
                <a href="#">Manage Projects →</a>
            </div>


            <div class="card">
                <h3>Security Reports</h3>
                <p>
                    Generate vulnerability and security assessment
                    reports.
                </p>
                <a href="#">View Reports →</a>
            </div>


            <div class="card">
                <h3>Scan</h3>
                <p>
                    Start a security scan and identify potential
                    vulnerabilities.
                </p>
                <a href="#">Start Scan →</a>
            </div>


            <div class="card">
                <h3>Users</h3>
                <p>
                    Manage users and their access to the
                    CyberPro system.
                </p>
                <a href="#">Manage Users →</a>
            </div>


            <div class="card">
                <h3>Settings</h3>
                <p>
                    Configure application and security settings.
                </p>
                <a href="#">Open Settings →</a>
            </div>

        </div>

    </main>

</body>
</html>