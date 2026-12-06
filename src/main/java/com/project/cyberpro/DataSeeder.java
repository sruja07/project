package com.project.cyberpro;

import java.security.SecureRandom;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.CommandLineRunner;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;

import com.project.cyberpro.entity.Role;
import com.project.cyberpro.entity.User;
import com.project.cyberpro.entity.VulnTemplate;

/**
 * First-start seeding for a brand-new database (e.g. a GitHub Codespace):
 *  - roles ADMIN (1) and USER (2) when the role table is empty
 *  - the seeded accounts abc@abc.com (ADMIN) and user@abc.com (USER) when there are no users
 *  - Knowledge Base templates when there are none
 * Existing data is never changed.
 */
@Component
public class DataSeeder implements CommandLineRunner {

    private static final String DEMO_USER = "user@abc.com";
    private static final String DEMO_USER_PASSWORD = "user123";

    private final VulnTemplateRepository templateRepository;
    private final RoleRepository roleRepository;
    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final boolean publicMode;

    public DataSeeder(VulnTemplateRepository templateRepository,
                      RoleRepository roleRepository,
                      UserRepository userRepository,
                      PasswordEncoder passwordEncoder,
                      @Value("${cyberpro.public-mode:false}") boolean publicMode) {
        this.templateRepository = templateRepository;
        this.roleRepository = roleRepository;
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.publicMode = publicMode;
    }

    @Override
    public void run(String... args) {
        seedRolesAndAccounts();
        if (publicMode) {
            replaceKnownDemoPassword();
        }
        seedTemplates();
    }

    /**
     * Public deployments (CYBERPRO_PUBLIC_MODE=true) must not keep the documented demo password:
     * if user@abc.com still uses "user123", give it a random password and print it once.
     */
    private void replaceKnownDemoPassword() {
        userRepository.findByUserName(DEMO_USER)
                .filter(u -> passwordEncoder.matches(DEMO_USER_PASSWORD, u.getUserPassword()))
                .ifPresent(u -> {
                    String newPassword = randomPassword();
                    u.setUserPassword(passwordEncoder.encode(newPassword));
                    userRepository.save(u);
                    System.out.println("CYBERPRO: public mode - new password for " + DEMO_USER + " = " + newPassword);
                });
    }

    private void seedRolesAndAccounts() {
        if (roleRepository.count() == 0) {
            // Insert order gives the ids the app expects: 1 = ADMIN, 2 = USER
            roleRepository.save(role("ADMIN"));
            roleRepository.save(role("USER"));
            System.out.println("CYBERPRO: created roles ADMIN and USER");
        }
        if (userRepository.count() > 0) {
            return;
        }
        // Admin password: CYBERPRO_ADMIN_PASSWORD (e.g. a Codespaces secret) or a random one printed once
        String adminPassword = System.getenv("CYBERPRO_ADMIN_PASSWORD");
        boolean generated = adminPassword == null || adminPassword.isBlank();
        if (generated) {
            adminPassword = randomPassword();
        }
        userRepository.save(account("abc@abc.com", adminPassword, "ADMIN"));
        // In public mode the demo password is replaced right after (see replaceKnownDemoPassword)
        userRepository.save(account(DEMO_USER, DEMO_USER_PASSWORD, "USER"));
        System.out.println("CYBERPRO: created accounts abc@abc.com (ADMIN) and user@abc.com (USER)");
        if (generated) {
            System.out.println("CYBERPRO: first-start admin password for abc@abc.com = " + adminPassword
                    + "  (change it under Settings after signing in)");
        }
    }

    private Role role(String name) {
        Role r = new Role();
        r.setRoleName(name);
        return r;
    }

    private User account(String email, String password, String roleName) {
        User u = new User();
        u.setUserName(email);
        u.setUserPassword(passwordEncoder.encode(password));
        roleRepository.findByRoleNameIgnoreCase(roleName).ifPresent(r -> u.getRoles().add(r));
        return u;
    }

    private static String randomPassword() {
        String chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
        SecureRandom random = new SecureRandom();
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 14; i++) {
            sb.append(chars.charAt(random.nextInt(chars.length())));
        }
        return sb.toString();
    }

    private void seedTemplates() {
        if (templateRepository.count() > 0) {
            return;
        }
        add("SQL Injection", "Critical", "CWE-89", "moderate",
            "User-supplied input is concatenated into a database query without parameterisation, allowing an attacker to read or modify data, bypass authentication or execute commands on the database server.",
            "Use parameterised queries / prepared statements or an ORM for every database call. Apply least privilege to the database account and validate input against an allow-list.",
            "https://owasp.org/www-community/attacks/SQL_Injection\nhttps://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html");
        add("Reflected Cross-Site Scripting (XSS)", "High", "CWE-79", "simple",
            "Input from the request is echoed into the HTML response without output encoding, allowing script execution in the victim's browser (session theft, phishing, actions on behalf of the user).",
            "Context-aware output encoding for all user data, a strict Content-Security-Policy and framework auto-escaping.",
            "https://owasp.org/www-community/attacks/xss/\nhttps://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html");
        add("Stored Cross-Site Scripting (XSS)", "High", "CWE-79", "simple",
            "Malicious script is persisted by the application and executed for every user who views the affected page.",
            "Encode output on render, sanitise rich text with an allow-list library and deploy a Content-Security-Policy.",
            "https://owasp.org/www-community/attacks/xss/");
        add("Insecure Direct Object Reference (IDOR)", "High", "CWE-639", "moderate",
            "Object identifiers in requests are not checked against the caller's permissions, so users can read or modify other users' records by changing an ID.",
            "Enforce server-side authorisation on every object access; use indirect references or ownership checks.",
            "https://cheatsheetseries.owasp.org/cheatsheets/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html");
        add("Cross-Site Request Forgery (CSRF)", "Medium", "CWE-352", "simple",
            "State-changing requests can be triggered from another site because they lack an anti-CSRF token or SameSite cookie protection.",
            "Require synchroniser tokens for state-changing requests and set SameSite=Lax/Strict on session cookies.",
            "https://owasp.org/www-community/attacks/csrf");
        add("Server-Side Request Forgery (SSRF)", "High", "CWE-918", "moderate",
            "The server fetches attacker-controlled URLs, allowing access to internal services or cloud metadata endpoints.",
            "Validate and allow-list destination hosts, block internal IP ranges and disable unused URL schemes.",
            "https://owasp.org/www-community/attacks/Server_Side_Request_Forgery");
        add("Default or Weak Credentials", "Critical", "CWE-1392", "trivial",
            "The service accepts vendor default or easily guessable credentials, granting immediate unauthorised access.",
            "Change all default passwords, enforce a strong password policy and enable multi-factor authentication.",
            "https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/");
        add("Outdated Software With Known Vulnerabilities", "High", "CWE-1104", "simple",
            "The component version in use is affected by publicly known vulnerabilities (CVEs).",
            "Upgrade to a supported, patched version and subscribe to vendor security advisories.",
            "https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/");
        add("Missing HTTP Security Headers", "Low", "CWE-693", "trivial",
            "Security headers such as Content-Security-Policy, X-Frame-Options, X-Content-Type-Options or Strict-Transport-Security are missing.",
            "Configure the web server or framework to send the recommended security headers on every response.",
            "https://owasp.org/www-project-secure-headers/");
        add("Weak TLS Configuration", "Medium", "CWE-326", "simple",
            "The server supports deprecated protocols (SSLv3, TLS 1.0/1.1) or weak cipher suites.",
            "Allow only TLS 1.2 and 1.3 with strong AEAD cipher suites; disable legacy protocols.",
            "https://ssl-config.mozilla.org/");
        add("Directory Listing Enabled", "Low", "CWE-548", "trivial",
            "The web server returns automatic directory indexes, exposing file names and potentially sensitive files.",
            "Disable directory listing in the web server configuration.",
            "https://cwe.mitre.org/data/definitions/548.html");
        add("Open Redirect", "Medium", "CWE-601", "simple",
            "A redirect parameter accepts arbitrary external URLs, enabling convincing phishing links.",
            "Only redirect to relative paths or an allow-list of trusted domains.",
            "https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html");
        add("Sensitive Data Exposure", "High", "CWE-200", "moderate",
            "Sensitive information (credentials, personal data, API keys, stack traces) is exposed to unauthorised users.",
            "Remove sensitive data from responses and logs, encrypt data in transit and at rest, and disable verbose errors in production.",
            "https://owasp.org/Top10/A02_2021-Cryptographic_Failures/");
        add("Remote Code Execution", "Critical", "CWE-94", "difficult",
            "An attacker can execute arbitrary code or operating-system commands on the server.",
            "Patch the vulnerable component, never pass user input to interpreters or shells, and run services with least privilege.",
            "https://owasp.org/www-community/attacks/Code_Injection");
        System.out.println("CYBERPRO: seeded " + templateRepository.count() + " knowledge-base templates");
    }

    private void add(String name, String severity, String cwe, String ease, String description,
                     String resolution, String refs) {
        VulnTemplate t = new VulnTemplate();
        t.setName(name);
        t.setSeverity(severity);
        t.setCwe(cwe);
        t.setEaseOfResolution(ease);
        t.setDescription(description);
        t.setResolution(resolution);
        t.setRefs(refs);
        templateRepository.save(t);
    }
}
