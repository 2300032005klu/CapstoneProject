"""
Remediation engine. Central source of truth for the description, impact,
and fix guidance shown for each vulnerability type, so every scanner
module produces consistent, professional write-ups.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass
class RemediationInfo:
    description: str
    impact: str
    remediation: str
    references: str


_REMEDIATION: dict[str, RemediationInfo] = {
    "Broken Object-Level Authorization": RemediationInfo(
        description="A verified lab identity received another user's protected object in repeated controlled comparisons.",
        impact="Users may read data belonging to other accounts despite being authenticated as a different owner.",
        remediation="Enforce server-side authorization on every object request. Verify the current user's ownership or explicit permission, deny by default, and never trust a client-supplied object ID as authorization.",
        references="CWE-639; OWASP Broken Access Control",
    ),
    "TLS Certificate Verification Failed": RemediationInfo(
        description="The target's certificate could not be validated.",
        impact="Clients may reject the connection because the server identity cannot be verified.",
        remediation="Check certificate expiry, hostname coverage and the certificate chain. Install the lab CA in the test trust store when using a private CA.",
        references="TLS certificate validation",
    ),
    "SQL Injection": RemediationInfo(
        description=(
            "User-supplied input appears to be incorporated into a database query without "
            "sufficient sanitization, allowing an attacker to influence the query's structure."
        ),
        impact=(
            "An attacker may be able to read, modify, or delete data they are not authorized to "
            "access, bypass authentication, or in severe cases execute administrative operations "
            "on the underlying database."
        ),
        remediation=(
            "Use parameterized queries / prepared statements for all database access. Never build "
            "SQL by concatenating untrusted input. Apply least-privilege database accounts, validate "
            "input types/formats, and use an ORM's parameter binding features rather than raw string "
            "interpolation."
        ),
        references="OWASP Top 10 A03:2021 - Injection; CWE-89",
    ),
    "Reflected XSS": RemediationInfo(
        description=(
            "A test marker submitted via a request parameter was reflected back in the HTML "
            "response without proper output encoding, indicating the application may render "
            "untrusted input as executable markup."
        ),
        impact=(
            "An attacker could craft a malicious link that executes script in a victim's browser "
            "in the context of the vulnerable site, potentially enabling session hijacking, "
            "phishing, or defacement."
        ),
        remediation=(
            "Encode all untrusted output for the context in which it is rendered (HTML entity "
            "encoding, JS string escaping, attribute encoding). Use your framework's auto-escaping "
            "templates rather than raw string concatenation. Deploy a restrictive Content-Security-"
            "Policy as defense in depth, and validate/sanitize input where appropriate."
        ),
        references="OWASP Top 10 A03:2021 - Injection; CWE-79",
    ),
    "Missing Content-Security-Policy": RemediationInfo(
        description="The response did not include a Content-Security-Policy header.",
        impact="Without CSP, the browser has no additional restriction on script/resource sources, increasing the impact of any injection vulnerability.",
        remediation="Configure a restrictive Content-Security-Policy appropriate for the application (e.g. default-src 'self').",
        references="OWASP Secure Headers Project; MDN CSP docs",
    ),
    "Missing Strict-Transport-Security": RemediationInfo(
        description="The HTTPS response did not include a Strict-Transport-Security (HSTS) header.",
        impact="Users may be susceptible to protocol-downgrade / SSL-stripping attacks on subsequent visits.",
        remediation="Enable Strict-Transport-Security on HTTPS deployments (e.g. max-age=31536000; includeSubDomains).",
        references="OWASP Secure Headers Project; RFC 6797",
    ),
    "Missing X-Content-Type-Options": RemediationInfo(
        description="The response did not include the X-Content-Type-Options header.",
        impact="Browsers may MIME-sniff responses, potentially treating non-executable content as executable in some scenarios.",
        remediation="Set 'X-Content-Type-Options: nosniff' on all responses.",
        references="OWASP Secure Headers Project",
    ),
    "Missing X-Frame-Options": RemediationInfo(
        description="The response did not include an X-Frame-Options header (or frame-ancestors CSP directive).",
        impact="The page may be embeddable in a hidden iframe on a malicious site, enabling clickjacking attacks.",
        remediation="Set 'X-Frame-Options: DENY' or 'SAMEORIGIN', or use CSP 'frame-ancestors'.",
        references="OWASP Clickjacking Defense Cheat Sheet",
    ),
    "Missing Referrer-Policy": RemediationInfo(
        description="The response did not include a Referrer-Policy header.",
        impact="Full URLs (potentially containing sensitive query parameters) may leak to third parties via the Referer header.",
        remediation="Set a restrictive Referrer-Policy such as 'strict-origin-when-cross-origin' or 'no-referrer'.",
        references="OWASP Secure Headers Project",
    ),
    "Missing Permissions-Policy": RemediationInfo(
        description="The response did not include a Permissions-Policy header.",
        impact="The application does not explicitly restrict access to powerful browser features (camera, geolocation, etc.) for itself or embedded content.",
        remediation="Define a Permissions-Policy that disables unneeded browser features.",
        references="MDN Permissions-Policy docs",
    ),
    "Cookie Missing Secure Flag": RemediationInfo(
        description="A cookie was set without the Secure attribute.",
        impact="The cookie may be transmitted over unencrypted HTTP, exposing it to network eavesdroppers.",
        remediation="Set the Secure attribute on cookies used over HTTPS.",
        references="OWASP Session Management Cheat Sheet",
    ),
    "Cookie Missing HttpOnly Flag": RemediationInfo(
        description="A cookie was set without the HttpOnly attribute.",
        impact="The cookie is accessible to client-side JavaScript, increasing the impact of any XSS vulnerability (session theft).",
        remediation="Set HttpOnly on sensitive session cookies so they cannot be read via document.cookie.",
        references="OWASP Session Management Cheat Sheet",
    ),
    "Cookie Missing SameSite Attribute": RemediationInfo(
        description="A cookie was set without an explicit SameSite attribute.",
        impact="The cookie may be sent on cross-site requests, increasing exposure to CSRF-style attacks.",
        remediation="Set SameSite=Lax or Strict on cookies where cross-site usage is not required.",
        references="OWASP CSRF Prevention Cheat Sheet",
    ),
    "SSL Certificate Expired": RemediationInfo(
        description="The TLS certificate presented by the target has expired.",
        impact="Browsers will show security warnings; encrypted connections may be refused, and users may be trained to click through warnings.",
        remediation="Renew the TLS certificate immediately and enable automated renewal (e.g. ACME/Let's Encrypt).",
        references="OWASP Transport Layer Protection Cheat Sheet",
    ),
    "SSL Certificate Expiring Soon": RemediationInfo(
        description="The TLS certificate presented by the target will expire soon.",
        impact="An expired certificate will cause connection failures/security warnings for users.",
        remediation="Renew the certificate before expiry and enable automated renewal.",
        references="OWASP Transport Layer Protection Cheat Sheet",
    ),
    "SSL Hostname Mismatch": RemediationInfo(
        description="The TLS certificate's subject/SAN does not match the hostname being served.",
        impact="Clients cannot properly validate the server's identity, undermining the confidentiality/integrity guarantees of TLS.",
        remediation="Issue a certificate that covers the exact hostname(s) in use (including SANs for all relevant domains).",
        references="OWASP Transport Layer Protection Cheat Sheet",
    ),
    "HTTPS Not Available": RemediationInfo(
        description="The target does not appear to serve content over HTTPS.",
        impact="All traffic, including any credentials or session tokens, is transmitted in cleartext and can be intercepted.",
        remediation="Deploy a valid TLS certificate and serve the application exclusively over HTTPS.",
        references="OWASP Transport Layer Protection Cheat Sheet",
    ),
    "HTTP to HTTPS Redirect Missing": RemediationInfo(
        description="The HTTP version of the site does not redirect to HTTPS.",
        impact="Users who type or follow an http:// link remain on an unencrypted connection.",
        remediation="Configure the web server/load balancer to redirect all HTTP requests to HTTPS, and enable HSTS.",
        references="OWASP Transport Layer Protection Cheat Sheet",
    ),
    "Information Disclosure - Server Header": RemediationInfo(
        description="The Server response header discloses specific software and/or version information.",
        impact="Attackers can use this information to identify known vulnerabilities affecting the disclosed software version.",
        remediation="Remove or generalize the Server header at the web server/proxy level.",
        references="OWASP Testing Guide - Fingerprint Web Server",
    ),
    "Information Disclosure - Technology Header": RemediationInfo(
        description="A response header discloses backend technology/framework details (e.g. X-Powered-By).",
        impact="Attackers can use this information to identify known vulnerabilities affecting the disclosed technology.",
        remediation="Disable or strip technology-fingerprinting headers such as X-Powered-By.",
        references="OWASP Testing Guide - Fingerprint Web Application Framework",
    ),
    "Information Disclosure - Verbose Error": RemediationInfo(
        description="The application returned a verbose error message that may reveal internal implementation details.",
        impact="Verbose errors can leak file paths, query fragments, or configuration details useful to an attacker.",
        remediation="Configure the application to return generic error pages in production and log details server-side only.",
        references="OWASP Testing Guide - Testing for Error Handling",
    ),
    "Information Disclosure - Stack Trace": RemediationInfo(
        description="The application returned a stack trace in its response.",
        impact="Stack traces can reveal source file paths, framework versions, and internal logic useful for further attacks.",
        remediation="Disable debug/development error pages in production; return generic error responses.",
        references="OWASP Testing Guide - Testing for Error Handling",
    ),
    "Directory Listing Enabled": RemediationInfo(
        description="The web server returned a directory listing for a discovered path instead of a normal page or a 403/404.",
        impact="Directory listings can expose file names and structure that aid further reconnaissance or reveal sensitive files.",
        remediation="Disable directory listing/autoindex on the web server for all directories.",
        references="OWASP Testing Guide - Review Old Backup and Unreferenced Files",
    ),
    "Exposed Sensitive Path": RemediationInfo(
        description="A commonly sensitive path was reachable and returned a successful response.",
        impact="Depending on the path, this may expose administrative interfaces, backups, or uploaded content to unauthenticated users.",
        remediation="Restrict access to administrative/backup paths (authentication, IP allowlisting) or remove them from the production deployment.",
        references="OWASP Testing Guide - Configuration and Deployment Management",
    ),
    "Robots.txt Discloses Sensitive Paths": RemediationInfo(
        description="robots.txt lists paths that hint at administrative or sensitive application areas.",
        impact="This is informational: robots.txt is public and attackers commonly review it for reconnaissance, but listing a path here does not itself grant access.",
        remediation="Avoid relying on robots.txt to hide sensitive paths; protect them with proper authentication/authorization instead.",
        references="OWASP Testing Guide - Information Gathering",
    ),
}

_DEFAULT = RemediationInfo(
    description="A potential security issue was identified during automated testing.",
    impact="Impact varies; manual review is recommended.",
    remediation="Review the finding manually and apply appropriate secure-development best practices.",
    references="OWASP Top 10",
)


def get_remediation(vuln_type: str) -> RemediationInfo:
    return _REMEDIATION.get(vuln_type, _DEFAULT)
