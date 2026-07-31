package vuln

import "github.com/Farhaan-jpg/autobb/pkg/model"

// AddEducation adds educational content to a finding based on its type.
func AddEducation(f *model.Finding) {
	switch f.Type {
	case model.VulnTypeXSS:
		f.LearningDescription = `Cross-Site Scripting (XSS) is a vulnerability that allows attackers to inject
malicious scripts into web pages viewed by other users. It occurs when an application
includes user-supplied data in web pages without proper validation or escaping.

Types of XSS:
• Reflected XSS: The malicious script comes from the current HTTP request
• Stored XSS: The malicious script is stored on the target server (database, forum, etc.)
• DOM-based XSS: The vulnerability exists in client-side code rather than server-side

Impact: Session hijacking, defacement, redirection to malicious sites, credential theft.`
		f.ManualTestingSteps = `How to test for Reflected XSS manually:

1. Identify input points — Look for URL parameters (e.g., ?q=search, ?id=123),
   search bars, form fields, and URL paths.

2. Test with a simple payload — Enter or inject: <script>alert(1)</script>

3. Check the response — Look at the page source. If you see your exact payload
   unmodified in the HTML, it's vulnerable.

4. Try context-specific payloads:
   • Inside HTML tags: <img src=x onerror=alert(1)>
   • Inside JavaScript: ';alert(1)//
   • Inside attributes: " onmouseover="alert(1)

5. Check for WAF bypasses — If simple payloads are blocked, try:
   • <Img SrC=x OnError=alert(1)>
   • <script>eval(atob('YWxlcnQoMSk='))</script>
   • %3Cscript%3Ealert(1)%3C/script%3E (URL encoded)

6. Test in browser — If you see reflection, open the crafted URL in a browser.
   If the script executes (alert box appears), XSS is confirmed.`

	case model.VulnTypeSQLi:
		f.LearningDescription = `SQL Injection (SQLi) is an attack where malicious SQL statements are inserted
into application queries through user-supplied data. It exploits improper handling of
input that is passed to SQL databases.

Types of SQL Injection:
• Error-based: Database error messages reveal information
• UNION-based: Combining queries to extract data
• Boolean-based: Asking true/false questions via SQL conditions
• Time-based: Using database sleep/pause functions to infer answers
• Out-of-band: Using database features to exfiltrate data via DNS/HTTP

Impact: Data theft, authentication bypass, remote code execution (in some DBMS).`
		f.ManualTestingSteps = `How to test for SQL Injection manually:

1. Find input points — Look for parameters like ?id=, ?page=, ?product=,
   search fields, login forms, and API endpoints.

2. Break the query — Try injecting a single quote: '
   If you get a database error, SQLi is likely.

3. Test with boolean conditions:
   • ' OR '1'='1 — Should return results (always true)
   • ' OR '1'='2 — Should return different results (always false)
   Compare the two responses.

4. Test with comments:
   • admin' -- (SQL comment removes rest of query)
   • admin' # (MySQL comment)
   • admin'/* (Oracle comment)

5. Test UNION injection to extract data:
   • ' UNION SELECT 1,2,3,4 --
   • ' UNION SELECT @@version,user(),database() --
   Increase column count until no error.

6. Time-based test (if errors are hidden):
   • ' OR SLEEP(5) -- (MySQL) — page takes 5+ seconds to load
   • ' WAITFOR DELAY '0:0:5' -- (MSSQL)
   • ' OR pg_sleep(5) -- (PostgreSQL)

7. Pro tip: Use the most basic payloads first. Often ' OR '1'='1 is enough.`

	case model.VulnTypeSSRF:
		f.LearningDescription = `Server-Side Request Forgery (SSRF) is a vulnerability where an attacker can
make the server make HTTP requests to internal or external systems of their choice.
It occurs when an application fetches remote resources based on user-supplied URLs.

Why it's dangerous:
• Access internal services (databases, Redis, cloud metadata)
• Bypass firewalls and network ACLs
• Read cloud provider metadata (AWS, GCP, Azure)
• Port scan internal networks
• Interact with internal APIs without authentication

Common vulnerable features: URL/image downloaders, webhooks, file previews,
document generators, proxy functionality.`
		f.ManualTestingSteps = `How to test for SSRF manually:

1. Find URL parameters — Look for parameters like ?url=, ?file=, ?src=,
   ?load=, ?document=, ?image=, ?redirect=.

2. Set up a listener — Start a netcat listener or use a service like
   interactsh to catch callbacks.

3. Inject external URLs:
   • http://YOUR-SERVER/callback-test
   • http://evil.com/ssrf-test

4. Test internal services (watch for response content/time):
   • http://127.0.0.1/ — Localhost
   • http://localhost:8080/ — Local service
   • http://[::1]/ — IPv6 localhost

5. Test cloud metadata endpoints:
   • http://169.254.169.254/latest/meta-data/ (AWS)
   • http://metadata.google.internal/ (GCP)
   • http://100.100.100.200/latest/meta-data/ (Alibaba)

6. Check response content — If the response contains instance metadata
   (ami-id, instance-id, security-groups), SSRF is confirmed.

7. Try different protocols:
   • file:///etc/passwd — Read local files
   • dict://127.0.0.1:6379/info — Interact with Redis`

	case model.VulnTypeIDOR:
		f.LearningDescription = `Insecure Direct Object Reference (IDOR) is an access control vulnerability
where an attacker can access resources (files, data, records) by manipulating
identifiers used to reference them. It occurs when the application doesn't
verify that the user is authorized to access the specific resource.

Examples:
• Changing ?user_id=123 to ?user_id=124 to see another user's data
• Accessing /api/orders/1001 when you should only see your own orders
• Downloading /documents/INVOICE-501.pdf when you only have access to 101-200

Impact: Unauthorized access to sensitive data, privilege escalation,
data breach.`
		f.ManualTestingSteps = `How to test for IDOR manually:

1. Find ID parameters — Look for sequential numbers in URLs:
   • ?id=123, ?user_id=456, ?order=OR-789
   • /api/users/123, /documents/1001

2. Create two accounts — Register two separate users (User A and User B).

3. Access a resource as User A — Note the response content.

4. Modify the ID — Change the ID parameter to a resource owned by User B:
   • If original URL was /profile?id=1, try /profile?id=2

5. Check the response — If you can see User B's data while logged in as
   User A, it's an IDOR vulnerability.

6. Try UUIDs too — Even GUIDs can be IDOR if you can discover them:
   • Check if UUIDs are exposed in emails, JS files, or API responses
   • Try incrementing GUIDs (they're sometimes predictable)

7. API IDOR — Test API endpoints:
   • GET /api/v1/users/me → GET /api/v1/users/1
   • POST /api/orders with modified order_id in request body

8. Pro tip: Always check if you can modify *and* view resources you
   shouldn't have access to.`

	case model.VulnTypeOpenRedirect:
		f.LearningDescription = `Open Redirect is a vulnerability where an application redirects users to
arbitrary URLs supplied via a parameter. It occurs when redirect destinations
are not validated against a whitelist.

Why it's dangerous:
• Phishing — Attackers can create convincing links like
  https://legitimate.com/redirect?url=https://evil.com
• Bypassing URL filters — Users trust the legitimate domain
• Stealing OAuth tokens — Redirect can expose tokens in the URL

Common vulnerable parameters: ?redirect=, ?url=, ?next=, ?return_to=, ?goto=`
		f.ManualTestingSteps = `How to test for Open Redirect manually:

1. Find redirect parameters — Look for parameters like:
   • ?redirect=, ?url=, ?next=, ?return_to=
   • ?goto=, ?destination=, ?continue=, ?target=

2. Test with external URLs:
   • ?url=https://evil.com
   • ?url=//evil.com (protocol-relative)
   • ?url=@evil.com (browser interprets as login@host)

3. Check the response — Look at the Location header in the HTTP response:
   • If it shows https://evil.com, it's vulnerable
   • If it shows //evil.com (without http), it's still vulnerable

4. Test URL parsing bypasses:
   • ?url=https://legitimate.com@evil.com
   • ?url=https://evil.com/legitimate.com
   • ?url=evil.com (without scheme)
   • ?url=%68%74%74%70%73://evil.com (URL encoded)
   • ?url=https://legitimate.com.evil.com (subdomain trick)

5. Pro tip: The most common vulnerable parameters are "url", "redirect",
   "next" and "return". Start with these.`

	case model.VulnTypeCORSMisconfig:
		f.LearningDescription = `CORS (Cross-Origin Resource Sharing) is a browser security mechanism that
controls which domains can access a web application's resources. A CORS
misconfiguration occurs when the server trusts origins it shouldn't.

Why it's dangerous:
• Attacker's website can make authenticated API requests on behalf of users
• Sensitive data can be exfiltrated cross-origin
• Combined with XSS, enables complete account takeover

The most dangerous misconfiguration is reflecting the Origin header without
validation, especially when credentials (cookies) are allowed.`
		f.ManualTestingSteps = `How to test for CORS misconfiguration manually:

1. Open Developer Tools in your browser (F12 → Network tab).

2. Send a request with a modified Origin header:
   Using curl: curl -H "Origin: https://evil.com" -I https://target.com

3. Check the response headers:
   • Access-Control-Allow-Origin: https://evil.com ← VULNERABLE (reflected)
   • Access-Control-Allow-Origin: * ← Risky
   • Access-Control-Allow-Credentials: true ← Makes it worse

4. Test with null origin:
   curl -H "Origin: null" -I https://target.com
   If it reflects null, it's vulnerable.

5. Test origin bypasses:
   • https://legitimate.com.evil.com
   • https://legitimate.com@evil.com
   • https://evillegitimate.com (domain prefix trick)

6. Test preflight requests:
   curl -X OPTIONS -H "Origin: https://evil.com" \
     -H "Access-Control-Request-Method: GET" -I https://target.com

7. Pro tip: If Access-Control-Allow-Credentials is true AND the origin
   is reflected or wildcard, it's a HIGH severity finding.`

	case model.VulnTypeMissingHeader:
		f.LearningDescription = `Security headers are HTTP response headers that instruct browsers to
enable security protections. Missing security headers don't directly create
vulnerabilities, but they disable protections that modern browsers offer.

Key security headers and what they do:
• Strict-Transport-Security (HSTS) — Forces HTTPS, prevents downgrade attacks
• X-Frame-Options — Prevents clickjacking by blocking iframes
• X-Content-Type-Options — Prevents MIME-type sniffing
• Content-Security-Policy (CSP) — Controls which resources can load
• Referrer-Policy — Controls referrer information leakage
• Permissions-Policy — Controls browser features (camera, mic, etc.)

Impact: Increased attack surface, users more vulnerable to phishing,
clickjacking, and data leakage.`
		f.ManualTestingSteps = `How to check security headers manually:

1. Open the website in your browser.

2. Open Developer Tools (F12) → Network tab.

3. Click on the main HTML request, then look at Response Headers.

4. Check for these essential headers:
   ✓ strict-transport-security: max-age=31536000; includeSubDomains
   ✓ x-frame-options: DENY or SAMEORIGIN
   ✓ x-content-type-options: nosniff
   ✓ content-security-policy: (should be present)
   ✓ referrer-policy: strict-origin-when-cross-origin

5. Using curl:
   curl -s -I https://target.com | grep -i -E "strict-transport|x-frame|x-content|content-security|referrer|permissions"

6. Rate each header:
   • Missing entirely → Needs fixing
   • Present but weak → Improvement needed
   • Present and correct → Good

7. Pro tip: Use securityheaders.com — it gives a letter grade (A+ to F)
   for your security header configuration.`

	case model.VulnTypeAPIFlaw:
		f.LearningDescription = `API vulnerabilities occur when REST/GraphQL endpoints expose functionality
without proper authentication, authorization, or rate limiting.

Common API flaws:
• Missing authentication — Endpoints accessible without any auth token
• Excessive data exposure — API returns more data than needed
• Mass assignment — API allows modifying fields it shouldn't
• Broken object-level authorization (BOLA) — IDOR for APIs
• Rate limiting missing — Allows brute-force attacks

Impact: Data breach, account takeover, service abuse.`
		f.ManualTestingSteps = `How to test API endpoints manually:

1. Discover API endpoints:
   • Check robots.txt, sitemap.xml, and JS files
   • Try common paths: /api, /api/v1, /swagger.json, /docs, /graphql
   • Look for API paths in network requests (F12 → Network)

2. Test without authentication:
   • Send requests without the Authorization header
   • If the API returns data, authentication is missing

3. Check for excessive data in responses:
   • Do responses include password hashes, API keys, or tokens?
   • Is internal data exposed (email, phone, SSN)?

4. Test for information disclosure in errors:
   • Send invalid JSON: {"invalid"}
   • Send type mismatches: {"userId": "not-a-number"}
   • Check if stack traces or internal paths are revealed

5. GraphQL specific:
   • Try introspection query: {"query": "{__schema{types{name}}}"}
   • Look for unused/mutations that should be disabled

6. Pro tip: Always check the response size and content before vs after
   authentication. If they're identical, auth is missing.`

	case model.VulnTypeInfoDisclosure:
		f.LearningDescription = `Information Disclosure occurs when an application reveals sensitive data
to users who shouldn't have access to it. This can include stack traces,
debug information, internal IP addresses, software versions, and configuration details.

Why it matters:
• Stack traces reveal application structure and library versions
• Version numbers help attackers find known vulnerabilities
• Internal IPs help attackers map the network
• Debug endpoints may expose sensitive functionality
• Combined with other vulnerabilities, enables more targeted attacks`
		f.ManualTestingSteps = `How to test for Information Disclosure manually:

1. Check error pages — Navigate to non-existent pages:
   • https://target.com/nonexistent
   • https://target.com/test.aspx (if ASP.NET)
   Do you see stack traces, versions, or internal paths?

2. Check response headers — Server headers often reveal versions:
   • Server: nginx/1.24.0
   • X-Powered-By: PHP/8.2.0
   • X-AspNet-Version: 4.0.303019

3. Check source code comments:
   • View page source (Ctrl+U)
   • Look for HTML comments: <!-- TODO: remove debug key -->
   • Look for hidden fields with sensitive values

4. Check common exposure paths:
   • /.git/config
   • /.env
   • /backup/
   • /phpinfo.php
   • /info/

5. Pro tip: Debug endpoints often give the most information. Check
   /debug, /status, /health, /metrics, /info.`

	case model.VulnTypeCustom:
		f.LearningDescription = `This finding was detected through template-based scanning (Nuclei).
Nuclei uses YAML templates to define security checks for known vulnerabilities,
CVEs, and misconfigurations. Each template tests for a specific issue.

Always verify Nuclei findings manually before reporting them, as they can
sometimes produce false positives.`
		f.ManualTestingSteps = `Manually verify this finding:

1. Replicate the issue manually using the evidence provided.
2. Use your browser's Developer Tools to inspect the request/response.
3. Check if the behavior is reproducible with different inputs.
4. Determine if the issue has real security impact in this specific context.
5. Document proof-of-concept (screenshots, request/response pairs).`
	}
}

