# AutoBB — Beginner Manual Testing Guide

This guide walks a complete beginner from **picking a program** to **submitting a
valid bug report**. It works for **any** bug bounty program (Bugcrowd, HackerOne,
Intigriti, company VDPs) — replace the examples with your program's actual scope.

> ⚠️ **Always test with authorization.** Bug bounty programs only protect you when
> you stay inside their scope and follow their rules. Testing a host that is
> **out of scope** — even a program's own domain — can get you banned or sued.

---

## 1. Read your program's rules BEFORE writing any config

Every program page has the rules you MUST follow. Make a note of:

| Thing to find | Why it matters | Where it usually is |
|---|---|---|
| **Scope** (in + out) | Only touch in-scope hosts | "Scope" / "Assets" tab |
| **Required request header** | Some programs reject reports without it | "Rules" / "Getting Started" |
| **Rate limits** | Don't DDoS the target | "Rules" |
| **DoS/DDoS ban** | Almost always banned | "Rules" |
| **PoC limits** | Don't download/send huge files | "Rules" |
| **Test accounts** | AutoBB has no accounts — see §5 | "Rules" / FAQ |
| **Submission format** | One vuln per report, template | "How to report" |

> **Example — Bugcrowd:** many programs require an `X-Correlation-Id: <your-handle>`
> header on every request. AutoBB sends it automatically once you set it
> (see §3, step 4). Your program may be different — follow **your** program.

---

## 2. Set up AutoBB for a program (2 ways)

### Interactive (good for learning, first time)

```
cd path\to\autobb
autobb.exe setup
```

Answer the questions. Press Enter to accept defaults. It builds `config.yaml`
and can start the scan.

### Automated (fast, repeatable — also used in scripts)

```
autobb.exe setup example.com --yes --config config-example.yaml --header "X-Correlation-Id: your_handle"
```

Common flags:

```
--header "Name: value"     custom header on every request (repeatable)
--scope-include a.com,b.com    in-scope domains
--scope-exclude c.com          never touch these
--in-scope-only                enforce scope strictly (recommended)
--mode quick|standard|full     full = recon+scan+vuln+report
--run                          start scanning immediately after saving
--rate-limit N                 respect the program's request cap
```

Copy `examples/config-template.yaml` for a commented starting point with every
option explained.

---

## 3. Run a scan

```
autobb.exe run example.com
```

What happens, in order:

1. **Recon** — finds subdomains (crt.sh, brute-force, SecurityTrails if keyed),
   resolves DNS, HTTP-probes each host, detects tech stack, discovers URLs from
   Wayback + crawling.
2. **Scan** — port scan, directory brute-force, screenshots.
3. **Vulnerability assessment** — security headers, CORS, open redirects, XSS,
   SQLi, SSRF, IDOR, API paths, (optional) nuclei.
4. **Report** — writes `output/report.html`, `output/report.md`,
   `output/findings.json`.

If you set `--in-scope-only` / scope rules, AutoBB **skips and warns** about any
host outside your scope — check the yellow `[!]` lines.

---

## 4. Read the output like a hunter, not a scanner

The tool hands you **leads, not bounties**. For every finding:

- Open `output/findings.json` (raw) and `output/report.html` (readable).
- Ask: **"Is this a real vulnerability a human can exploit?"**

Most scanner hits are **false positives**. The beginner skill that earns money
is **verifying** a lead manually before you report it.

### Verification checklist (for ANY finding)

1. **Reproduce it yourself** in a browser or with curl/Burp Suite. If you can't
   reproduce it by hand, the report is weak.
2. **Check the impact.** "Missing X-Frame-Options" on an internal error page may
   be nothing. An attacker's ability to **steal data, take over an account, or
   change a victim's state** is something.
3. **Check for a requirement the program doesn't care about.** Many programs
   explicitly exclude "missing security headers", "self-XSS", "email verification
   bypass", etc. Read the excluded list.
4. **Check it affects a real user**, not just an admin-only page only you can reach.

---

## 5. What AutoBB can't do (do this by hand)

AutoBB has no login. Real bug bounty is mostly **post-auth** logic. Practice on
in-scope **signup** and **profile** flows:

### The "new account" checklist
1. Create an account. Log in.
2. Every page that shows data — ask "can I change the URL/ID and see **someone
   else's** data?" → **IDOR** (AutoBB scans for it, but only on unauthenticated
   URLs — the good ones are behind login).
3. Every place that echoes my input back — try a payload and see if it executes
   → **reflected XSS**.
4. Every form that sends data — try `' OR 1=1 --` and see if the response
   changes → **SQLi**.
5. Where does my session come from? JWT? Cookie flags? → **auth issues**.
6. Can I make another user do something? → **CSRF**.

### Sensitive-files checklist
Look for things scanners sometimes miss because they need auth or guessing:
`.git/`, `.env`, `backup.zip`, `swagger.json`, `/actuator`, `/graphql`,
debug endpoints, old API versions (`/v1` vs `/v2`).

### "Weird behavior" = the real bounties
The most valuable bugs are **business logic flaws** — things that behave wrong
for a normal user: paying R$1 for a R$100 item, changing another user's email,
reusing a discount code forever. These are found by **thinking**, not scanning.
When you find weird behavior: document it immediately (§6).

---

## 6. Document a finding (do this the moment you see it)

> The report you write is the only thing the triager sees. A great bug with a bad
> write-up gets closed as "Not Applicable" / "Informational". A medium bug with a
> clear write-up gets paid. **Clarity is a skill.**

### Copy this template

```markdown
## Title
[Category] Short, specific: e.g. "IDOR — any authenticated user can read other
users' order history at /orders/{id}"

## Severity
Your guess (the triager decides). Be honest: Critical/High/Medium/Low/Info.

## Summary (2–3 sentences)
What is broken, and why it matters. No jargon, readable by a non-technical triager.

## Steps to reproduce (numbered, copy-pasteable)
1. Create account A and account B.
2. As A, open /orders/1001, note the response.
3. As B, open /orders/1001.
4. You see A's order details (name, address, payment method).

## Impact
What can an attacker actually do? "Read any user's order history including
shipping addresses — mass account-related data exposure."

## Proof of concept
- A screenshot of the interesting request/response (or a video for
  multi-step bugs).
- The exact request (headers + body) and response, redacted.
- **Do not include real personal data of other users.** Crop/redact.

## Remediation
Short suggestion, e.g. "Authorize /orders/{id} against the session user before
returning data."
```

### Golden rules for evidence
- **Repro first, screenshot second.** A screenshot of a one-off response is weak.
- **Redact anything you shouldn't publish** (other people's data, API secrets).
- **Match the program's PoC limits** — e.g. a program may forbid PoCs over R$10
  or disallow sending files.
- Save every request/response pair. AutoBB already keeps evidence per finding
  (`output/findings.json` has URL, payload, evidence, remediation) — use it as a
  starting point, then **rewrite in your own words** and verify by hand.

---

## 7. Submit the report

1. On the program page, click **Report / Submit finding**.
2. Choose the right **asset** (the exact domain/app from their scope list).
3. Paste your template.
4. **One vulnerability per report.** Two bugs = two reports.
5. If the program requires a tracking header like `X-Correlation-Id`, make sure
   your evidence requests include it (AutoBB adds it automatically).
6. Send. Triagers respond in days–weeks. Answer their follow-up questions.

### After submission
- **Don't report duplicates** — search the program's "Resolved/Closed" list
  first.
- If closed as **Informational** / **Not Applicable**, read why, and re-read the
  scope. Often it's a red herring or out of scope — learn the boundary.
- **Never** leak, sell, or brag about a finding before the program fixes it
  (coordinated disclosure rules apply).

---

## 8. Beginner's day-one workflow (TL;DR)

1. Pick **one** program. Read its scope + rules (5 min).
2. `autobb setup <domain> --yes --header "X-Correlation-Id: <handle>" --in-scope-only`
3. `autobb run <domain>`
4. Skim `output/findings.json`. Pick 1–2 **verifiable** leads.
5. Verify each by hand in a browser/curl. Throw away the false positives.
6. Register a test account, run the §5 checklist on the main flows.
7. Document what survived verification (§6). Submit (§7).
8. Repeat with the next lead. Volume in **verification**, not scanning.

---

## 9. Hard no's

- Never touch out-of-scope assets, even out of curiosity.
- No DoS / DDoS / brute-force of logins / load testing.
- No downloading or storing other users' personal data.
- No automated tools outside the program's allowed rules (some ban all
  automation; some require a per-test header).
- When in doubt, read the program's rules again, or ask in their Discord/Slack.
