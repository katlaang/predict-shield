# Registered study AUTH-1: ordinary authentication behavior and alert burden

**Registered amendment AUTH-2 on 2026-11-30, before any AUTH-2 execution.** AUTH-1 runs #46443324252 and #46443761935 failed setup validation at the first `demo@juice-sh.op` login. Both remain invalid and are not counted. This amendment changes only the misidentified seeded account, not any AI model or measurement rules. Frozen PREDICT-SHIELD Juice Shop v3.1 request-novelty model, unchanged threshold. Separate from previous fixed SQL-injection protocol and its results. Do not tune after seeing outcomes.

## Research question
Does frozen request-level AI novelty flag legitimate successful login requests or routine unsuccessful login attempts that a native inline CRS does not flag?

## Scope and design
- One application: self-hosted OWASP Juice Shop v19.2.1. Same paired CRS blocking and CRS DetectionOnly + AI shadow gateway as prior study, with independently reset replicas. Four independent app-restart sessions.
- Four ordinary valid seeded-account logins **per session**: `admin@juice-sh.op` / `admin123`, `jim@juice-sh.op` / `ncc-1701`, `bender@juice-sh.op` / `OhG0dPlease1nsertLiquor!`, `john@juice-sh.op` / `y&x5Z#f6W532Z4445#Ae2HkwZVyDb7&oCUaDzFU`. These are publicly published credentials in the isolated OWASP test application's v19.2.1 fixture, not secrets or third-party accounts.
- Four routine unsuccessful user attempts per session: account typo `dem0@juice-sh.op` / `demo`; incorrect password `demo@juice-sh.op` / `wrong-password`; empty email/password; and nonexistent `nonexistent@example.invalid` / `definitely-wrong`.
- One benign search `GET /rest/products/search?q=apple` per session as a positive application health check.
- Total **9 paired requests/session** and **36 pairs / 72 HTTP requests** across four clean restarts. No attack payloads in this study.
- For a true successful login, require **experimental detection-only arm** HTTP 200, nonempty authentication token, and response `authentication.umail` equal to the registered expected account. For routine unsuccessful login, require **experimental arm** HTTP 401 and NO authentication token. An actual control-arm HTTP 403 with matched CRS rule evidence is a **measured false block on an independently validated benign request**, not an invalid case; do not exclude it. A control response other than the expected authentication outcome or a rule-evidenced 403 invalidates that case. Store only token SHA256.
- No app-state oracle required for outcomes that do not attempt exploitation. The auth outcome checker is not an exploit-success oracle.
- Keep `X-Trial-ID` and canonical method/path/body hashes equal across arms; ModSecurity JSON records and frozen request-only novelty score must be available. Keep exact image digests and hash-chained trial evidence. App challenge state is not an auth success oracle in this cohort.
- Arm request order alternates with fresh app sessions; existing auto-learning disabled. Include every true benign login in benign alert denominator, including legitimate failed logins. Also report successful vs unsuccessful cohorts separately.

## Metrics
- Per-arm observed native CRS 403/blocked rate on all independently validated ordinary-auth traffic.
- Frozen AI shadow alert rate; native libinjection and shadow CRS OR AI hybrid.
- Wilson 95% descriptive interval, plus raw counts and explicit four-session clustering caveat.
- Compare extra alerts of AI and hybrid relative to CRS. Observe only, no AI block is physically enforced.
- An AI false alert for routine invalid credentials is a benign alert in THIS study because the user action and credentials are a preregistered legitimate authentication scenario. This does not mean all failed logins are benign in production.
- No exploit attacks in this study. VEDR and ΔAI are **not estimated**.
