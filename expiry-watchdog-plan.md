# Project #1 — Expiry Watchdog: Plan

**Window:** Tue Dec 1 – Mon Dec 7, 2026 (7 days; ~15–20 focused hours)
**Goal:** one binary that finds everything about to expire across TLS, domains, Azure app secrets and AWS IAM keys, and alerts before it breaks production.
**Why it matters for interviews:** it's a small, finished, *operated* tool with real least-privilege IAM on both clouds — it directly attacks weakness #8 (AWS depth).

---

## 1. Decisions (made — challenge them, don't skip them)

| Decision | Choice | Why |
|---|---|---|
| Language | **Go** | Projects #4 and #9 are Go. Learn it on the easy project, not the operator. Single static binary, easy container. |
| Alert model | **Daily digest + immediate alert for critical (≤ 3 days)** | Stateless. No DB needed for v0.1. Avoids alert spam without dedup state. |
| Thresholds | **30 / 14 / 7 / 3 / 1 days**, configurable | 30 days = time to act on a domain/cert renewal with procurement. |
| Run modes | CLI → Docker → GitHub Actions cron → K8s CronJob (Helm) | GitHub Actions is the fastest path to a real user. K8s is the interview story. |
| Cloud auth | **OIDC only, zero static keys** | An IAM-key-age checker running on a static IAM key is a self-own. GitHub OIDC → AWS role; GitHub OIDC → Azure federated credential. |
| Output | Table (human), JSON (machine), Prometheus metrics (optional `--serve`) | Metrics turn it from a script into a platform component. |
| Exit code | `0` ok, `1` warning, `2` critical | Lets it gate a CI pipeline. |

---

## 2. Scope

### v0.1 (must ship)
1. **TLS certs** — connect with SNI to `host:port`, report the **earliest expiry in the served chain** (leaf *and* intermediates), plus hostname mismatch.
2. **Domains** — expiry via **RDAP** (IANA bootstrap). Fallback: mark "unknown", don't crash.
   - ⚠️ Not sure every ccTLD supports RDAP properly (`.ro` may not). Test `otianotes.com` + one client `.ro` domain on day 1 and document what fails.
3. **Azure app registrations** — Microsoft Graph `GET /applications`, read `passwordCredentials[].endDateTime` and `keyCredentials[].endDateTime`. Permission: `Application.Read.All` (application, admin consent).
4. **AWS IAM access keys** — this is **age**, not expiry. Flag keys older than 90 days and keys **unused** for 90+ days (`GetAccessKeyLastUsed`). Inactive-but-present keys = finding too.
5. **Notifiers** — Slack incoming webhook + SMTP email.

### v0.2 (only if v0.1 shipped early)
- Azure Key Vault secret/cert `expires` attribute
- AWS ACM certs (`NotAfter`) — note ACM auto-renews DNS-validated certs, so flag only non-renewing ones
- Kubernetes TLS secrets (cert-manager blind spots)
- Route findings to owners (Azure app owners, AWS tags)

### Explicitly out of scope
Auto-rotation, a UI, a database, multi-tenant SaaS.

---

## 3. Design

```
config.yaml ──► Runner ──► []Checker ──► []Finding ──► Classifier ──► []Notifier
                                                         (severity)    (slack, email, stdout, metrics)
```

```go
type Finding struct {
    Kind      string    // tls | domain | azure-secret | iam-key
    Resource  string    // api.example.com:443, appId/keyId, user/AKIA…
    ExpiresAt time.Time // for iam-key: created + maxAge
    Detail    string
    Severity  Severity  // computed, not set by checkers
}

type Checker interface {
    Name() string
    Check(ctx context.Context) ([]Finding, error)
}
```

**Rules:**
- A checker failing (timeout, AccessDenied) is itself a **finding** with severity `error` — a silent watchdog is worse than none.
- Every network call has a timeout; checkers run concurrently with a bound (`errgroup` + limit).
- Never log secrets or key IDs in full — mask to last 4 chars.

### Least-privilege permissions (write these yourself first, then check)
**AWS** (role assumed via GitHub OIDC, trust policy restricted to your repo + branch):
`iam:ListUsers`, `iam:ListAccessKeys`, `iam:GetAccessKeyLastUsed`.
Alternative: `iam:GenerateCredentialReport` + `iam:GetCredentialReport` — one call instead of N. **Decide which and justify it** (interview question below).

**Azure:** app registration with federated credential for GitHub; Graph `Application.Read.All`. Nothing else.

---

## 4. Day-by-day

| Day | Deliverable | Done when |
|---|---|---|
| **Tue Dec 1** | Repo, Go module, config schema, `Finding`/`Checker` interfaces, TLS checker + unit tests (use `httptest` TLS server with a short-lived cert) | `watchdog check --config x.yaml` prints a table for 3 real hosts |
| **Wed Dec 2** | Domain checker (RDAP) + severity classifier + JSON output + exit codes | Real expiry dates for your domains; `.ro` behaviour documented |
| **Thu Dec 3** | Azure Graph checker + OIDC federation from GitHub Actions | Workflow lists real app secrets with **no client secret stored anywhere** |
| **Fri Dec 4** | AWS IAM checker + OIDC role + least-privilege policy | Workflow runs in AWS with only the 3 IAM actions; you tested that a 4th call is denied |
| **Sat Dec 5** | Slack + email notifiers, digest format, Dockerfile (distroless, non-root — reuse your pending Dockerfile-hardening answer) | Real Slack message received from scheduled GH Actions run |
| **Sun Dec 6** | Helm chart (CronJob), `--serve` Prometheus metrics (`watchdog_expiry_seconds{kind,resource}`), README + demo GIF (`vhs`) | `helm install` on a local cluster works |
| **Mon Dec 7** | Release v0.1.0 via GoReleaser (binaries + GHCR image), failure log, newsletter draft, onboard first user | Tag pushed, first user running it |

**Slip rule:** if behind by Fri evening, cut Helm + metrics to v0.2. Do not cut OIDC — it's the point.

---

## 5. First real user

Pick one, ask today (it takes days to get approval):
1. **RepsMate** — Azure app secrets + their TLS endpoints. Read-only Graph permission needs their admin consent.
2. **Startup client** — AWS IAM keys + domains.
3. **Fallback:** your own otianotes.com + PFA infra. Counts, but weaker as a story.

Ask for read-only access only, in writing.

---

## 6. Definition of done
- [ ] v0.1.0 release with binaries + container image
- [ ] README: problem, 30-second demo GIF, quickstart, required permissions (exact JSON policy), config reference
- [ ] Tests for classifier + TLS checker; CI green
- [ ] Runs on a schedule for one real user
- [ ] Zero static cloud credentials anywhere
- [ ] Failure log with ≥ 3 entries
- [ ] Newsletter issue drafted: *"The outage that's already scheduled"*

---

## 7. Failure log template
```
Date:
What broke:
How I noticed:
Root cause:
Fix:
Interview story? (Y/N) — one-line STAR version:
```

---

## 8. Questions I'll quiz you on after you ship
Answer each in under 90 seconds, conclusion first.
1. Why OIDC instead of an access key for the GitHub Actions job? What exactly does the trust policy's `sub` condition restrict, and what happens if you omit it?
2. Credential report vs per-user `ListAccessKeys` — which did you choose and why? (Hint: API calls, rate limits, freshness — the report can be up to 4 hours old.)
3. Why check intermediates and not only the leaf cert?
4. Your watchdog itself fails silently for a week. How would you know? (Dead-man's switch / heartbeat.)
5. ACM auto-renews — when does it *not*?
6. A key is 400 days old but used daily by production. Your alert fires. What's the rotation plan without downtime?
7. Azure equivalent of "AWS IAM access key"? Of IAM role + OIDC?
8. How would you scale this to 200 AWS accounts? (Organizations, cross-account role, StackSets.)

---

## 9. Risks
| Risk | Mitigation |
|---|---|
| Go learning curve eats the week | TLS checker on day 1 is pure stdlib — if it takes > 1 day, re-plan honestly |
| RDAP gaps | "unknown" is a valid result; document, don't hack around WHOIS parsing |
| Client approval delay | Ask today; build against your own accounts meanwhile |
| Gold-plating | v0.2 list exists so you stop adding to v0.1 |
