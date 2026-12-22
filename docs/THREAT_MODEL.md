# SafeLedger threat model

SafeLedger is a small wallet API: customers sign in, check balances, send money to other
accounts with a short memo, and ask an AI assistant about their account. Support staff can
look up customers; admins can check the audit log.

## What we protect

| Asset | Why it matters | Property (CIA) |
|---|---|---|
| Account balances and transfers | Money; must not change without the owner's action | Integrity |
| Passwords and session tokens | Whoever has them is the user | Confidentiality |
| Phone numbers | Personal data; used for fraud and SIM-swap | Confidentiality |
| Audit log | Evidence of what happened; insiders may want to hide actions | Integrity |
| Service uptime | Customers must be able to pay | Availability |

## Data flow and trust boundaries

```mermaid
flowchart LR
  C[Customer / attacker<br/>untrusted] -- HTTPS JSON + Bearer token --> API
  subgraph Server [trust boundary: server]
    API[Flask API<br/>auth, authz, validation] --> DB[(SQLite<br/>bcrypt hashes,<br/>AES-GCM phones,<br/>hash-chained audit)]
    API --> GW[Tool gateway] --> DB
    API --> LLM[LLM<br/>treated as untrusted]
    LLM -- tool requests --> GW
  end
  M[Memo written by<br/>another customer] -.->|untrusted text| LLM
```

Three things cross a trust boundary and are never trusted: the client's request, text written
by other customers (memos), and the LLM's output, including the tool calls it asks for.

## Threats (STRIDE) and what stops them

| # | STRIDE | Threat | Likelihood / impact | Defence | Test |
|---|---|---|---|---|---|
| T1 | Spoofing | Password guessing or credential stuffing | High / High | bcrypt (cost 12), 12+ char passwords, lockout after 5 failures, per-IP login rate limit, same error for unknown users | `test_a07_*` |
| T2 | Spoofing | Forged or tampered token (`alg: none`, wrong key, edited role) | Medium / High | Algorithm pinned to HS256, `exp`/`jti` required, role read from DB, logout revokes `jti` | `test_a02_tokens_*`, `test_a01_role_*`, `test_a07_logout_*` |
| T3 | Tampering | Reading or moving money from another account by changing an id (IDOR) | High / High | Ownership check on every account query, 404 instead of 403 | `test_a01_*` |
| T4 | Tampering | Negative, fractional or huge amounts; double spending with parallel requests | Medium / High | Strict integer types, limits, `BEGIN IMMEDIATE` transaction, DB `CHECK (balance >= 0)` | `test_a04_*` |
| T5 | Tampering | SQL injection | Medium / High | Parameterised queries only | `test_a03_sql_*` |
| T6 | Repudiation | An insider edits the audit log to hide a transfer | Low / High | SHA-256 hash chain; admin can verify | `test_a08_*` |
| T7 | Info disclosure | Database copy leaks phone numbers | Medium / Medium | AES-256-GCM with the user id as associated data; support sees masked numbers only | `test_a02_*`, `test_a01_least_privilege_*` |
| T8 | Info disclosure | Errors or logs expose secrets | Medium / Medium | Generic errors, no stack traces, logs never hold passwords or tokens | `test_a05_*`, `test_a09_*` |
| T9 | Info disclosure / EoP | Prompt injection makes the assistant read other customers' data, leak its prompt or send money | High / High | Read-only tool allowlist, tools bound to the caller's account in code, no secrets in the prompt, memos marked as untrusted, output filter | `test_assistant.py`, `tools/injection_eval.py` |
| T10 | Denial of service | Flooding the API or huge request bodies | Medium / Medium | Per-IP rate limits, 16 KB body limit | `test_a07_login_rate_limit`, `test_a05_rejects_*` |
| T11 | Elevation of privilege | Registering with `"role": "admin"` | Medium / High | Only whitelisted fields are read | `test_a04_mass_assignment_*` |

## Known gaps (what I would do next)

- **No HTTPS in the app itself.** It must run behind a TLS proxy; tokens would be exposed otherwise.
- **The rate limiter lives in memory**, so it resets on restart and does not work across several servers. Use Redis in production.
- **No multi-factor login.** A stolen password is still enough. Add TOTP for money transfers.
- **One shared JWT secret and one encryption key from environment variables.** Production should use a key manager with rotation.
- **The output filter uses patterns.** It can miss data in unusual formats, so it is a last line of defence, not the main one.
- **The injection detector misses some attacks** (1 of 10 in the evaluation), which is why nothing depends on it.
