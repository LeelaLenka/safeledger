"""Read SafeLedger's access log and audit trail, find suspicious patterns and write a
plain-language report for non-experts.

    python -m tools.log_analyzer --log demo/access.log --db demo/demo.db --out docs/sample_incident_report.md
"""
import argparse
import json
import sqlite3
from collections import Counter, defaultdict

RULES = {
    "brute_force": "Repeated failed logins to one account from one IP",
    "credential_stuffing": "One IP trying many different usernames",
    "idor_probing": "A signed-in user requesting many accounts that are not theirs",
    "rate_limited": "Requests blocked by the rate limiter",
    "assistant_blocked": "The AI assistant refused a tool call (possible prompt injection)",
    "large_transfer": "Transfer close to the per-transfer limit",
}


def load_log(path):
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def analyze(entries, db_path=None, window=300):
    findings = []
    logins = [e for e in entries if e["path"] == "/auth/login"]

    fails = defaultdict(list)
    for e in logins:
        if e["status"] == 401:
            fails[(e["ip"], e["user"])].append(e["ts"])
    for (ip, user), ts in fails.items():
        ts.sort()
        best = max(sum(1 for t in ts if start <= t <= start + window) for start in ts)
        if best >= 5:
            findings.append(("HIGH", "brute_force", f"{best} failed logins for '{user}' from {ip} within 5 minutes",
                             f"The account was locked automatically after 5 failures. Block {ip} at the edge and tell '{user}' to check their account."))

    by_ip = defaultdict(set)
    for e in logins:
        if e["status"] == 401 and e["user"]:
            by_ip[e["ip"]].add(e["user"])
    for ip, names in by_ip.items():
        if len(names) >= 5:
            findings.append(("HIGH", "credential_stuffing", f"{ip} tried {len(names)} different usernames: {', '.join(sorted(names))}",
                             "Usually a leaked password list from another site. Block the IP, and encourage users to use unique passwords."))

    miss = Counter(e["user"] for e in entries if e["path"].startswith("/accounts/") and e["status"] == 404 and e["user"])
    for user, n in miss.items():
        if n >= 5:
            findings.append(("MEDIUM", "idor_probing", f"'{user}' requested {n} accounts that were not theirs",
                             "Every request was refused, so no data leaked. A real customer would not do this: review and consider suspending the account."))

    limited = Counter(e["ip"] for e in entries if e["status"] == 429)
    for ip, n in limited.items():
        findings.append(("LOW", "rate_limited", f"{n} requests from {ip} were rate limited", "The limiter worked; no action unless it continues."))

    if db_path:
        conn = sqlite3.connect(db_path)
        conn.row_factory = sqlite3.Row
        for r in conn.execute("SELECT actor, detail FROM audit WHERE action = 'assistant_blocked'"):
            findings.append(("MEDIUM", "assistant_blocked", f"The assistant refused tools {json.loads(r['detail'])['denied']} for '{r['actor']}'",
                             "Text in a transfer memo or message tried to give the assistant orders. Find who wrote it and remove it."))
        for r in conn.execute("SELECT actor, detail FROM audit WHERE action = 'transfer'"):
            d = json.loads(r["detail"])
            if d["amount_cents"] >= 900000:
                findings.append(("LOW", "large_transfer", f"'{r['actor']}' sent {d['amount_cents'] / 100:,.2f} to account {d['to']}",
                                 "Within limits; confirm with the customer if it is unusual for them."))
    order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
    return sorted(findings, key=lambda f: order[f[0]])


def report(findings, n_entries):
    lines = ["# Security log review", "",
             f"Reviewed {n_entries} requests. Found {len(findings)} item(s) worth attention.", "",
             "| Severity | What happened | What to do |", "|---|---|---|"]
    for sev, rule, what, action in findings:
        lines.append(f"| **{sev}** | {RULES[rule]}: {what} | {action} |")
    lines += ["", "Severity: HIGH = an attacker is actively trying to get in; MEDIUM = suspicious but blocked; LOW = for awareness."]
    return "\n".join(lines) + "\n"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--log", required=True)
    ap.add_argument("--db")
    ap.add_argument("--out")
    a = ap.parse_args()
    entries = load_log(a.log)
    text = report(analyze(entries, a.db), len(entries))
    if a.out:
        open(a.out, "w", encoding="utf-8").write(text)
    print(text)


if __name__ == "__main__":
    main()
