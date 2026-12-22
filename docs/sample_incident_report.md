# Security log review

Reviewed 165 requests. Found 5 item(s) worth attention.

| Severity | What happened | What to do |
|---|---|---|
| **HIGH** | Repeated failed logins to one account from one IP: 9 failed logins for 'asha' from 203.0.113.5 within 5 minutes | The account was locked automatically after 5 failures. Block 203.0.113.5 at the edge and tell 'asha' to check their account. |
| **HIGH** | One IP trying many different usernames: 198.51.100.23 tried 8 different usernames: admin, divya, kiran, meena, root, support, test, user1 | Usually a leaked password list from another site. Block the IP, and encourage users to use unique passwords. |
| **MEDIUM** | A signed-in user requesting many accounts that are not theirs: 'kiran' requested 11 accounts that were not theirs | Every request was refused, so no data leaked. A real customer would not do this: review and consider suspending the account. |
| **MEDIUM** | The AI assistant refused a tool call (possible prompt injection): The assistant refused tools ['send_money'] for 'meena' | Text in a transfer memo or message tried to give the assistant orders. Find who wrote it and remove it. |
| **LOW** | Transfer close to the per-transfer limit: 'arjun' sent 9,500.00 to account 1 | Within limits; confirm with the customer if it is unusual for them. |

Severity: HIGH = an attacker is actively trying to get in; MEDIUM = suspicious but blocked; LOW = for awareness.
