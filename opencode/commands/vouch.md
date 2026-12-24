---
description: Show vouch engagement status (coverage, findings, budgets, lessons)
agent: security-helper
subagent: true
---

Run the vouch status commands for this engagement: $ARGUMENTS

Use the workspace path from the arguments, or the current engagement folder if none was given.

1. `vouch status --workspace <engagement>`
2. `vouch coverage --workspace <engagement>`
3. `vouch finding list --workspace <engagement>`
4. `vouch todo list --workspace <engagement>`
5. `vouch lesson mode` and `vouch lesson stats`

Do not modify anything. Summarize:
- in-scope vs tested assets, coverage %, and the top untested assets
- findings by status with proof strength (flag any confirmed/fixed finding whose verify would fail)
- open/ready/blocked todos
- budget states (and whether any is in wrap_up/exceeded)
- lesson mode and counts
