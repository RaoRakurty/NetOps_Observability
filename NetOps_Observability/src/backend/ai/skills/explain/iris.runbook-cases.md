---
topic: iris.runbook-cases
question: What are a runbook's test cases?
keywords: runbook test cases, cases.yaml, run cases, expect_chain, expect_never
---
CASES.yaml proves a method before Iris may run it. Each case is a question, the
evidence that exists (log, finding…), and what Iris must do: expect_chain (the
steps taken), expect_selected (which decision fired), expect_verdict (words the
answer states), expect_notes (what the operator must be told). expect_never and
expect_never_tools say what Iris must never do. At least one case must carry
expect_notes. Cases run against fixtures, never your network. The starter in
Add runbook passes as written.
