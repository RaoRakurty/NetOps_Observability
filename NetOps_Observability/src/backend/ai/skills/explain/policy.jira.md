---
topic: policy.jira
question: How does Jira delivery work?
keywords: jira policy, issue per root cause, transitioned to done, opt in, close comment
---
One deduplicated Jira issue per root cause, updated in place — never one issue
per raw alert. When the root cause has stayed closed for 15 minutes, Correlix
adds one comment saying the case is no longer observed and recovery was not
verified, with a link to the evidence; it
never moves the issue to Done, so a person closes it with a resolution. Jira
policies are strictly opt-in: with no Jira policy enabled, no issue is ever
created. Connect the Jira site, project and API token under Administration →
Incident response → Integrations first.
