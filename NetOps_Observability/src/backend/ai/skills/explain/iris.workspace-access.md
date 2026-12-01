---
topic: iris.workspace-access
question: What do the workspace access settings for Iris control?
keywords: workspace access, iris workspace access, daily tokens, lookups per question, ai tokens per day
---
The platform owner sets, per workspace: Assistant (Iris answers there), AI
investigations (Iris runs read-only lookups before answering), MCP (an outside
AI assistant may use those lookups with a scoped API key) and Active probes
(short tests to the workspace's own devices). Limits cap lookups per question
(0 to 8) and AI tokens per day; blank means the platform default. Edit opens
one dialog and nothing is written until Save. Investigations, MCP and probes
also need their platform switch under Features. Each workspace's answers use
only its own data.
