---
topic: iris.model-connection
question: What is the model connection on Iris AI models?
keywords: model connection, connect a model, platform model, this workspace's model, iris api key
---
The AI provider Iris calls and its API key: Google (Gemini), Anthropic (Claude)
or OpenAI (GPT). Connect opens four steps — Provider, Key, Test, Save. The test
calls all three models (default, quick answers, deep investigations) and shows
each result. The key is encrypted at rest and never shown again; leaving it
blank keeps the saved one. The platform model serves every workspace; a
workspace can add its own key under "This workspace's model", which wins for
that workspace. A saved key is used only while the Iris AI add-on is licensed
and the switch is on. Free-tier Gemini keys may let Google use what is sent;
use a billed key for production data.
