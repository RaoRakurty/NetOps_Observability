---
topic: iris.model-tiers
question: What are the default, quick and deep models in Iris?
keywords: model tiers, quick answers model, deep investigations model, default model, model names
---
Iris uses up to three models from one provider. The default model writes most
answers. The quick-answers model handles short look-ups, where speed matters.
The deep-investigations model runs multi-step investigations, where reasoning
matters. Picking a provider fills in its recommended models; change them only
under Advanced, and leave one blank to use the recommended model. Each is tested
on its own, because one model can time out while another answers. A model that
failed its test can still be saved after ticking "Save anyway" — Iris then
answers from your data whenever that model fails.
