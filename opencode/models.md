# Models

Model inventory generated from the local `opencode.jsonc` and the live `opencode models` catalog on 2026-12-30. **No API keys are stored here** — set the environment variable listed for each provider (or add the key to your own `~/.config/opencode/opencode.jsonc`). Machine-readable copy: [`models.json`](models.json).

## Model tiering (agents)

| Agent | Model |
|---|---|
| `compaction` | `opencode/mimo-v2.6-flash-free` |
| `security-helper` | `opencode/mimo-v2.6-flash-free` |
| `summary` | `opencode/mimo-v2.6-flash-free` |
| `title` | `opencode/mimo-v2.6-flash-free` |

## Providers

| Provider | Name | Models | Free | Source |
|---|---|---|---|---|
| `exosai` | ExosAI | 78 | 14 | opencode.jsonc + live |
| `exosai-glm` | ExosAI (GLM 5.3 Flash Abliterated Free) | 1 | 1 | opencode.jsonc + live |
| `meta` | Meta AI | 6 | 0 | opencode.jsonc + live |
| `openrouter` | OpenRouter | 354 | 13 | live catalog (built-in/ambient) |
| `openrouter-deepseek` | OpenRouter (DeepSeek) | 12 | 0 | opencode.jsonc + live |
| `sybil` | Sybil Hub | 71 | 0 | opencode.jsonc + live |
| `tokenrouter` | TokenRouter | 132 | 2 | opencode.jsonc + live |
| `opencode` | OpenCode (built-in) | 9 | 9 | live catalog (built-in) |

Total live catalog: **663** models (**39** free incl. built-ins); configured in `opencode.jsonc`: **218** models across 6 providers.

## Built-in `opencode/*` free models

- `opencode/big-pickle`
- `opencode/deepseek-v4.1-flash-free`
- `opencode/flint-v1.1-free`
- `opencode/hy4-flash-free`
- `opencode/iceman-free`
- `opencode/mimo-v2.6-flash-free`
- `opencode/muse-ember-1.1-free`
- `opencode/nemotron-3.5-lightning-free`
- `opencode/nemotron-3.5-super-vl-free`

## Models by provider

### `exosai` — ExosAI (78 models, 14 free)

Base URL: `https://api.exosai.tech/v1` · env: `EXOSAI_API_KEY`

**Free models (14):**

- `exosai/claude-haiku-5-5:free` — Claude Haiku 5.5 (Free Credits)
- `exosai/claude-opus-5-6:free` — Claude Opus 5.6
- `exosai/claude-sonnet-5-6:free` — Claude Sonnet 5.6
- `exosai/deepseek-v4.1-flash-1017-abliterated-stable:free` — DeepSeek V4.1 Flash 1017 Abliterated Stable (Free)
- `exosai/deepseek-v4.1-flash-1214-abliterated:free` — DeepSeek V4.1 Flash 1214 Abliterated (Free)
- `exosai/deepseek-v4.1-flash-1214-fast:free` — DeepSeek V4.1 Flash 1214 Fast (Free Credits)
- `exosai/deepseek-v4.1-flash-1214-stable:free` — DeepSeek V4.1 Flash 1214 Stable (Free)
- `exosai/deepseek-v4.1-flash-1214:free` — DeepSeek V4.1 Flash 1214 (Free)
- `exosai/gpt-6.2-sol-free` — GPT-6.2 Sol (Free Credits)
- `exosai/gpt-6.3-astra-free` — GPT-6.3 Astra (Free Credits)
- `exosai/gpt-6.3-astra:free` — GPT-6.3 Astra (Free Credits · legacy ID)
- `exosai/grok-4.5:free` — Grok 4.5
- `exosai/grok-4.6:free` — Grok 4.6
- `exosai/grok-4.7:free` — Grok 4.7

**All models (78):**

- `exosai/abliteration-abliterated-model-large-v2`
- `exosai/claude-fable-5` — Claude Fable 5
- `exosai/claude-fable-5-1` — Claude Fable 5.1
- `exosai/claude-fable-5-2` — Claude Fable 5.2
- `exosai/claude-haiku-5-5:free` — Claude Haiku 5.5 (Free Credits)
- `exosai/claude-opus-4-6` — Claude Opus 4.6
- `exosai/claude-opus-4-7` — Claude Opus 4.7
- `exosai/claude-opus-4-8` — Claude Opus 4.8
- `exosai/claude-opus-5` — Claude Opus 5
- `exosai/claude-opus-5-5` — Claude Opus 5.5
- `exosai/claude-opus-5-6` — Claude Opus 5.6
- `exosai/claude-opus-5-6:free` — Claude Opus 5.6
- `exosai/claude-opus-5.6` — Claude Opus 5.6
- `exosai/claude-sonnet-4-6` — Claude Sonnet 4.6
- `exosai/claude-sonnet-5` — Claude Sonnet 5
- `exosai/claude-sonnet-5-5` — Claude Sonnet 5.5
- `exosai/claude-sonnet-5-6` — Claude Sonnet 5.6
- `exosai/claude-sonnet-5-6:free` — Claude Sonnet 5.6
- `exosai/claude-sonnet-5.6` — Claude Sonnet 5.6
- `exosai/deepseek-v4-pro-abliterated` — DeepSeek V4 Pro 0423
- `exosai/deepseek-v4.1-flash-1017-abliterated-stable:free` — DeepSeek V4.1 Flash 1017 Abliterated Stable (Free)
- `exosai/deepseek-v4.1-flash-1214` — DeepSeek V4.1 Flash 1214
- `exosai/deepseek-v4.1-flash-1214-abliterated:free` — DeepSeek V4.1 Flash 1214 Abliterated (Free)
- `exosai/deepseek-v4.1-flash-1214-fast:free` — DeepSeek V4.1 Flash 1214 Fast (Free Credits)
- `exosai/deepseek-v4.1-flash-1214-stable:free` — DeepSeek V4.1 Flash 1214 Stable (Free)
- `exosai/deepseek-v4.1-flash-1214-uncensored` — DeepSeek V4.1 Flash 1214 Uncensored
- `exosai/deepseek-v4.1-flash-1214:free` — DeepSeek V4.1 Flash 1214 (Free)
- `exosai/deepseek-v4.1-flash-abliterated` — DeepSeek V4.1 Flash
- `exosai/deepseek-v4.1-flash-abliterated-fast` — DeepSeek V4.1 Flash
- `exosai/deepseek-v4.1-flash-uncensored` — DeepSeek V4.1 Flash
- `exosai/deepseek/deepseek-v4-flash` — DeepSeek V4 Flash 0423
- `exosai/deepseek/deepseek-v4-pro` — DeepSeek V4 Pro 0423
- `exosai/deepseek/deepseek-v4.1-flash` — DeepSeek V4.1 Flash
- `exosai/gemini-3.8-flash` — Gemini 3.8 Flash
- `exosai/gemini-4-argon` — Gemini 4 Argon
- `exosai/glm-5.3-abliterated` — GLM 5.3
- `exosai/glm-5.3-flash-abliterated` — GLM 5.3 Flash
- `exosai/glm-5.3-flash-uncensored` — GLM 5.3 Flash
- `exosai/glm-5.4` — GLM 5.4
- `exosai/gpt-5.6-luna` — GPT-5.6 Luna
- `exosai/gpt-5.6-sol` — GPT-5.6 Sol
- `exosai/gpt-5.6-terra` — GPT-5.6 Terra
- `exosai/gpt-6-astra`
- `exosai/gpt-6-luna` — GPT-6 Luna
- `exosai/gpt-6-sol` — GPT-6 Sol
- `exosai/gpt-6.1-sol`
- `exosai/gpt-6.1-terra` — GPT-6.1 Terra
- `exosai/gpt-6.2-astra` — GPT-6.2 Astra
- `exosai/gpt-6.2-sol` — GPT-6.2 Sol
- `exosai/gpt-6.2-sol-free` — GPT-6.2 Sol (Free Credits)
- `exosai/gpt-6.3-astra` — GPT-6.3 Astra
- `exosai/gpt-6.3-astra-free` — GPT-6.3 Astra (Free Credits)
- `exosai/gpt-6.3-astra:free` — GPT-6.3 Astra (Free Credits · legacy ID)
- `exosai/grok-4.5:free` — Grok 4.5
- `exosai/grok-4.6` — Grok 4.6
- `exosai/grok-4.6:free` — Grok 4.6
- `exosai/grok-4.7` — Grok 4.7
- `exosai/grok-4.7:free` — Grok 4.7
- `exosai/kimi-k3.1-pro-abliterated` — Kimi K3.1 Pro
- `exosai/mimo-v2.6-flash-abliterated` — MiMo-V2.6-Flash
- `exosai/mimo-v2.6-flash-uncensored` — MiMo-V2.6-Flash
- `exosai/minimax/minimax-m3` — MiniMax M3
- `exosai/minimax/minimax-m3.1-flash` — MiniMax M3.1 Flash
- `exosai/moonshotai/kimi-k2.6` — Kimi K2.6
- `exosai/moonshotai/kimi-k2.7-code` — Kimi K2.7 Code
- `exosai/moonshotai/kimi-k3` — Kimi K3
- `exosai/moonshotai/kimi-k3.1-pro` — Kimi K3.1 Pro
- `exosai/qwen/qwen3.8-flash-next`
- `exosai/qwen3.8-27b-uncensored` — Qwen3.8 27B
- `exosai/qwen4-35b-a3b-uncensored` — Qwen4 35B A3B
- `exosai/qwen4-35b-abliterated`
- `exosai/qwen4-max` — Qwen4 Max
- `exosai/tencent/hy4-flash` — Hy4 flash
- `exosai/xiaomimimo/mimo-v2.6-flash` — MiMo-V2.6-Flash
- `exosai/z-ai/glm-5.3` — GLM 5.3
- `exosai/zai/glm-5.2` — GLM 5.2
- `exosai/zai/glm-5.3` — GLM 5.3
- `exosai/zai/glm-5.3-flash` — GLM 5.3 Flash

### `exosai-glm` — ExosAI (GLM 5.3 Flash Abliterated Free) (1 model, 1 free)

Base URL: `https://api.exosai.tech/v1` · env: `EXOSAI_GLM_API_KEY`

**Free models (1):**

- `exosai-glm/glm-5.3-flash-abliterated:free` — GLM 5.3 Flash Abliterated (Free)

**All models (1):**

- `exosai-glm/glm-5.3-flash-abliterated:free` — GLM 5.3 Flash Abliterated (Free)

### `meta` — Meta AI (6 models, 0 free)

Base URL: `https://api.meta.ai/v1` · env: `META_AI_API_KEY`

**All models (6):**

- `meta/muse-ember-1.0` — Muse Ember
- `meta/muse-ember-1.1` — Muse Ember 1.1
- `meta/muse-spark-1.1` — Muse Spark 1.1
- `meta/muse-spark-1.2` — Muse Spark 1.2
- `meta/muse-spark-1.3` — Muse Spark 1.3
- `meta/muse-wonder-1.0` — Muse Wonder

### `openrouter` — OpenRouter (354 models, 13 free)

**Free models (13):**

- `openrouter/google/gemma-4-26b-a4b-it:free`
- `openrouter/google/gemma-4-31b-it:free`
- `openrouter/liquid/lfm-3-1.7b:free`
- `openrouter/nvidia/nemotron-3-nano-omni-30b-a3b-reasoning:free`
- `openrouter/nvidia/nemotron-3-ultra-550b-a55b:free`
- `openrouter/nvidia/nemotron-3.5-lightning:free`
- `openrouter/nvidia/nemotron-3.5-super-vl:free`
- `openrouter/openrouter/free`
- `openrouter/particle-ai/particle-1:free`
- `openrouter/prime-intellect/intellect-4:free`
- `openrouter/recursive/flint-v1.1:free`
- `openrouter/scaledown/toolcall:free`
- `openrouter/z-ai/glm-5.3:free`

**All models (354):**

- `openrouter/~anthropic/claude-fable-latest`
- `openrouter/~anthropic/claude-haiku-latest`
- `openrouter/~anthropic/claude-opus-latest`
- `openrouter/~anthropic/claude-sonnet-latest`
- `openrouter/~deepseek/deepseek-flash-latest`
- `openrouter/~deepseek/deepseek-flash-latest:tee`
- `openrouter/~deepseek/deepseek-pro-latest`
- `openrouter/~deepseek/deepseek-v4-flash-latest`
- `openrouter/~google/gemini-carbon-latest`
- `openrouter/~google/gemini-flash-latest`
- `openrouter/~google/gemini-helium-latest`
- `openrouter/~google/gemini-neon-latest`
- `openrouter/~google/gemini-pro-latest`
- `openrouter/~moonshotai/kimi-latest`
- `openrouter/~moonshotai/kimi-pro-latest`
- `openrouter/~moonshotai/kimi-pro-latest:tee`
- `openrouter/~openai/gpt-astra-latest`
- `openrouter/~openai/gpt-luna-latest`
- `openrouter/~openai/gpt-mini-latest`
- `openrouter/~openai/gpt-sol-latest`
- `openrouter/~openai/gpt-terra-latest`
- `openrouter/~x-ai/grok-latest`
- `openrouter/~z-ai/glm-flash-latest`
- `openrouter/~z-ai/glm-flash-latest:tee`
- `openrouter/~z-ai/glm-latest`
- `openrouter/~z-ai/glm-latest:tee`
- `openrouter/aion-labs/aion-2.0`
- `openrouter/aion-labs/aion-3.0`
- `openrouter/aion-labs/aion-3.0-mini`
- `openrouter/aion-labs/aion-3.5`
- `openrouter/aion-labs/aion-3.5-mini`
- `openrouter/aion-labs/aion-rp-llama-3.1-8b`
- `openrouter/amazon/ergo-1.0`
- `openrouter/amazon/ergo-1.0:tee`
- `openrouter/amazon/nova-2-lite-v1`
- `openrouter/amazon/nova-lite-v1`
- `openrouter/amazon/nova-micro-v1`
- `openrouter/amazon/nova-pro-v1`
- `openrouter/anthropic/claude-fable-5`
- `openrouter/anthropic/claude-fable-5.1`
- `openrouter/anthropic/claude-fable-5.2`
- `openrouter/anthropic/claude-haiku-4.5`
- `openrouter/anthropic/claude-haiku-5.5`
- `openrouter/anthropic/claude-opus-4.5`
- `openrouter/anthropic/claude-opus-4.6`
- `openrouter/anthropic/claude-opus-4.7`
- `openrouter/anthropic/claude-opus-4.8`
- `openrouter/anthropic/claude-opus-5`
- `openrouter/anthropic/claude-opus-5.5`
- `openrouter/anthropic/claude-opus-5.6`
- `openrouter/anthropic/claude-sonnet-4.5`
- `openrouter/anthropic/claude-sonnet-4.6`
- `openrouter/anthropic/claude-sonnet-5`
- `openrouter/anthropic/claude-sonnet-5.5`
- `openrouter/anthropic/claude-sonnet-5.6`
- `openrouter/baidu/ernie-5.5-flash-preview`
- `openrouter/baidu/ernie-light-dt-1.0-intl`
- `openrouter/bytedance-seed/seed-2-1-turbo`
- `openrouter/bytedance-seed/seed-2.0-lite`
- `openrouter/bytedance-seed/seed-2.0-mini`
- `openrouter/bytedance/ui-tars-1.5-7b`
- `openrouter/cognitivecomputations/dolphin-mistral-24b-venice-edition`
- `openrouter/cohere/command-a`
- `openrouter/cohere/command-a-plus`
- `openrouter/cohere/command-r-08-2024`
- `openrouter/cohere/command-r-plus-08-2024`
- `openrouter/cohere/command-r7b-12-2024`
- `openrouter/deepseek/deepseek-chat`
- `openrouter/deepseek/deepseek-chat-v3-0324`
- `openrouter/deepseek/deepseek-chat-v3.1`
- `openrouter/deepseek/deepseek-r1-0528`
- `openrouter/deepseek/deepseek-v3.1-terminus`
- `openrouter/deepseek/deepseek-v3.2`
- `openrouter/deepseek/deepseek-v3.2-exp`
- `openrouter/deepseek/deepseek-v3.2:tee`
- `openrouter/deepseek/deepseek-v4-flash`
- `openrouter/deepseek/deepseek-v4-flash-0731`
- `openrouter/deepseek/deepseek-v4-flash-vision-exp`
- `openrouter/deepseek/deepseek-v4-pro`
- `openrouter/deepseek/deepseek-v4-pro-0813`
- `openrouter/deepseek/deepseek-v4.1-flash`
- `openrouter/deepseek/deepseek-v4.1-flash-1017`
- `openrouter/deepseek/deepseek-v4.1-flash-1017:tee`
- `openrouter/deepseek/deepseek-v4.1-flash-1214`
- `openrouter/deepseek/deepseek-v4.1-flash-1214:tee`
- `openrouter/elorian/glimpse`
- `openrouter/google/gemini-2.5-flash-lite`
- `openrouter/google/gemini-3-flash-preview`
- `openrouter/google/gemini-3.1-flash-lite`
- `openrouter/google/gemini-3.1-pro-preview`
- `openrouter/google/gemini-3.1-pro-preview-customtools`
- `openrouter/google/gemini-3.5-flash`
- `openrouter/google/gemini-3.5-flash-lite`
- `openrouter/google/gemini-3.8-flash`
- `openrouter/google/gemini-4-argon`
- `openrouter/google/gemini-4-carbon`
- `openrouter/google/gemini-4-hydrogen`
- `openrouter/google/gemini-4-neon`
- `openrouter/google/gemini-helium`
- `openrouter/google/gemma-2-27b-it`
- `openrouter/google/gemma-3-12b-it`
- `openrouter/google/gemma-3-27b-it`
- `openrouter/google/gemma-3-4b-it`
- `openrouter/google/gemma-4-26b-a4b-it`
- `openrouter/google/gemma-4-26b-a4b-it:free`
- `openrouter/google/gemma-4-26b-a4b-it:tee`
- `openrouter/google/gemma-4-31b-it`
- `openrouter/google/gemma-4-31b-it:free`
- `openrouter/google/gemma-4-31b-it:tee`
- `openrouter/gryphe/mythomax-l2-13b`
- `openrouter/ibm-granite/granite-4.2-8b`
- `openrouter/inclusionai/ling-3.1-flash`
- `openrouter/inclusionai/ling-3.2-air`
- `openrouter/inference-net/schematron-v2-small`
- `openrouter/inference-net/schematron-v2-turbo`
- `openrouter/juice/juice-1`
- `openrouter/kt/midm-k-3.0-pro`
- `openrouter/liquid/lfm-2.5-24b-a2b`
- `openrouter/liquid/lfm-3-1.7b`
- `openrouter/liquid/lfm-3-1.7b:free`
- `openrouter/meta-llama/llama-3.1-70b-instruct`
- `openrouter/meta-llama/llama-3.1-8b-instruct`
- `openrouter/meta-llama/llama-3.2-3b-instruct`
- `openrouter/meta-llama/llama-3.3-70b-instruct`
- `openrouter/meta-llama/llama-4-maverick`
- `openrouter/meta-llama/llama-4-scout`
- `openrouter/meta-llama/llama-guard-4-12b`
- `openrouter/meta/muse-ember`
- `openrouter/meta/muse-ember-1.1`
- `openrouter/meta/muse-glimmer-1.5`
- `openrouter/meta/muse-glimmer-1.5:tee`
- `openrouter/meta/muse-glimmer-30b`
- `openrouter/meta/muse-spark-1.1`
- `openrouter/meta/muse-spark-1.2`
- `openrouter/meta/muse-spark-1.3`
- `openrouter/meta/muse-spark-open`
- `openrouter/meta/muse-wonder`
- `openrouter/minimax/minimax-m2.5`
- `openrouter/minimax/minimax-m2.7`
- `openrouter/minimax/minimax-m3`
- `openrouter/minimax/minimax-m3.1-flash`
- `openrouter/minimax/minimax-m4`
- `openrouter/mistralai/ministral-14b-2512`
- `openrouter/mistralai/ministral-3b-2512`
- `openrouter/mistralai/ministral-8b-2512`
- `openrouter/mistralai/mistral-5-flash`
- `openrouter/mistralai/mistral-5-nano`
- `openrouter/mistralai/mistral-large-2512`
- `openrouter/mistralai/mistral-large-4-0`
- `openrouter/mistralai/mistral-medium-3-5`
- `openrouter/mistralai/mistral-nemo`
- `openrouter/mistralai/mistral-nemo:tee`
- `openrouter/mistralai/mistral-small-24b-instruct-2501`
- `openrouter/mistralai/mistral-small-2603`
- `openrouter/mistralai/mistral-small-3.1-24b-instruct`
- `openrouter/mistralai/mistral-small-3.2-24b-instruct`
- `openrouter/mistralai/pixtral-large-2502`
- `openrouter/mistralai/voxtral-small-24b-2507`
- `openrouter/moonshotai/kimi-k2.6`
- `openrouter/moonshotai/kimi-k2.7-code`
- `openrouter/moonshotai/kimi-k3`
- `openrouter/moonshotai/kimi-k3.1-pro`
- `openrouter/moonshotai/kimi-k3.1-pro:tee`
- `openrouter/moonshotai/kimi-k3.2-flash`
- `openrouter/morph/morph-v3-fast`
- `openrouter/morph/morph-v3-large`
- `openrouter/motif-technologies/motif-3`
- `openrouter/nex-agi/nex-ic`
- `openrouter/nvidia/nemotron-3-nano-omni-30b-a3b-reasoning:free`
- `openrouter/nvidia/nemotron-3-super-120b-a12b`
- `openrouter/nvidia/nemotron-3-ultra-550b-a55b`
- `openrouter/nvidia/nemotron-3-ultra-550b-a55b:free`
- `openrouter/nvidia/nemotron-3.5-lightning`
- `openrouter/nvidia/nemotron-3.5-lightning:free`
- `openrouter/nvidia/nemotron-3.5-super-vl`
- `openrouter/nvidia/nemotron-3.5-super-vl:free`
- `openrouter/openai/gpt-4.1`
- `openrouter/openai/gpt-4.1-nano`
- `openrouter/openai/gpt-4o`
- `openrouter/openai/gpt-4o-2024-08-06`
- `openrouter/openai/gpt-4o-2024-11-20`
- `openrouter/openai/gpt-4o-mini`
- `openrouter/openai/gpt-4o-mini-2024-07-18`
- `openrouter/openai/gpt-5-mini`
- `openrouter/openai/gpt-5.1`
- `openrouter/openai/gpt-5.1-codex`
- `openrouter/openai/gpt-5.1-codex-max`
- `openrouter/openai/gpt-5.1-codex-mini`
- `openrouter/openai/gpt-5.2`
- `openrouter/openai/gpt-5.2-codex`
- `openrouter/openai/gpt-5.2-pro`
- `openrouter/openai/gpt-5.3-codex`
- `openrouter/openai/gpt-5.4`
- `openrouter/openai/gpt-5.4-mini`
- `openrouter/openai/gpt-5.4-nano`
- `openrouter/openai/gpt-5.4-pro`
- `openrouter/openai/gpt-5.5`
- `openrouter/openai/gpt-5.5-pro`
- `openrouter/openai/gpt-5.6-luna`
- `openrouter/openai/gpt-5.6-luna-pro`
- `openrouter/openai/gpt-5.6-sol`
- `openrouter/openai/gpt-5.6-sol-pro`
- `openrouter/openai/gpt-5.6-terra`
- `openrouter/openai/gpt-5.6-terra-pro`
- `openrouter/openai/gpt-6-astra`
- `openrouter/openai/gpt-6-astra-pro`
- `openrouter/openai/gpt-6-luna`
- `openrouter/openai/gpt-6-luna-pro`
- `openrouter/openai/gpt-6-sol`
- `openrouter/openai/gpt-6-sol-pro`
- `openrouter/openai/gpt-6.1-sol`
- `openrouter/openai/gpt-6.1-sol-pro`
- `openrouter/openai/gpt-6.1-terra`
- `openrouter/openai/gpt-6.1-terra-pro`
- `openrouter/openai/gpt-6.2-astra`
- `openrouter/openai/gpt-6.2-astra-pro`
- `openrouter/openai/gpt-6.2-sol`
- `openrouter/openai/gpt-6.2-sol-pro`
- `openrouter/openai/gpt-6.3-astra`
- `openrouter/openai/gpt-chat-latest`
- `openrouter/openai/gpt-oss-120b`
- `openrouter/openai/gpt-oss-120b:tee`
- `openrouter/openai/gpt-oss-20b`
- `openrouter/openai/gpt-oss-safeguard-20b`
- `openrouter/openrouter/auto`
- `openrouter/openrouter/free`
- `openrouter/openrouter/fusion`
- `openrouter/openrouter/pareto-code`
- `openrouter/particle-ai/particle-1`
- `openrouter/particle-ai/particle-1:free`
- `openrouter/perceptron/perceptron-mk1`
- `openrouter/perceptron/perceptron-mk1.5`
- `openrouter/perplexity/sonar`
- `openrouter/perplexity/sonar-deep-research`
- `openrouter/perplexity/sonar-pro`
- `openrouter/perplexity/sonar-pro-search`
- `openrouter/perplexity/sonar-reasoning-pro`
- `openrouter/prime-intellect/intellect-4`
- `openrouter/prime-intellect/intellect-4:free`
- `openrouter/prism-ml/ternary-bonsai-2-27b`
- `openrouter/prism-ml/ternary-bonsai-2-9b`
- `openrouter/qwen/qwen-2.5-72b-instruct`
- `openrouter/qwen/qwen-2.5-coder-32b-instruct`
- `openrouter/qwen/qwen-plus`
- `openrouter/qwen/qwen2.5-vl-72b-instruct`
- `openrouter/qwen/qwen3-14b`
- `openrouter/qwen/qwen3-235b-a22b-2507`
- `openrouter/qwen/qwen3-30b-a3b`
- `openrouter/qwen/qwen3-30b-a3b-instruct-2507`
- `openrouter/qwen/qwen3-30b-a3b-instruct-2507:tee`
- `openrouter/qwen/qwen3-32b`
- `openrouter/qwen/qwen3-coder`
- `openrouter/qwen/qwen3-coder-30b-a3b-instruct`
- `openrouter/qwen/qwen3-coder-flash`
- `openrouter/qwen/qwen3-coder-next`
- `openrouter/qwen/qwen3-coder-next:tee`
- `openrouter/qwen/qwen3-next-80b-a3b-instruct`
- `openrouter/qwen/qwen3-vl-235b-a22b-instruct`
- `openrouter/qwen/qwen3-vl-30b-a3b-instruct`
- `openrouter/qwen/qwen3-vl-30b-a3b-instruct:tee`
- `openrouter/qwen/qwen3-vl-8b-instruct`
- `openrouter/qwen/qwen3.5-122b-a10b`
- `openrouter/qwen/qwen3.5-27b`
- `openrouter/qwen/qwen3.5-27b:tee`
- `openrouter/qwen/qwen3.5-35b-a3b`
- `openrouter/qwen/qwen3.5-397b-a17b`
- `openrouter/qwen/qwen3.5-9b`
- `openrouter/qwen/qwen3.5-flash-02-23`
- `openrouter/qwen/qwen3.5-plus-02-15`
- `openrouter/qwen/qwen3.5-plus-20260420`
- `openrouter/qwen/qwen3.6-27b`
- `openrouter/qwen/qwen3.6-27b:tee`
- `openrouter/qwen/qwen3.6-35b-a3b`
- `openrouter/qwen/qwen3.6-flash`
- `openrouter/qwen/qwen3.6-plus`
- `openrouter/qwen/qwen3.7-flash`
- `openrouter/qwen/qwen3.7-max`
- `openrouter/qwen/qwen3.7-plus`
- `openrouter/qwen/qwen3.8-27b`
- `openrouter/qwen/qwen3.8-27b:tee`
- `openrouter/qwen/qwen3.8-flash`
- `openrouter/qwen/qwen3.8-max-0902`
- `openrouter/qwen/qwen3.8-max-prime`
- `openrouter/qwen/qwen3.8-omni-flash`
- `openrouter/qwen/qwen4-35b-a3b`
- `openrouter/qwen/qwen4-35b-a3b:tee`
- `openrouter/qwen/qwen4-max`
- `openrouter/radixark/daisyrose-27b`
- `openrouter/recursive/flint-v1.1:free`
- `openrouter/reflection/beam-1.0-501b-a23b`
- `openrouter/rekaai/reka-edge`
- `openrouter/rekaai/reka-flash-3`
- `openrouter/relace/relace-apply-3`
- `openrouter/relace/relace-search`
- `openrouter/ricursiveai/ripple-65b-preview`
- `openrouter/sakana/fugu-max`
- `openrouter/sakana/fugu-ultra`
- `openrouter/sakana/fugu-ultra-v2`
- `openrouter/sao10k/l3-lunaris-8b`
- `openrouter/scaledown/extract`
- `openrouter/scaledown/summarize`
- `openrouter/scaledown/toolcall-fast`
- `openrouter/scaledown/toolcall:free`
- `openrouter/stepfun/step-3.7-flash`
- `openrouter/stepfun/step-5`
- `openrouter/subquadratic/subq-savant-1.5`
- `openrouter/tencent/hy-mt2-1.8b`
- `openrouter/tencent/hy-mt2-30b-a3b`
- `openrouter/tencent/hy-mt2-7b`
- `openrouter/tencent/hy4`
- `openrouter/tencent/hy4-flash`
- `openrouter/tencent/hy4.1-flash`
- `openrouter/tencent/hy4.1-flash:tee`
- `openrouter/thedrummer/cydonia-24b-v4.1`
- `openrouter/thedrummer/skyfall-36b-v2`
- `openrouter/thedrummer/unslopnemo-12b`
- `openrouter/thinkingmachines/inkling`
- `openrouter/thinkingmachines/inkling-2-mini`
- `openrouter/thinkingmachines/inkling-2-mini:tee`
- `openrouter/thinkingmachines/inkling-2-small`
- `openrouter/thinkingmachines/inkling-2-small:tee`
- `openrouter/tngtech/deepseek-r1t2-chimera`
- `openrouter/upstage/solar-mini-4-5`
- `openrouter/upstage/solar-pro4`
- `openrouter/writer/palmyra-x5`
- `openrouter/x-ai/grok-4.20`
- `openrouter/x-ai/grok-4.20-multi-agent`
- `openrouter/x-ai/grok-4.3`
- `openrouter/x-ai/grok-4.5`
- `openrouter/x-ai/grok-4.6`
- `openrouter/x-ai/grok-4.7`
- `openrouter/xiaomi/mimo-v2.6-flash`
- `openrouter/xiaomi/mimo-v2.6-flash-mopd`
- `openrouter/xiaomi/mimo-v2.6-pro`
- `openrouter/xiaomi/mimo-v2.6-pro-ultraspeed`
- `openrouter/z-ai/glm-4.5-air`
- `openrouter/z-ai/glm-4.6`
- `openrouter/z-ai/glm-4.6v`
- `openrouter/z-ai/glm-4.7`
- `openrouter/z-ai/glm-4.7-flash`
- `openrouter/z-ai/glm-5`
- `openrouter/z-ai/glm-5.1`
- `openrouter/z-ai/glm-5.1:tee`
- `openrouter/z-ai/glm-5.2`
- `openrouter/z-ai/glm-5.3`
- `openrouter/z-ai/glm-5.3-flash`
- `openrouter/z-ai/glm-5.3-flash:tee`
- `openrouter/z-ai/glm-5.3-flashx`
- `openrouter/z-ai/glm-5.3-flashx-legal`
- `openrouter/z-ai/glm-5.3-prime`
- `openrouter/z-ai/glm-5.3:free`
- `openrouter/z-ai/glm-5.3:tee`
- `openrouter/z-ai/glm-5.4`
- `openrouter/z-ai/glm-5v-turbo`

### `openrouter-deepseek` — OpenRouter (DeepSeek) (12 models, 0 free)

Base URL: `https://openrouter.ai/api/v1` · env: `OPENROUTER_API_KEY`

**All models (12):**

- `openrouter-deepseek/deepseek/deepseek-chat` — DeepSeek V3 Chat
- `openrouter-deepseek/deepseek/deepseek-r1-0528` — DeepSeek R1 0528
- `openrouter-deepseek/deepseek/deepseek-v3.1-terminus` — DeepSeek V3.1 Terminus
- `openrouter-deepseek/deepseek/deepseek-v3.2` — DeepSeek V3.2
- `openrouter-deepseek/deepseek/deepseek-v4-flash` — DeepSeek V4 Flash 0423
- `openrouter-deepseek/deepseek/deepseek-v4-flash-0731` — DeepSeek V4 Flash 0731
- `openrouter-deepseek/deepseek/deepseek-v4-flash-vision-exp` — DeepSeek V4 Flash Vision Exp
- `openrouter-deepseek/deepseek/deepseek-v4-pro` — DeepSeek V4 Pro 0423
- `openrouter-deepseek/deepseek/deepseek-v4-pro-0813` — DeepSeek V4 Pro 0813
- `openrouter-deepseek/deepseek/deepseek-v4.1-flash` — DeepSeek V4.1 Flash
- `openrouter-deepseek/deepseek/deepseek-v4.1-flash-1017` — DeepSeek V4.1 Flash 1017
- `openrouter-deepseek/deepseek/deepseek-v4.1-flash-1214` — DeepSeek V4.1 Flash 1214

### `sybil` — Sybil Hub (71 models, 0 free)

Base URL: `https://api.hub.sybil.com/v1` · env: `SYBIL_API_KEY`

**All models (71):**

- `sybil/allenai/DR-Tulu2-4B` — DR-Tulu2-4B
- `sybil/CohereLabs/North-Mini-Code-1.0-fp8` — North Mini Code 1.0
- `sybil/DavidAU/Qwen3.5-9B-The-Defiant-Fable-Uncensored-Heretic-NEO-IMATRIX-MAX-MTP` — Qwen3.5-9B-The-Defiant-Fable-Uncensored-Heretic-NEO-IMATRIX-MAX-MTP
- `sybil/DavidAU/Qwen3.6-27B-Fable-Fusion-711-Uncensored-Heretic-NM-DAU-MTP` — Qwen3.6-27B-Fable-Fusion-711-Uncensored-Heretic-NM-DAU-MTP
- `sybil/deepseek-ai/DeepSeek-R1-0528-Qwen3-8B` — DeepSeek-R1-0528-Qwen3-8B
- `sybil/deepseek-ai/DeepSeek-R1-Distill-Qwen-7B` — DeepSeek-R1-Distill-Qwen-7B
- `sybil/deepseek-ai/DeepSeek-V4-Flash` — DeepSeek V4 Flash
- `sybil/deepseek-ai/DeepSeek-V4.1-Flash-1214` — DeepSeek V4.1 Flash 1214
- `sybil/dots-studio/dots.ocr` — dots.ocr
- `sybil/dphn/Dolphin-Mistral-24B-Venice-Edition` — Dolphin-Mistral-24B-Venice-Edition
- `sybil/empero-ai/Qwen3.8-4B-Distill` — Qwen3.8-4B-Distill
- `sybil/google/gemma-3-12b-it` — gemma-3-12b-it
- `sybil/google/gemma-3-27b-it` — gemma-3-27b-it
- `sybil/google/gemma-4-12B-it` — gemma-4-12B-it
- `sybil/google/gemma-4-26B-A4B-it` — Gemma 4 26B A4B
- `sybil/google/gemma-4-31B-it` — Gemma 4 31B
- `sybil/grafanalabs/o11y-1-flash-fp8` — O11y-1 Flash
- `sybil/huihui-ai/Huihui-Ornith-1.5-35B-A3B-abliterated` — Huihui-Ornith-1.5-35B-A3B-abliterated
- `sybil/huihui-ai/Huihui-Qwen3.8-27B-abliterated` — Huihui-Qwen3.8-27B-abliterated
- `sybil/ibm-granite/granite-4.2-30b` — granite-4.2-30b
- `sybil/ibm-granite/granite-4.2-3b` — granite-4.2-3b
- `sybil/meta-llama/Llama-3.1-8B-Instruct` — Llama-3.1-8B-Instruct
- `sybil/meta-llama/Llama-3.2-3B-Instruct` — Llama-3.2-3B-Instruct
- `sybil/meta-models/Muse-Glimmer-30B` — Muse Glimmer 30B
- `sybil/microsoft/Phi-4-mini-instruct` — Phi-4-mini-instruct
- `sybil/MiniMaxAI/MiniMax-M3.1-Flash` — MiniMax M3.1 Flash
- `sybil/mistralai/Mistral-Nemo-Instruct-2407` — Mistral Nemo Instruct
- `sybil/mrfakename/DeepSeek-V4.1-Flash-1017-abliterated` — DeepSeek V4.1 Flash 1017 Abliterated
- `sybil/mrfakename/GLM-5.3-Flash-abliterated` — GLM 5.3 Flash Abliterated
- `sybil/nvidia/Nemotron-3-Nano-Omni-30B-A3B-Reasoning-FP8` — Nemotron 3 Nano Omni 30B
- `sybil/nvidia/NVIDIA-Nemotron-3.5-Bolt-E2B-BF16` — NVIDIA-Nemotron-3.5-Bolt-E2B-BF16
- `sybil/nvidia/NVIDIA-Nemotron-3.5-Bolt-E4B-BF16` — NVIDIA-Nemotron-3.5-Bolt-E4B-BF16
- `sybil/nvidia/NVIDIA-Nemotron-3.5-Lightning-30B-A3B-BF16` — Nemotron 3.5 Lightning 30B
- `sybil/nvidia/NVIDIA-Nemotron-3.5-Super-VL-120B-A12B-BF16` — Nemotron 3.5 Super VL
- `sybil/openai/gpt-oss-120b` — gpt-oss 120B
- `sybil/openai/gpt-oss-20b` — gpt-oss 20B
- `sybil/openbmb/MiniCPM5-1B` — MiniCPM5-1B
- `sybil/openbmb/MiniCPM5-2B` — MiniCPM5-2B
- `sybil/ornith-ai/Ornith-1.5-35B-A3B` — Ornith-1.5-35B-A3B
- `sybil/ornith-ai/Ornith-1.5-9B` — Ornith-1.5-9B
- `sybil/PaddlePaddle/PaddleOCR-VL` — PaddleOCR-VL
- `sybil/PaddlePaddle/PaddleOCR-VL-1.6` — PaddleOCR-VL-1.6
- `sybil/Qwen/Qwen2-VL-7B-Instruct` — Qwen2-VL-7B-Instruct
- `sybil/Qwen/Qwen2.5-0.5B-Instruct` — Qwen2.5-0.5B-Instruct
- `sybil/Qwen/Qwen2.5-7B-Instruct` — Qwen2.5-7B-Instruct
- `sybil/Qwen/Qwen2.5-Coder-14B-Instruct` — Qwen2.5-Coder-14B-Instruct
- `sybil/Qwen/Qwen2.5-Coder-7B-Instruct` — Qwen2.5-Coder-7B-Instruct
- `sybil/Qwen/Qwen3-0.6B` — Qwen3-0.6B
- `sybil/Qwen/Qwen3-30B-A3B` — Qwen3-30B-A3B
- `sybil/Qwen/Qwen3-30B-A3B-Instruct-2507-FP8` — Qwen3 30B A3B Instruct 2507
- `sybil/Qwen/Qwen3-32B-FP8` — Qwen3 32B
- `sybil/Qwen/Qwen3-4B` — Qwen3-4B
- `sybil/Qwen/Qwen3-4B-Instruct-2507` — Qwen3-4B-Instruct-2507
- `sybil/Qwen/Qwen3-8B` — Qwen3 8B
- `sybil/Qwen/Qwen3-Coder-Next-FP8` — Qwen3 Coder Next
- `sybil/Qwen/Qwen3-VL-2B-Instruct` — Qwen3-VL-2B-Instruct
- `sybil/Qwen/Qwen3-VL-4B-Instruct` — Qwen3-VL-4B-Instruct
- `sybil/Qwen/Qwen3.5-27B-FP8` — Qwen3.5 27B
- `sybil/Qwen/Qwen3.5-35B-A3B-FP8` — Qwen3.5 35B A3B
- `sybil/Qwen/Qwen3.5-9B` — Qwen3.5 9B
- `sybil/Qwen/Qwen3.6-27B-FP8` — Qwen3.6 27B
- `sybil/Qwen/Qwen3.6-35B-A3B-FP8` — Qwen3.6 35B A3B
- `sybil/Qwen/Qwen3.8-27B-FP8` — Qwen3.8 27B
- `sybil/Qwen/QwQ-32B` — QwQ-32B
- `sybil/RecursiveSI/flint` — Flint
- `sybil/sybil/north-alpha-1` — North Alpha 1
- `sybil/XHToken/Spark-X2.6-4B` — Spark-X2.6-4B
- `sybil/XiaomiMiMo/MiMo-V2.6-Distill-Qwen-9B` — MiMo-V2.6-Distill-Qwen-9B
- `sybil/XiaomiMiMo/MiMo-V2.6-Flash-RL` — MiMo V2.6 Flash RL
- `sybil/zai-org/GLM-4.5-Air-FP8` — GLM-4.5-Air-FP8
- `sybil/zai-org/GLM-5.3-Flash` — GLM 5.3 Flash

### `tokenrouter` — TokenRouter (132 models, 2 free)

Base URL: `https://api.tokenrouter.com/v1` · env: `TOKENROUTER_API_KEY`

**Free models (2):**

- `tokenrouter/deepseek/deepseek-v4.1-flash-1214-free`
- `tokenrouter/z-ai/glm-5.3-free`

**All models (132):**

- `tokenrouter/amazon/ergo-1.0` — Ergo 1.0
- `tokenrouter/anthropic/claude-fable-5` — Claude Fable 5
- `tokenrouter/anthropic/claude-fable-5.1`
- `tokenrouter/anthropic/claude-fable-5.2`
- `tokenrouter/anthropic/claude-haiku-4.5`
- `tokenrouter/anthropic/claude-haiku-5.5`
- `tokenrouter/anthropic/claude-opus-4.5`
- `tokenrouter/anthropic/claude-opus-4.6`
- `tokenrouter/anthropic/claude-opus-4.7`
- `tokenrouter/anthropic/claude-opus-4.8`
- `tokenrouter/anthropic/claude-opus-5`
- `tokenrouter/anthropic/claude-opus-5.5` — Claude Opus 5.5
- `tokenrouter/anthropic/claude-sonnet-4.6`
- `tokenrouter/anthropic/claude-sonnet-5` — Claude Sonnet 5
- `tokenrouter/anthropic/claude-sonnet-5.5`
- `tokenrouter/deepseek/deepseek-v3.2` — DeepSeek V3.2
- `tokenrouter/deepseek/deepseek-v4-flash-0731`
- `tokenrouter/deepseek/deepseek-v4-flash-vision-exp`
- `tokenrouter/deepseek/deepseek-v4-pro` — DeepSeek V4 Pro
- `tokenrouter/deepseek/deepseek-v4-pro-0813`
- `tokenrouter/deepseek/deepseek-v4.1-flash`
- `tokenrouter/deepseek/deepseek-v4.1-flash-1017`
- `tokenrouter/deepseek/deepseek-v4.1-flash-1214` — DeepSeek V4.1 Flash 1214
- `tokenrouter/deepseek/deepseek-v4.1-flash-1214-free`
- `tokenrouter/google/gemini-3-flash-preview`
- `tokenrouter/google/gemini-3.1-pro-preview`
- `tokenrouter/google/gemini-3.5-flash`
- `tokenrouter/google/gemini-3.5-flash-lite`
- `tokenrouter/google/gemini-3.6-flash`
- `tokenrouter/google/gemini-3.7-flash`
- `tokenrouter/google/gemini-3.8-flash`
- `tokenrouter/google/gemini-4-argon` — Gemini 4 Argon
- `tokenrouter/google/gemini-4-hydrogen` — Gemini 4 Hydrogen
- `tokenrouter/google/gemini-4-neon` — Gemini 4 Neon
- `tokenrouter/google/gemini-helium` — Gemini Helium
- `tokenrouter/meta/muse-ember` — Muse Ember
- `tokenrouter/meta/muse-spark-open` — Muse Spark Open
- `tokenrouter/MiniMax-M3`
- `tokenrouter/minimax/minimax-m2-her`
- `tokenrouter/minimax/minimax-m2.1`
- `tokenrouter/minimax/minimax-m2.5`
- `tokenrouter/minimax/minimax-m2.7`
- `tokenrouter/minimax/minimax-m2.7-highspeed`
- `tokenrouter/minimax/minimax-m3.1-flash`
- `tokenrouter/minimax/minimax-m4` — MiniMax M4
- `tokenrouter/mistralai/devstral-2512`
- `tokenrouter/mistralai/mistral-5-flash` — Mistral 5 Flash
- `tokenrouter/mistralai/mistral-5-nano` — Mistral 5 Nano
- `tokenrouter/mistralai/mistral-large-4-0` — Mistral Large 4.0
- `tokenrouter/mistralai/mistral-medium-3-5`
- `tokenrouter/mistralai/mistral-small-2603`
- `tokenrouter/mistralai/voxtral-small-24b-2507`
- `tokenrouter/moonshotai/kimi-k2.5`
- `tokenrouter/moonshotai/kimi-k2.6`
- `tokenrouter/moonshotai/kimi-k2.7-code` — Kimi K2.7 Code
- `tokenrouter/moonshotai/kimi-k3`
- `tokenrouter/moonshotai/kimi-k3.1-pro` — Kimi K3.1 Pro
- `tokenrouter/nvidia/nemotron-3-super-120b-a12b`
- `tokenrouter/nvidia/nemotron-3.5-lightning` — Nemotron 3.5 Lightning
- `tokenrouter/openai/gpt-4o-mini` — GPT-4o Mini
- `tokenrouter/openai/gpt-5-mini`
- `tokenrouter/openai/gpt-5.2` — GPT-5.2
- `tokenrouter/openai/gpt-5.3-codex`
- `tokenrouter/openai/gpt-5.4`
- `tokenrouter/openai/gpt-5.4-mini`
- `tokenrouter/openai/gpt-5.4-nano` — GPT-5.4 Nano
- `tokenrouter/openai/gpt-5.5`
- `tokenrouter/openai/gpt-5.5-pro`
- `tokenrouter/openai/gpt-5.6-luna` — GPT-5.6 Luna
- `tokenrouter/openai/gpt-5.6-sol` — GPT-5.6 Sol
- `tokenrouter/openai/gpt-5.6-terra`
- `tokenrouter/openai/gpt-6-astra`
- `tokenrouter/openai/gpt-6-luna`
- `tokenrouter/openai/gpt-6-sol` — GPT-6 Sol
- `tokenrouter/openai/gpt-6.1-sol`
- `tokenrouter/openai/gpt-6.1-terra` — GPT-6.1 Terra
- `tokenrouter/openai/gpt-6.2-astra` — GPT-6.2 Astra
- `tokenrouter/openai/gpt-6.2-sol` — GPT-6.2 Sol
- `tokenrouter/openai/gpt-6.3-astra` — GPT-6.3 Astra
- `tokenrouter/openai/gpt-audio`
- `tokenrouter/openai/gpt-audio-mini`
- `tokenrouter/openai/gpt-oss-120b` — GPT OSS 120B
- `tokenrouter/qwen/qwen-4-max`
- `tokenrouter/qwen/qwen3-coder-next` — Qwen 3 Coder Next
- `tokenrouter/qwen/qwen3.5-122b-a10b` — Qwen 3.5 122B
- `tokenrouter/qwen/qwen3.5-35b-a3b`
- `tokenrouter/qwen/qwen3.5-397b-a17b` — Qwen 3.5 397B
- `tokenrouter/qwen/qwen3.5-9b`
- `tokenrouter/qwen/qwen3.5-flash`
- `tokenrouter/qwen/qwen3.5-plus-02-15` — Qwen 3.5 Plus
- `tokenrouter/qwen/qwen3.6-plus`
- `tokenrouter/qwen/qwen3.7-max` — Qwen 3.7 Max
- `tokenrouter/qwen/qwen3.7-plus`
- `tokenrouter/qwen/qwen3.8-flash`
- `tokenrouter/qwen/qwen3.8-max` — Qwen 3.8 Max
- `tokenrouter/qwen3.6-flash`
- `tokenrouter/sakana/fugu-ultra`
- `tokenrouter/seed-2-0-code-preview-260328`
- `tokenrouter/seed-2-0-lite-260428`
- `tokenrouter/seed-2-0-mini-260428`
- `tokenrouter/seed-2-0-pro-260328` — Seed 2.0 Pro
- `tokenrouter/stepfun/step-3.5-flash`
- `tokenrouter/stepfun/step-3.7-flash`
- `tokenrouter/tencent/hy3-preview`
- `tokenrouter/tencent/hy4` — Hunyuan 4
- `tokenrouter/tencent/hy4-flash` — Hunyuan 4 Flash
- `tokenrouter/upstage/solar-pro4` — Solar Pro 4
- `tokenrouter/x-ai/grok-4.1-fast` — Grok 4.1 Fast
- `tokenrouter/x-ai/grok-4.20-beta` — Grok 4.20 Beta
- `tokenrouter/x-ai/grok-4.3` — Grok 4.3
- `tokenrouter/x-ai/grok-4.5` — Grok 4.5
- `tokenrouter/x-ai/grok-4.6`
- `tokenrouter/x-ai/grok-4.7`
- `tokenrouter/x-ai/grok-build-0.1`
- `tokenrouter/xiaomi/mimo-v2-flash`
- `tokenrouter/xiaomi/mimo-v2-omni`
- `tokenrouter/xiaomi/mimo-v2-pro`
- `tokenrouter/xiaomi/mimo-v2.5`
- `tokenrouter/xiaomi/mimo-v2.5-pro`
- `tokenrouter/xiaomi/mimo-v2.6-flash` — MiMo V2.6 Flash
- `tokenrouter/xiaomi/mimo-v2.6-pro`
- `tokenrouter/xiaomi/mimo-v2.6-pro-ultraspeed` — MiMo V2.6 Pro UltraSpeed
- `tokenrouter/z-ai/glm-4.5-air`
- `tokenrouter/z-ai/glm-4.6`
- `tokenrouter/z-ai/glm-4.6v`
- `tokenrouter/z-ai/glm-4.7`
- `tokenrouter/z-ai/glm-5`
- `tokenrouter/z-ai/glm-5.1` — GLM 5.1
- `tokenrouter/z-ai/glm-5.2` — GLM 5.2
- `tokenrouter/z-ai/glm-5.3` — GLM 5.3
- `tokenrouter/z-ai/glm-5.3-flash`
- `tokenrouter/z-ai/glm-5.3-free`

## Policy (Pack A)

```json
{
  "permissions": [
    {
      "action": "skill",
      "resource": "*",
      "effect": "deny"
    }
  ],
  "warming": false,
  "tool_output": {
    "max_lines": 150,
    "max_bytes": 16384
  },
  "compaction": {
    "auto": true,
    "keep": {
      "tokens": 10000
    },
    "buffer": "20%"
  },
  "agents": {
    "security-helper": {
      "model": "opencode/mimo-v2.6-flash-free"
    },
    "compaction": {
      "model": "opencode/mimo-v2.6-flash-free"
    },
    "title": {
      "model": "opencode/mimo-v2.6-flash-free"
    },
    "summary": {
      "model": "opencode/mimo-v2.6-flash-free"
    }
  },
  "mcp_servers": [
    "burp",
    "caido"
  ]
}
```
