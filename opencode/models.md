# Models

Model inventory generated from the local `opencode.jsonc` on 2026-12-24. **No API keys are stored here** — set the environment variable listed for each provider (or add the key to your own `~/.config/opencode/opencode.jsonc`). Machine-readable copy: [`models.json`](models.json).

## Model tiering (agents)

| Agent | Model |
|---|---|
| `security-helper` | `opencode/mimo-v2.6-flash-free` |
| `compaction` | `opencode/mimo-v2.6-flash-free` |
| `title` | `opencode/mimo-v2.6-flash-free` |
| `summary` | `opencode/mimo-v2.6-flash-free` |

## Configured providers

| Provider | Name | Base URL | Env var | Models |
|---|---|---|---|---|
| `tokenrouter` | TokenRouter | https://api.tokenrouter.com/v1 | `TOKENROUTER_API_KEY` | 50 |
| `openrouter-deepseek` | OpenRouter (DeepSeek) | https://openrouter.ai/api/v1 | `OPENROUTER_API_KEY` | 12 |
| `exosai` | ExosAI | https://api.exosai.tech/v1 | `EXOSAI_API_KEY` | 78 |

## Built-in `opencode/*` models

- `opencode/big-pickle`
- `opencode/deepseek-v4.1-flash-free`
- `opencode/flint-v1.1-free`
- `opencode/hy4-flash-free`
- `opencode/iceman-free`
- `opencode/mimo-v2.6-flash-free`
- `opencode/muse-ember-1.1-free`
- `opencode/nemotron-3.5-lightning-free`
- `opencode/nemotron-3.5-super-vl-free`

## Provider: `tokenrouter` — TokenRouter (50 models)

Base URL: `https://api.tokenrouter.com/v1` · env: `TOKENROUTER_API_KEY`

- `tokenrouter/deepseek/deepseek-v4.1-flash-1214` — DeepSeek V4.1 Flash 1214
- `tokenrouter/deepseek/deepseek-v4-pro` — DeepSeek V4 Pro
- `tokenrouter/deepseek/deepseek-v3.2` — DeepSeek V3.2
- `tokenrouter/openai/gpt-6-sol` — GPT-6 Sol
- `tokenrouter/openai/gpt-6.1-terra` — GPT-6.1 Terra
- `tokenrouter/openai/gpt-6.2-sol` — GPT-6.2 Sol
- `tokenrouter/openai/gpt-6.2-astra` — GPT-6.2 Astra
- `tokenrouter/openai/gpt-6.3-astra` — GPT-6.3 Astra
- `tokenrouter/openai/gpt-5.6-sol` — GPT-5.6 Sol
- `tokenrouter/openai/gpt-5.6-luna` — GPT-5.6 Luna
- `tokenrouter/openai/gpt-5.4-nano` — GPT-5.4 Nano
- `tokenrouter/openai/gpt-5.2` — GPT-5.2
- `tokenrouter/anthropic/claude-opus-5.5` — Claude Opus 5.5
- `tokenrouter/anthropic/claude-fable-5` — Claude Fable 5
- `tokenrouter/anthropic/claude-sonnet-5` — Claude Sonnet 5
- `tokenrouter/google/gemini-4-neon` — Gemini 4 Neon
- `tokenrouter/google/gemini-4-argon` — Gemini 4 Argon
- `tokenrouter/google/gemini-4-hydrogen` — Gemini 4 Hydrogen
- `tokenrouter/google/gemini-helium` — Gemini Helium
- `tokenrouter/qwen/qwen3.8-max` — Qwen 3.8 Max
- `tokenrouter/qwen/qwen3.7-max` — Qwen 3.7 Max
- `tokenrouter/qwen/qwen3.5-plus-02-15` — Qwen 3.5 Plus
- `tokenrouter/qwen/qwen3.5-397b-a17b` — Qwen 3.5 397B
- `tokenrouter/qwen/qwen3.5-122b-a10b` — Qwen 3.5 122B
- `tokenrouter/qwen/qwen3-coder-next` — Qwen 3 Coder Next
- `tokenrouter/x-ai/grok-4.5` — Grok 4.5
- `tokenrouter/x-ai/grok-4.20-beta` — Grok 4.20 Beta
- `tokenrouter/x-ai/grok-4.3` — Grok 4.3
- `tokenrouter/x-ai/grok-4.1-fast` — Grok 4.1 Fast
- `tokenrouter/mistralai/mistral-5-flash` — Mistral 5 Flash
- `tokenrouter/mistralai/mistral-5-nano` — Mistral 5 Nano
- `tokenrouter/mistralai/mistral-large-4-0` — Mistral Large 4.0
- `tokenrouter/z-ai/glm-5.3` — GLM 5.3
- `tokenrouter/z-ai/glm-5.2` — GLM 5.2
- `tokenrouter/z-ai/glm-5.1` — GLM 5.1
- `tokenrouter/meta/muse-ember` — Muse Ember
- `tokenrouter/meta/muse-spark-open` — Muse Spark Open
- `tokenrouter/xiaomi/mimo-v2.6-flash` — MiMo V2.6 Flash
- `tokenrouter/xiaomi/mimo-v2.6-pro-ultraspeed` — MiMo V2.6 Pro UltraSpeed
- `tokenrouter/moonshotai/kimi-k3.1-pro` — Kimi K3.1 Pro
- `tokenrouter/moonshotai/kimi-k2.7-code` — Kimi K2.7 Code
- `tokenrouter/minimax/minimax-m4` — MiniMax M4
- `tokenrouter/upstage/solar-pro4` — Solar Pro 4
- `tokenrouter/tencent/hy4` — Hunyuan 4
- `tokenrouter/tencent/hy4-flash` — Hunyuan 4 Flash
- `tokenrouter/nvidia/nemotron-3.5-lightning` — Nemotron 3.5 Lightning
- `tokenrouter/seed-2-0-pro-260328` — Seed 2.0 Pro
- `tokenrouter/amazon/ergo-1.0` — Ergo 1.0
- `tokenrouter/openai/gpt-oss-120b` — GPT OSS 120B
- `tokenrouter/openai/gpt-4o-mini` — GPT-4o Mini

## Provider: `openrouter-deepseek` — OpenRouter (DeepSeek) (12 models)

Base URL: `https://openrouter.ai/api/v1` · env: `OPENROUTER_API_KEY`

- `openrouter-deepseek/deepseek/deepseek-v4.1-flash-1214` — DeepSeek V4.1 Flash 1214
- `openrouter-deepseek/deepseek/deepseek-v4.1-flash-1017` — DeepSeek V4.1 Flash 1017
- `openrouter-deepseek/deepseek/deepseek-v4.1-flash` — DeepSeek V4.1 Flash
- `openrouter-deepseek/deepseek/deepseek-v4-pro` — DeepSeek V4 Pro 0423
- `openrouter-deepseek/deepseek/deepseek-v4-pro-0813` — DeepSeek V4 Pro 0813
- `openrouter-deepseek/deepseek/deepseek-v4-flash` — DeepSeek V4 Flash 0423
- `openrouter-deepseek/deepseek/deepseek-v4-flash-0731` — DeepSeek V4 Flash 0731
- `openrouter-deepseek/deepseek/deepseek-v4-flash-vision-exp` — DeepSeek V4 Flash Vision Exp
- `openrouter-deepseek/deepseek/deepseek-v3.2` — DeepSeek V3.2
- `openrouter-deepseek/deepseek/deepseek-v3.1-terminus` — DeepSeek V3.1 Terminus
- `openrouter-deepseek/deepseek/deepseek-r1-0528` — DeepSeek R1 0528
- `openrouter-deepseek/deepseek/deepseek-chat` — DeepSeek V3 Chat

## Provider: `exosai` — ExosAI (78 models)

Base URL: `https://api.exosai.tech/v1` · env: `EXOSAI_API_KEY`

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
  "mcp_servers": [
    "burp",
    "caido"
  ]
}
```

