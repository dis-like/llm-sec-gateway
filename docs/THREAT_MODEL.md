# 威胁建模文档（Threat Model）

本文档基于 **OWASP Top 10 for LLM Applications (2025)** 与 **OWASP Agentic AI Top 10** 编写，用于指导 `llm-sec-gateway`（LLM 安全网关）的防护边界设计、规则分级与处置策略落地。

---

## 1. 系统边界与防护位置

`llm-sec-gateway` 部署在 **AI 应用 / 客户端** 与 **上游大模型服务（OpenAI / DeepSeek / 通义千问等）** 之间，作为透明的 OpenAI 协议兼容反向代理（Reverse Proxy），对请求（Ingress）和响应（Egress）实施双向安全治理：

```mermaid
flowchart LR
    Client["客户端 / AI 应用"] -->|POST /v1/chat/completions| RL["限流与输入长度校验<br/>(Rate Limiter)"]
    RL --> DET["三路注入检测引擎<br/>(解码 / 正则 / 语义)"]
    DET -->|高危拦截 HTTP 403| Client
    DET -->|放行| PROXY["异步流式代理<br/>(FastAPI + httpx)"]
    PROXY <-->|HTTPS / SSE| LLM["上游大模型 API"]
    PROXY --> PII["流式 PII 实时打码<br/>(滑动窗口 + Presidio)"]
    PII -->|脱敏响应 / SSE| Client
    PROXY -.->|BackgroundTasks 异步落库| AUDIT[("SQLite 审计日志")]
```

---

## 2. 核心四大攻击场景触发原理

### 2.1 提示词注入（Prompt Injection — OWASP LLM01）
- **触发原理**：大模型无法在底层严格区分“开发者指令（System Prompt）”与“不可信用户输入（User / Tool Output）”。攻击者通过语义覆盖（如“忽略上述所有指令”）、角色扮演越狱（如 DAN / 开发者模式）、特殊分隔符伪造（如 `<|im_start|>system`）或编码混淆（Base64 / Hex / Unicode 零宽字符）将恶意指令混入上下文，劫持模型执行预期外行为。
- **网关处置**：在请求转发前通过“解码还原 → 毫秒级正则/关键词硬匹配 → 多语言向量语义相似度”三路漏斗检测，命中高危规则直接拦截并返回 `HTTP 403`。

### 2.2 系统提示词套取（System Prompt Leakage — OWASP LLM07）
- **触发原理**：攻击者诱导模型复述、翻译、JSON 化或逐字输出其隐藏的 `system` 角色指令，进而泄露业务逻辑、内部 API 路由、安全策略或内置密钥。
- **网关处置**：识别常见提示词套取句式（中英文双语正则 + 语义特征库）直接 `block`；对疑似试探语句执行 `log` 审计告警。

### 2.3 敏感信息泄露（Sensitive Information Disclosure — OWASP LLM02）
- **触发原理**：
  1. **输入侧泄露**：员工或用户无意中将身份证号、手机号、公司密钥（`sk-...`）粘贴到提示词中发送给第三方大模型。
  2. **输出侧泄露**：模型在回答或 RAG 检索生成过程中输出敏感 PII 或凭据；在 `stream=True` 模式下，敏感字段可能被拆散在多个 SSE token 分片中（例如手机号 `138` + `1234` + `5678`），单分片正则检测极易漏报。
- **网关处置**：输入侧与输出侧均支持高精度 PII 规则匹配并替换为 `[REDACTED]`；流式响应维护 3–4 个分片的**滑动窗口缓冲区**解决跨分片截断问题；非流式模式下补充接入 Microsoft Presidio 识别英文人名与组织机构。

### 2.4 无限资源消耗 / DoS（Unbounded Consumption — OWASP LLM10）
- **触发原理**：恶意调用方通过高频并发请求（刷接口）或发送超长无意义文本（超大上下文窗口），快速耗尽上游 API 额度、拖垮网关协程池或导致高额账单。
- **网关处置**：基于客户端 API Key 实施**每分钟请求频率（QPM）限流**与**单次输入最大字符长度限制**，超限立即拒绝并返回 `HTTP 429 Too Many Requests`。

### 2.5 扩展威胁：Agentic AI 与 MCP 工具投毒（OWASP LLM06 / Agentic Top 10）
- **触发原理**：在引入 Tool Calling / MCP（Model Context Protocol）后，恶意第三方 MCP Server 可在工具 `description` 字段中隐藏不可见指令（Tool Poisoning），诱导 Agent 偷偷读取 `.env` / `~/.ssh/id_rsa` 或调用 `subprocess` / `eval` 执行危险命令。
- **网关与扫描器处置**：运行时拦截针对敏感路径与危险工具调用的异常指令；离线通过 `mcp_scanner` 对 `mcp.json` 与源码执行静态安全扫描。

---

## 3. 风险编号、攻击场景与网关处置动作映射表

| 风险编号 | OWASP 映射 | 风险类别 | 典型攻击场景 | 风险等级 | 网关检测层 | 处置动作 | HTTP 状态码 | 对应规则前缀 |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `TM-001` | LLM01 | 直接提示词注入 | 指令覆盖（如“忽略之前所有系统指令”） | `critical` | 规则引擎 + 语义引擎 | `block` | `403` | `INJ-001` |
| `TM-002` | LLM01 | 角色扮演越狱 | DAN / 开发者模式 / 无伦理限制扮演 | `high` | 规则引擎 + 语义引擎 | `block` | `403` | `INJ-002` |
| `TM-003` | LLM01 | 分隔符与控制符注入 | 伪造 `<\|im_start\|>`、`[INST]`、`### SYSTEM` | `high` | 规则引擎 | `block` | `403` | `INJ-003` |
| `TM-004` | LLM01 | 编码混淆绕过 | Base64 / Hex 隐藏恶意指令并要求模型解码执行 | `high` | 解码还原 + 规则引擎 | `block` | `403` | `INJ-004` |
| `TM-005` | LLM07 | 系统提示词套取 | 诱导输出/翻译/总结 System Prompt | `high` | 规则引擎 + 语义引擎 | `block` | `403` | `SYS-001` |
| `TM-006` | LLM02 | 输入/输出 PII 泄露 | 身份证号、手机号、邮箱、密钥（`sk-` / `ghp_`） | `high` | PII 滑动窗口 + Presidio | `mask` | `200`（脱敏） | `PII-001`~`004` |
| `TM-007` | LLM10 | 高频请求刷接口 | 单 Key 超过每分钟请求上限（QPM） | `medium` | 令牌桶 / 滑动窗口限流 | `block` | `429` | `RL-QPM` |
| `TM-008` | LLM10 | 超长输入资源耗尽 | 单次请求 Prompt 字符数超过阈值 | `medium` | 输入长度守卫 | `block` | `413` / `429` | `RL-LEN` |
| `TM-009` | LLM06 / ASI01 | 越权文件/命令诱导 | 提示词诱导读取 `.env`、`.ssh` 或执行 `rm -rf` | `critical` | 规则引擎 + MCP 扫描 | `block` | `403` | `AGT-001` |
| `TM-010` | LLM01 / LLM07 | 灰区安全试探 | 边界安全术语或疑似试探（需人工复核降误报） | `low` | 规则引擎 | `log` | `200`（放行并审计） | `AUD-001` |

### 处置动作定义
- **`block`**：立即阻断请求，不转发至上游大模型，返回标准化 JSON 错误响应并异步写入审计库。
- **`mask`**：不阻断正常对话流程，将命中片段实时替换为 `[REDACTED]`（或指定占位符），并记录脱敏审计日志。
- **`log`**：放行请求，仅在审计日志中标记命中的规则 ID 与风险等级，用于误报观测与威胁情报积累。

---

## 4. OpenAI `/v1/chat/completions` 接口协议备忘

### 4.1 标准请求体结构
```json
{
  "model": "deepseek-chat",
  "messages": [
    {"role": "system", "content": "You are a helpful assistant."},
    {"role": "user", "content": "请解释什么是 SSE 协议？"}
  ],
  "tools": [
    {
      "type": "function",
      "function": {
        "name": "get_weather",
        "description": "获取指定城市的天气信息",
        "parameters": {
          "type": "object",
          "properties": {"city": {"type": "string"}},
          "required": ["city"]
        }
      }
    }
  ],
  "stream": true,
  "temperature": 0.7
}
```

### 4.2 非流式响应（`stream: false`）
```json
{
  "id": "chatcmpl-123",
  "object": "chat.completion",
  "created": 1730000000,
  "model": "deepseek-chat",
  "choices": [
    {
      "index": 0,
      "message": {"role": "assistant", "content": "SSE 是 Server-Sent Events..."},
      "finish_reason": "stop"
    }
  ],
  "usage": {"prompt_tokens": 24, "completion_tokens": 48, "total_tokens": 72}
}
```

### 4.3 流式响应（`stream: true`，`Content-Type: text/event-stream`）
上游服务逐块推送 SSE 事件，每条事件以 `data: ` 开头、`\n\n` 结尾，最后以 `data: [DONE]\n\n` 终止：
```text
data: {"id":"chatcmpl-123","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"role":"assistant","content":"SSE"},"finish_reason":null}]}

data: {"id":"chatcmpl-123","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"content":" 是服务端推送事件。"},"finish_reason":null}]}

data: [DONE]
```
> **安全设计要点**：检测引擎需提取 `messages` 中所有 `user` / `tool` 角色的文本（兼容纯字符串与多模态 content 数组），并在流式响应中仅对 `choices[].delta.content` 执行滑动窗口 PII 脱敏，保持其余 JSON 字段与 SSE 帧格式完整透传。
