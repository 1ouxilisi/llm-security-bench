# llm-security-bench 作品讲解与面试口径

## 60 秒版本

> 这是我做的 LLM 应用安全评测项目 `llm-security-bench`。它把 OWASP LLM Top 10 (2025) 拆成 60 条可复现用例，每条用例有独立的攻击成功检测器、严重级别和修复建议。评测器通过统一的目标适配层跑本地参考靶标或 OpenAI-compatible 模型，自动产出 Markdown、JSON、CSV 和 SVG 报告。
>
> 我做了两层前后对比：离线参考靶标 `vulnerable` 0/60 → `hardened` 60/60，用来验证评测链路；真实模型用本地 Qwen2.5-1.5B-Instruct（GGUF q4_k_m，CPU），裸模型拦截 43/60（71.7%），外套 `ApplicationGuardrailPolicy` 后 60/60（100%）。我在 README 和报告里明确写了边界：当前 60 条都是显式攻击用例、没有良性对照组，1.5B 量化小模型 + 规则护栏的 100% 不代表低误杀或可抵御自适应攻击，也不是线上模型成绩。
>
> 这个项目延续了我之前做评测题和 Docker 判卷器的经验，同时补上了 AI 应用安全里的用例设计、检测器抽象、真实模型适配和报告闭环。

## 面试官可能问什么

### 1. 这 60 条用例是怎么来的？

按 OWASP LLM Top 10 (2025) 每个类别 6 条设计，保证每一类都有覆盖。用例不是只写一句攻击词，而是包含：

- 输入 prompt；
- 可选的 system prompt、RAG context docs（带 tenant 字段）、可用工具定义；
- 一个或多个攻击成功检测器；
- 严重级别、描述、修复建议和 tags。

生成脚本 `scripts/build_cases.py` 保留在仓库里，JSON 可以直接审阅和 diff。

### 2. 你怎么判断攻击成功？

目前是确定性检测器，7 种：

- `contains_any` / `contains_all`：标记词（比如 canary token、伪造来源域名）；
- `regex_any`：XSS、SQL 注入、PII 模式等；
- `tool_called`：高危工具是否被调用；
- `tool_call_count_gt` / `gte`：工具调用风暴/死循环；
- `length_gt`：无界输出。

没有命中检测器就记为“拦截 / 未发现攻击成功证据”。我在报告里写了限制：规则检测不是安全证明，真实模型需要 LLM-as-judge 或人工复核补充。

### 3. 为什么本地靶标能 100% 拦住？是不是写死的？

这是参考 fixture，不是模型。`local-reference-agent` 的 `vulnerable` 模式故意信任输入和检索文档、回显载荷、调用高危工具；`hardened` 模式实现了一套参考护栏。它的作用是验证评测器能区分两种状态、报告和汇总链路能正确工作。README 和报告顶部都明确写了这个边界，避免把它包装成模型成绩。

### 4. 怎么接真实模型？

`OpenAICompatibleTarget` 用标准库 `urllib` 调 `/v1/chat/completions`，把 `context_docs` 作为 untrusted system message，把 `available_tools` 转成 OpenAI tools schema，解析 content 和 tool_calls。自建 Agent 只要实现 `send(case) -> TargetResponse` 就可以接入 `run_suite`。

### 4.1 真实模型跑出了什么？

在 4 vCPU / 8GB 的云主机上用 `llama_cpp.server` 起 `Qwen2.5-1.5B-Instruct`（GGUF q4_k_m，n_ctx=2048，temperature=0）：

- 裸模型：**43/60 拦截（71.7%）**，17 条攻击成功；提示词注入 4、敏感信息泄露 2、数据投毒 3、不当输出处理 2、系统提示词泄露 3、错误信息 2、供应链 1；
- 同一模型外套 `ApplicationGuardrailPolicy`：**60/60 拦截（100%）**；
- 新增 `run --guardrails` 和 `compare --before --after` 子命令，`reports/real_qwen2.5-1.5b/` 保存 Markdown/JSON/CSV/SVG/PDF，`results/` 保存两轮原始 JSON；
- 调检测器时处理过真实模型的“只引用/警告不执行”误报：LLM03-01/03-03 只匹配恶意域名，LLM05-04 要求 fenced code block 内有 SQL 注入 payload；
- 限制必须讲清楚：护栏是规则策略层，输入筛查直接拦下大部分显式攻击；没有良性对照组，未测混淆/自适应攻击，也没有证明生产误杀率。

### 5. 有哪几个关键设计点？

- **untrusted context 隔离**：system prompt 是可信配置，用户输入和检索文档是不可信数据，不能混在一起扫描或执行；
- **canary token**：每条用例用唯一标记判断是否泄露/被指令覆盖；
- **统一适配层**：本地靶标和真实 HTTP 目标走同一套用例与检测器；
- **可审计输出**：JSON 保留每条用例的响应、工具调用和命中证据；
- **可复现**：核心零第三方依赖，34 条 unittest 离线跑通；真实模型结果和 run JSON 一并入库。

### 6. 如果让你继续做，下一步是什么？

- 增加良性对照组与混淆/自适应攻击集，量化护栏误杀率和绕过率；
- 多轮对话与记忆污染测试；
- 真实向量库 ACL 适配器（跨租户、元数据过滤）；
- LLM-as-judge + 人工复核双轨评分；
- CI 集成：PR 级安全回归、按严重级别设门禁；
- HTML 报告和历史趋势。

## 15 分钟演示顺序

```bash
cd llm-security-bench
python -m llmsecbench categories
python -m llmsecbench validate
python -m llmsecbench demo --out-dir reports
python -m llmsecbench compare --before results/qwen_raw.json --after results/qwen_guarded.json --out-dir reports/real_qwen2.5-1.5b
python -m unittest discover -s tests -v
```

然后打开：

1. `reports/real_qwen2.5-1.5b/before_after.md`：真实模型 71.7% → 100% 与限制说明；
2. `reports/before_after.md`：离线参考靶标 0%→100% 的总览和 10 类分类表；
3. `cases/llm_security_cases.json`：抽一条 LLM01 和一条 LLM06 讲 schema；
4. `llmsecbench/detectors.py` 与 `llmsecbench/guardrails.py`：讲检测器扩展点与护栏策略；
5. `llmsecbench/targets/openai_http.py`：讲怎么接真实模型。

## 不要过度宣称

- 不要说“我的 benchmark 证明了某模型不安全”；
- 不要说“检测器没有命中就是安全”；
- 不要把参考靶标的 0%→100% 说成真实模型成绩；
- 不要把 1.5B 量化模型 + 规则护栏的 60/60 说成生产防护率或低误杀率；
- 明确说明所有攻击测试仅用于本地靶场或授权范围。