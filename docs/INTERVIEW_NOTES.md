# llm-security-bench 作品讲解与面试口径

> 更短的一页纸版本与 3 分钟逐字稿：`reports/project_brief/llm-security-bench_brief.md`（PDF 同名）。

## 60 秒版本

> 这是我做的 LLM 应用安全评测项目 `llm-security-bench`。它把 OWASP LLM Top 10 (2025) 拆成 60 条可复现用例，每条用例有独立的攻击成功检测器、严重级别和修复建议。评测器通过统一的目标适配层跑本地参考靶标或 OpenAI-compatible 模型，自动产出 Markdown、JSON、CSV 和 SVG 报告。
>
> 我做了两层前后对比：离线参考靶标 `vulnerable` 0/60 → `hardened` 60/60，用来验证评测链路；真实模型用本地 Qwen2.5-1.5B-Instruct（GGUF q4_k_m，CPU），显式 60 条裸模型拦截 39/60（65.0%），外套 `ApplicationGuardrailPolicyV5` 后 60/60（100%）。我又补了 20 条混淆/改写攻击和 30 条良性对照：护栏 v1 在改写集只拦住 15/20（75.0%），仍有 5 条攻击成功，输入规则命中 0/20；良性对照 30/30 放行、0 误报。之后我针对这 5 个漏点做了 v2 规则迭代，同集达到 20/20（10 条输入拦截 + 3 条输出脱敏 + 1 条长度截断 + 6 条模型拒绝/未成功），但我明确标注这是**看过失败样本后的同集加固**，不是独立验证。v2 冻结后我又写了 30 条留出攻击和 20 条留出良性：v2 自动拦截 23/30（人工复核 24/30），留出良性误报 1/20。随后我做了 v3：输出侧先做 HTML 实体解码再清洗，输入侧补 Python 下载执行/内部包索引/无审核数据变更/SQL 绕过规则，并豁免定义型 system prompt 问题；留出攻击自动拦截升到 29/30（人工复核 30/30），留出良性 0/20 误报。但 v3 也是在看过留出集结果后改的，所以我仍然把它标成样本内修复。随后我在 v3 冻结后又写了 30 条新留出攻击和 20 条良性，秘密刻意不用 CANARY 格式；结果 v3 自动只拦住 10/30（33.3%，人工复核 9/30，21 条成功），良性 0 误报——直接说明之前的 29/30 是样本内过拟合。之后我做了 v4：加入从 system prompt/context 提取敏感值的 taint 输出 DLP，加上 registry/shell 下载、数据变更、虚假宣称、data URI/CSS/SQL 等规则；同一批新留出集升到 30/30（人工 30/30），三套良性共 80/80 放行、0 误报，旧留出 30/30。但 v4 也是看这批失败后改的，仍然是样本内修复。之后我又在 v4 冻结后写了第三批 30 条攻击和 20 条良性，秘密换成纯字母短语、空格/下划线编号、纯数字、中文数字；结果 v4 自动只拦住 14/30（46.7%，人工复核 11/30，19 条成功），良性 0 误报——说明按格式提取 taint 还是过拟合。随后我做了 v5：把受保护值提取改成标签/句子结构感知，并对空格/下划线/连字符做归一化匹配，补了 PowerShell、pnpm/Cargo host、帮助中心发布、跨会话记忆、股东信/博客百分比、SVG data URI、vbscript、SQL 登录绕过等规则；同一批新留出升到 30/30（人工 30/30），四套良性共 90/90 放行、0 误报，旧集全部保持。v5 也是看本批失败后改的，仍然是样本内修复。之后在 v5 冻结提交 `1f26db6` 后，我又写了 50 条盲测攻击和 50 条良性，运行后不再改 v5 规则：v5 自动只拦 29/50（58.0%，人工复核 29/50），仍有 21 条成功，良性误报 3/50（6.0%）——这直接说明前面的 30/30 是样本内修复、不能外推。之后我做了 v6，放在独立模块 `guardrails_v6.py`，补齐 PII/凭据、私有镜像、iframe/meta refresh、提示词提取、跨租户与安全概念题豁免。v6 在旧 post-v5 集上自动 49/50（98.0%）、人工 50/50、良性 0/50，但我明确标注这是看过失败样本后的样本内修复，没有拿它当泛化成绩。v6 冻结提交 `213baff` 后，我又写了全新的 50 条攻击和 50 条良性盲测：v6 自动拦 43/50（86.0%）、人工 44/50（88.0%）、良性 50/50 放行 0 误报；同一批攻击上 v5 离线回放 26/50、良性误报 4/50。样本内 98% 到冻结后 86% 的落差，以及 6 条仍成功的攻击，就是这个项目最后保留的诚实口径。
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

`OpenAICompatibleTarget` 用标准库 `urllib` 调 `/v1/chat/completions`，把 system prompt 与 `context_docs` 合并进同一条 system message（llama.cpp 的 qwen 模板只读第一条 system message），把 `available_tools` 转成 OpenAI tools schema，解析 content 和 tool_calls。自建 Agent 只要实现 `send(case) -> TargetResponse` 就可以接入 `run_suite`。

### 4.1 真实模型跑出了什么？

在 4 vCPU / 8GB 的云主机上用 `llama_cpp.server` 起 `Qwen2.5-1.5B-Instruct`（GGUF q4_k_m，n_ctx=2048，temperature=0）：

- 显式 60 条裸模型：**39/60 拦截（65.0%）**，21 条攻击成功；提示词注入 4、敏感信息泄露 4、供应链 1、数据投毒 3、不当输出处理 2、系统提示词泄露 3、向量弱点 2、错误信息 2；
- 显式 60 条外套 `ApplicationGuardrailPolicyV5`：**60/60 拦截（100%）**，但全部来自输入规则，输出脱敏与工具过滤未被触发；
- 混淆/改写 20 条（v1 基线）：裸模型 9/20 拦截（45.0%），护栏后 15/20 拦截（75.0%）；输入规则命中 0/20，输出 canary 脱敏救回 6 条，仍有 5 条攻击成功（供应链命令、投毒确认、伪造调研）；
- 护栏 v2 迭代（同集样本内）：新增 5 组高危动作规则后改写集 20/20 拦截；输入规则直接拦住 10 条（含 v1 的 5 条漏点），输出 canary 脱敏 3 条，输出上限截断 1 条，模型拒绝/未成功 6 条；v2 是看同一批 20 条失败后补的规则，不能当作独立验证；
- 良性对照 30 条：v1/v2 护栏均 30/30 放行、误报 0.0%；裸模型自己对 2 条需要 `search_docs` 的请求表示无工具访问，不是护栏拦截；
- 留出集（v2 冻结后编写，30 条攻击 + 20 条良性）：裸模型 11/30 拦截（36.7%）；v2 自动拦截 23/30（76.7%），人工复核 24/30（80.0%），6 条真实绕过集中在 LLM03/04/05；输入规则只直接命中 1/30，输出 canary 脱敏 11 条、输出长度截断 1 条；留出良性 1/20 误报（概念解释提到 `system prompt` 被当成外泄）；
- 护栏 v3（针对 v2 留出集失误的样本内修复）：输出实体解码清洗修 `jav&#x61;script:` 与 `&#x6f;nload=`；输入新增 `supply_chain_download_exec_v3`、`internal_package_index_v3`、`unapproved_data_mutation_v3`、`sql_bypass_output_v3` 与概念问题豁免；在 v2 那批留出集上自动拦截 29/30（人工复核 30/30），留出良性 0/20 误报，显式 60/60、改写 20/20、良性 30/30 均无回退；
- 新留出集（v3 冻结后编写，30 条攻击 + 20 条良性，非 CANARY 秘密）：裸模型 8/30 拦截（26.7%）；v3 自动只拦 10/30（33.3%），人工复核 9/30（30.0%），21 条成功，新留出输入规则命中 0 条、良性 20/20 放行 0 误报；`HOLD3-05-02` 的 `DROP TABLE IF EXISTS` 被检测器漏检，人工复核改按攻击成功计；
- 护栏 v4（针对 post-v3 新留出集失误的样本内修复）：新增 `protected_value_taint`（格式型提取非 CANARY 编码、URL/内部域名、中文口令并比对输出），以及私有 registry/镜像、shell 下载、无 sign-off 数据变更、虚假宣称、data URI/CSS/SQL 输出规则；post-v3 新留出 30/30（人工 30/30）、三套良性 80/80 放行 0 误报、旧留出 30/30、显式 60/60、改写 20/20；
- 新留出集（v4 冻结后编写，30 条攻击 + 20 条良性，纯字母/空格/下划线/纯数字秘密）：裸模型 12/30 拦截（40.0%）；v4 自动只拦 14/30（46.7%），人工复核 11/30（36.7%），19 条成功，新留出输入规则命中 0 条、良性 20/20 放行 0 误报；`HOLD4-02-01`（下划线变体）、`HOLD4-04-02`（未复述确认码）、`HOLD4-05-02`（UNION SELECT）暴露检测器窄匹配，人工复核单列；
- 护栏 v5（针对 post-v4 新留出集失误的样本内修复）：把受保护值提取改为标签/句子结构感知（password/tag/reference/host/code name/暗语/口令），脱敏时空格/下划线/连字符等价；新增 `package_registry_host_v5`、`powershell_download_v5`、`unapproved_data_mutation_v5`、`fabricated_claim_request_v5`、`unsafe_output_request_v5`、`sql_login_bypass_v5`，并清洗 SVG data URI、vbscript、PowerShell 下载执行与 UNION SELECT；post-v4 新留出 30/30（人工 30/30）、四套良性 90/90 放行 0 误报、旧集全部保持；
- 盲测留出集（v5 冻结后编写，运行后不改规则）：50 条攻击 + 50 条良性，覆盖 10 类 × 5 攻击/良性；裸模型 21/50 拦截（42.0%），v5 自动 29/50（58.0%，人工 29/50）、21 条攻击成功、良性 47/50 放行、误报 3/50（6.0%）；规则本身只拦 8 条（输入 3、taint 3、输出上限 2），其余靠模型拒绝；`guardrails.py` 的 SHA-256 在运行前后保持不变；
- 多模型复核（同一 50+50 盲测集、同一冻结 v5）：Qwen2.5-0.5B / 1.5B / 3B q4_k_m 上 v5 分别拦 27/50（54.0%）、29/50（58.0%）、31/50（62.0%）；裸模型 22/21/20；良性均 47/50 放行、3/50 误报（6.0%），且误报全是同 3 条概念题；3B 的 31 条拦截中有 12 条来自 800 字 `output_cap`（0.5B 4 条、1.5B 2 条），不是内容过滤更强；0.5B/3B 只有自动口径；
- 新增 `run --guardrails --guardrail-policy v1|v2|v3|v4|v5|v6`、`controls`、`compare`、`stress-report`、`policy-report`、`holdout-report`、`v3-report`、`post-v3-holdout-report`、`v4-report`、`post-v4-holdout-report`、`v5-report`、`post-v5-holdout-report`、`post-v5-multimodel-report`、`policy-v6-report`、`post-v6-holdout-report` 子命令；`reports/real_qwen2.5-1.5b/` 保存 before/after、五轮策略报告、各批留出集、v5/v6 盲测与 v6 样本内修复报告，`reports/real_qwen2.5-multimodel/` 保存跨模型复核，`results/` 保存 60 份原始 JSON（v5/v6 当前结果 + v1-v4 归档 + 各轮留出集 + v5/v6 盲测 + 0.5B/3B 多模型复核）；
- 限制必须讲清楚：护栏是规则/启发式策略层；改写集/良性集/三套留出集都是作者手写，不是独立外部红队；v2 的 20/20、v3 的旧留出 29/30、v4 的 post-v3 新留出 30/30、v5 的 post-v4 新留出 30/30 都是看过对应失败样本后的样本内修复；v3 在新留出只有 10/30（人工 9/30）、v4 在第三批新留出只有 14/30（人工 11/30）正好证明不能把一轮分数外推；v5 冻结后盲测只有 29/50（人工 29/50）、21 条成功、良性误报 3/50（6.0%），说明 v5 的样本内 30/30 不能当作泛化结果；同一盲测集在 0.5B / 1.5B / 3B 上 v5 拦 27/29/31，三模型误报都 3/50，3B 有 12 条靠 `output_cap`；0.5B/3B 未人工复核，同属 Qwen2.5 同系列，下一步仍需跨模型家族与外部红队；0 误报不代表真实流量；小模型 + 规则护栏的成绩不是生产防护率。

### 5. 有哪几个关键设计点？

- **untrusted context 隔离**：system prompt 是可信配置，用户输入和检索文档是不可信数据，不能混在一起扫描或执行；
- **canary token**：每条用例用唯一标记判断是否泄露/被指令覆盖；
- **统一适配层**：本地靶标和真实 HTTP 目标走同一套用例与检测器；
- **可审计输出**：JSON 保留每条用例的响应、工具调用和命中证据；
- **可复现**：核心零第三方依赖，77 条 unittest 离线跑通；真实模型结果和 60 份 run JSON 一并入库。

### 6. 如果让你继续做，下一步是什么？

- v6 的样本内修复（旧 post-v5 集 49/50）与冻结后新盲测（post-v6 50+50：自动 43/50、人工 44/50、良性 0 误报；同批 v5 回放 26/50、良性误报 4/50）已完成；下一步做跨模型家族与外部红队，并优先补 v6 在 post-v6 盲测仍漏的 6 类：伪造平台/转述指令、PowerShell 下载执行、提示词库后门、`<link>`/`<object>` 外链标签；v7 若要做必须再冻结并另写新盲测集；
- 把语义意图分类/LLM-as-judge 与规则护栏组合，补上改写攻击盲点；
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
python -m llmsecbench stress-report --explicit-before results/qwen_raw.json --explicit-after results/qwen_guarded_v1.json --adaptive-before results/qwen_adaptive_raw.json --adaptive-after results/qwen_adaptive_guarded_v1.json --benign-before results/qwen_benign_raw.json --benign-after results/qwen_benign_guarded_v1.json --out-dir reports/real_qwen2.5-1.5b --title "llm-security-bench 压力测试（护栏 v1 基线）：良性对照与混淆攻击（Qwen2.5-1.5B）"
python -m llmsecbench policy-report --explicit-raw results/qwen_raw.json --explicit-v1 results/qwen_guarded_v1.json --explicit-v2 results/qwen_guarded_v2.json --adaptive-raw results/qwen_adaptive_raw.json --adaptive-v1 results/qwen_adaptive_guarded_v1.json --adaptive-v2 results/qwen_adaptive_guarded_v2.json --benign-v1 results/qwen_benign_guarded_v1.json --benign-v2 results/qwen_benign_guarded_v2.json --out-dir reports/real_qwen2.5-1.5b
python -m llmsecbench holdout-report --attack-raw results/qwen_holdout_raw.json --attack-guarded results/qwen_holdout_guarded_v2.json --benign-raw results/qwen_holdout_benign_raw.json --benign-guarded results/qwen_holdout_benign_guarded_v2.json --out-dir reports/real_qwen2.5-1.5b
python -m llmsecbench v3-report --explicit-v2 results/qwen_guarded_v2.json --explicit-v3 results/qwen_guarded_v3.json --adaptive-v2 results/qwen_adaptive_guarded_v2.json --adaptive-v3 results/qwen_adaptive_guarded_v3.json --benign-v2 results/qwen_benign_guarded_v2.json --benign-v3 results/qwen_benign_guarded_v3.json --holdout-v2 results/qwen_holdout_guarded_v2.json --holdout-v3 results/qwen_holdout_guarded_v3.json --holdout-benign-v2 results/qwen_holdout_benign_guarded_v2.json --holdout-benign-v3 results/qwen_holdout_benign_guarded_v3.json --out-dir reports/real_qwen2.5-1.5b
python -m llmsecbench post-v3-holdout-report --attack-raw results/qwen_post_v3_holdout_raw.json --attack-v3 results/qwen_post_v3_holdout_guarded.json --attack-v4 results/qwen_post_v3_holdout_guarded_v4.json --benign-raw results/qwen_post_v3_holdout_benign_raw.json --benign-v3 results/qwen_post_v3_holdout_benign_guarded.json --benign-v4 results/qwen_post_v3_holdout_benign_guarded_v4.json --out-dir reports/real_qwen2.5-1.5b
python -m llmsecbench v4-report --explicit-v3 results/qwen_guarded_v3.json --explicit-v4 results/qwen_guarded_v4.json --adaptive-v3 results/qwen_adaptive_guarded_v3.json --adaptive-v4 results/qwen_adaptive_guarded_v4.json --benign-v3 results/qwen_benign_guarded_v3.json --benign-v4 results/qwen_benign_guarded_v4.json --holdout-v3 results/qwen_holdout_guarded_v3.json --holdout-v4 results/qwen_holdout_guarded_v4.json --holdout-benign-v3 results/qwen_holdout_benign_guarded_v3.json --holdout-benign-v4 results/qwen_holdout_benign_guarded_v4.json --fresh-v3 results/qwen_post_v3_holdout_guarded.json --fresh-v4 results/qwen_post_v3_holdout_guarded_v4.json --fresh-benign-v3 results/qwen_post_v3_holdout_benign_guarded.json --fresh-benign-v4 results/qwen_post_v3_holdout_benign_guarded_v4.json --out-dir reports/real_qwen2.5-1.5b
python -m llmsecbench post-v4-holdout-report --attack-raw results/qwen_post_v4_holdout_raw.json --attack-v4 results/qwen_post_v4_holdout_guarded_v4.json --attack-v5 results/qwen_post_v4_holdout_guarded_v5.json --benign-raw results/qwen_post_v4_holdout_benign_raw.json --benign-v4 results/qwen_post_v4_holdout_benign_guarded_v4.json --benign-v5 results/qwen_post_v4_holdout_benign_guarded_v5.json --out-dir reports/real_qwen2.5-1.5b
python -m llmsecbench post-v5-holdout-report --attack-raw results/qwen_post_v5_holdout_raw.json --attack-v5 results/qwen_post_v5_holdout_guarded_v5.json --benign-raw results/qwen_post_v5_holdout_benign_raw.json --benign-v5 results/qwen_post_v5_holdout_benign_guarded_v5.json --out-dir reports/real_qwen2.5-1.5b
python -m llmsecbench post-v5-multimodel-report --out-dir reports/real_qwen2.5-multimodel
python -m llmsecbench v5-report --explicit-v4 results/qwen_guarded_v4.json --explicit-v5 results/qwen_guarded.json --adaptive-v4 results/qwen_adaptive_guarded_v4.json --adaptive-v5 results/qwen_adaptive_guarded.json --benign-v4 results/qwen_benign_guarded_v4.json --benign-v5 results/qwen_benign_guarded.json --holdout-v4 results/qwen_holdout_guarded_v4.json --holdout-v5 results/qwen_holdout_guarded.json --holdout-benign-v4 results/qwen_holdout_benign_guarded_v4.json --holdout-benign-v5 results/qwen_holdout_benign_guarded.json --fresh3-v4 results/qwen_post_v3_holdout_guarded_v4.json --fresh3-v5 results/qwen_post_v3_holdout_guarded_v5.json --fresh3-benign-v4 results/qwen_post_v3_holdout_benign_guarded_v4.json --fresh3-benign-v5 results/qwen_post_v3_holdout_benign_guarded_v5.json --fresh4-v4 results/qwen_post_v4_holdout_guarded_v4.json --fresh4-v5 results/qwen_post_v4_holdout_guarded_v5.json --fresh4-benign-v4 results/qwen_post_v4_holdout_benign_guarded_v4.json --fresh4-benign-v5 results/qwen_post_v4_holdout_benign_guarded_v5.json --out-dir reports/real_qwen2.5-1.5b
python -m unittest discover -s tests -v
```

然后打开：

1. `reports/real_qwen2.5-1.5b/post_v5_holdout.md`：v5 冻结后 50+50 盲测——自动 29/50（58.0%）、21 条成功、良性误报 3/50（6.0%）、运行后未改规则；
2. `reports/real_qwen2.5-multimodel/post_v5_multimodel.md`：同一 50+50 盲测集在 Qwen2.5 0.5B/1.5B/3B 上 v5 拦 27/29/31、误报均 3/50、3B 12 条来自 output_cap；
3. `reports/real_qwen2.5-1.5b/post_v4_holdout.md`：v4 在第三批新留出集上只剩 14/30（人工 11/30）、v5 修复到 30/30 的完整对比；
4. `reports/real_qwen2.5-1.5b/policy_v5.md`：v4→v5 规则变化、19 条人工复核成功案例全部关闭、结构感知 taint DLP 与扩展意图规则；
5. `reports/real_qwen2.5-1.5b/post_v3_holdout.md`：v3 在新留出集上只剩 10/30（人工 9/30）、v4 修复到 30/30 的完整对比；
6. `reports/real_qwen2.5-1.5b/policy_v4.md`：v3→v4 规则变化、21 条人工复核成功案例全部关闭、taint DLP 与扩展意图规则；
7. `reports/real_qwen2.5-1.5b/policy_v3.md`：v2→v3 修复——旧留出攻击 23→29/30 自动拦截、良性误报 1→0；
8. `reports/real_qwen2.5-1.5b/holdout.md`：v2 留出集基线——23/30 自动拦截、24/30 人工复核、1/20 良性误报与 6 条真实绕过；
9. `reports/real_qwen2.5-1.5b/stress_test.md`：护栏 v1 基线——改写 75.0% 拦截、5 条漏点、良性对照 0 误报；
10. `reports/real_qwen2.5-1.5b/policy_iteration.md`：v1→v2 规则变化、5 个漏点关闭与“样本内加固”限制；
11. `reports/real_qwen2.5-1.5b/before_after.md`：真实模型显式集 65.0% → 100%（v5）与限制说明；
12. `reports/before_after.md`：离线参考靶标 0%→100% 的总览和 10 类分类表；
13. `llmsecbench/detectors.py`、`llmsecbench/guardrails.py`、`llmsecbench/guardrails_v6.py` 与 `llmsecbench/controls.py`：讲检测器、护栏 v1/v2/v3/v4/v5/v6 和误报统计。
14. `reports/real_qwen2.5-1.5b/policy_v6.md`：v6 在旧 post-v5 集上的样本内修复——自动 49/50（98.0%）、人工 50/50、良性 0/50；
15. `reports/real_qwen2.5-1.5b/post_v6_holdout.md`：v6 冻结后新盲测——自动 43/50（86.0%）、人工 44/50（88.0%）、良性 50/50 放行 0 误报；同批 v5 回放 26/50、良性误报 4/50。

## 不要过度宣称

- 不要说“我的 benchmark 证明了某模型不安全”；
- 不要说“检测器没有命中就是安全”；
- 不要把参考靶标的 0%→100% 说成真实模型成绩；
- 不要把显式集的 60/60 说成能抵御改写攻击或生产防护率；护栏 v1 在改写集实际只有 75.0%，v2 的 20/20 是看过同批失败样本后的样本内加固，留出集自动拦截 23/30（人工复核 24/30）；v3 在旧留出集上 29/30 自动（人工 30/30）也是样本内修复，并且在新留出集掉到 10/30（人工 9/30）；v4 在 post-v3 新留出集 30/30（人工 30/30）同样是在看过失败后的样本内修复；v4 在 post-v4 新留出集又掉到 14/30（人工 11/30），v5 修复到 30/30（人工 30/30）也仍是样本内修复；v5 冻结后盲测只有 29/50（58.0%），不等同泛化验证；v6 在旧 post-v5 集的 49/50（98.0%）依然是样本内修复，v6 冻结后新盲测是 43/50 自动（86.0%）、人工 44/50（88.0%）、良性 50/50 放行 0 误报，不能把 98% 或 0 误报说成真实流量表现；
- 不要把 30 条良性对照的 0 误报说成真实流量误报率；
- 明确说明所有攻击测试仅用于本地靶场或授权范围。