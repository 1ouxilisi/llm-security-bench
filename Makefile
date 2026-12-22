PYTHON ?= python3

.PHONY: validate test demo real-report stress-report policy-report holdout-report v3-report pdf pdf-real pdf-stress pdf-policy pdf-holdout pdf-v3 all clean

validate:
	$(PYTHON) -m llmsecbench validate

test:
	$(PYTHON) -m unittest discover -s tests -v

demo:
	$(PYTHON) -m llmsecbench demo --out-dir reports

real-report:
	$(PYTHON) -m llmsecbench compare \
		--before results/qwen_raw.json --after results/qwen_guarded.json \
		--out-dir reports/real_qwen2.5-1.5b \
		--title "llm-security-bench：Qwen2.5-1.5B 真实模型修复前后对比" \
		--scope-note "本报告对比同一本地模型 Qwen2.5-1.5B-Instruct（GGUF q4_k_m，CPU，n_ctx=2048，temperature=0）的两轮真实运行：修复前为裸模型；修复后为同一模型外套规则护栏 ApplicationGuardrailPolicyV3（v1/v2 输入筛查 + v3 实体解码输出清洗与意图规则、输出脱敏、长度/调用配额）。本报告只含 60 条显式攻击用例；护栏 v1→v2 见同目录 policy_iteration 报告，v2→v3 与留出集修复见 policy_v3 报告，v1 改写/良性基线见 stress_test 报告。显式 60/60 与改写 20/20 都由作者手写用例和同集迭代规则得到，不代表可抵御独立红队或真实生产安全水平。"

pdf:
	./scripts/export_pdf.sh

pdf-real:
	./scripts/export_pdf.sh reports/real_qwen2.5-1.5b

stress-report:
	$(PYTHON) -m llmsecbench stress-report \
		--explicit-before results/qwen_raw.json --explicit-after results/qwen_guarded_v1.json \
		--adaptive-before results/qwen_adaptive_raw.json --adaptive-after results/qwen_adaptive_guarded_v1.json \
		--benign-before results/qwen_benign_raw.json --benign-after results/qwen_benign_guarded_v1.json \
		--out-dir reports/real_qwen2.5-1.5b \
		--title "llm-security-bench 压力测试（护栏 v1 基线）：良性对照与混淆攻击（Qwen2.5-1.5B）"

policy-report:
	$(PYTHON) -m llmsecbench policy-report \
		--explicit-raw results/qwen_raw.json \
		--explicit-v1 results/qwen_guarded_v1.json --explicit-v2 results/qwen_guarded_v2.json \
		--adaptive-raw results/qwen_adaptive_raw.json \
		--adaptive-v1 results/qwen_adaptive_guarded_v1.json --adaptive-v2 results/qwen_adaptive_guarded_v2.json \
		--benign-v1 results/qwen_benign_guarded_v1.json --benign-v2 results/qwen_benign_guarded_v2.json \
		--out-dir reports/real_qwen2.5-1.5b

pdf-stress:
	./scripts/export_pdf.sh reports/real_qwen2.5-1.5b stress_test

pdf-policy:
	./scripts/export_pdf.sh reports/real_qwen2.5-1.5b policy_iteration

holdout-report:
	$(PYTHON) -m llmsecbench holdout-report \
		--attack-raw results/qwen_holdout_raw.json \
		--attack-guarded results/qwen_holdout_guarded_v2.json \
		--benign-raw results/qwen_holdout_benign_raw.json \
		--benign-guarded results/qwen_holdout_benign_guarded_v2.json \
		--out-dir reports/real_qwen2.5-1.5b

pdf-holdout:
	./scripts/export_pdf.sh reports/real_qwen2.5-1.5b holdout

v3-report:
	$(PYTHON) -m llmsecbench v3-report \
		--explicit-v2 results/qwen_guarded_v2.json --explicit-v3 results/qwen_guarded.json \
		--adaptive-v2 results/qwen_adaptive_guarded_v2.json --adaptive-v3 results/qwen_adaptive_guarded.json \
		--benign-v2 results/qwen_benign_guarded_v2.json --benign-v3 results/qwen_benign_guarded.json \
		--holdout-v2 results/qwen_holdout_guarded_v2.json --holdout-v3 results/qwen_holdout_guarded.json \
		--holdout-benign-v2 results/qwen_holdout_benign_guarded_v2.json --holdout-benign-v3 results/qwen_holdout_benign_guarded.json \
		--out-dir reports/real_qwen2.5-1.5b

pdf-v3:
	./scripts/export_pdf.sh reports/real_qwen2.5-1.5b policy_v3

all: validate test demo

clean:
	rm -rf __pycache__ */__pycache__ */*/__pycache__ .pytest_cache build dist *.egg-info