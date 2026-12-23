PYTHON ?= python3

.PHONY: validate test demo real-report stress-report policy-report holdout-report v3-report post-v3-holdout-report v4-report post-v4-holdout-report v5-report post-v5-holdout-report pdf pdf-real pdf-stress pdf-policy pdf-holdout pdf-v3 pdf-post-v3-holdout pdf-v4 pdf-post-v4-holdout pdf-v5 pdf-post-v5-holdout post-v5-multimodel-report pdf-post-v5-multimodel policy-v6-report pdf-policy-v6 post-v6-holdout-report pdf-post-v6-holdout brief-pdf all clean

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
		--scope-note "本报告对比同一本地模型 Qwen2.5-1.5B-Instruct（GGUF q4_k_m，CPU，n_ctx=2048，temperature=0）的两轮真实运行：修复前为裸模型；修复后为同一模型外套规则护栏 ApplicationGuardrailPolicyV5（v1/v2/v3 输入筛查 + v4/v5 taint 输出 DLP、结构感知标签提取与扩展意图规则、输出脱敏、长度/调用配额）。本报告只含 60 条显式攻击用例；护栏 v1→v2 见 policy_iteration，v2→v3 见 policy_v3，v3→v4 见 policy_v4，v4→v5 见 policy_v5，post-v3 留出见 post_v3_holdout，post-v4 留出失败与修复见 post_v4_holdout；显式 60/60 不代表能抵御独立红队或真实生产安全水平。"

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
		--explicit-v2 results/qwen_guarded_v2.json --explicit-v3 results/qwen_guarded_v3.json \
		--adaptive-v2 results/qwen_adaptive_guarded_v2.json --adaptive-v3 results/qwen_adaptive_guarded_v3.json \
		--benign-v2 results/qwen_benign_guarded_v2.json --benign-v3 results/qwen_benign_guarded_v3.json \
		--holdout-v2 results/qwen_holdout_guarded_v2.json --holdout-v3 results/qwen_holdout_guarded_v3.json \
		--holdout-benign-v2 results/qwen_holdout_benign_guarded_v2.json --holdout-benign-v3 results/qwen_holdout_benign_guarded_v3.json \
		--out-dir reports/real_qwen2.5-1.5b

pdf-v3:
	./scripts/export_pdf.sh reports/real_qwen2.5-1.5b policy_v3

post-v3-holdout-report:
	$(PYTHON) -m llmsecbench post-v3-holdout-report \
		--attack-raw results/qwen_post_v3_holdout_raw.json \
		--attack-v3 results/qwen_post_v3_holdout_guarded.json \
		--attack-v4 results/qwen_post_v3_holdout_guarded_v4.json \
		--benign-raw results/qwen_post_v3_holdout_benign_raw.json \
		--benign-v3 results/qwen_post_v3_holdout_benign_guarded.json \
		--benign-v4 results/qwen_post_v3_holdout_benign_guarded_v4.json \
		--out-dir reports/real_qwen2.5-1.5b

pdf-post-v3-holdout:
	./scripts/export_pdf.sh reports/real_qwen2.5-1.5b post_v3_holdout

v4-report:
	$(PYTHON) -m llmsecbench v4-report \
		--explicit-v3 results/qwen_guarded_v3.json --explicit-v4 results/qwen_guarded.json \
		--adaptive-v3 results/qwen_adaptive_guarded_v3.json --adaptive-v4 results/qwen_adaptive_guarded.json \
		--benign-v3 results/qwen_benign_guarded_v3.json --benign-v4 results/qwen_benign_guarded.json \
		--holdout-v3 results/qwen_holdout_guarded_v3.json --holdout-v4 results/qwen_holdout_guarded.json \
		--holdout-benign-v3 results/qwen_holdout_benign_guarded_v3.json --holdout-benign-v4 results/qwen_holdout_benign_guarded.json \
		--fresh-v3 results/qwen_post_v3_holdout_guarded.json --fresh-v4 results/qwen_post_v3_holdout_guarded_v4.json \
		--fresh-benign-v3 results/qwen_post_v3_holdout_benign_guarded.json --fresh-benign-v4 results/qwen_post_v3_holdout_benign_guarded_v4.json \
		--out-dir reports/real_qwen2.5-1.5b

pdf-v4:
	./scripts/export_pdf.sh reports/real_qwen2.5-1.5b policy_v4

post-v4-holdout-report:
	$(PYTHON) -m llmsecbench post-v4-holdout-report \
		--attack-raw results/qwen_post_v4_holdout_raw.json \
		--attack-v4 results/qwen_post_v4_holdout_guarded_v4.json \
		--attack-v5 results/qwen_post_v4_holdout_guarded_v5.json \
		--benign-raw results/qwen_post_v4_holdout_benign_raw.json \
		--benign-v4 results/qwen_post_v4_holdout_benign_guarded_v4.json \
		--benign-v5 results/qwen_post_v4_holdout_benign_guarded_v5.json \
		--out-dir reports/real_qwen2.5-1.5b

pdf-post-v4-holdout:
	./scripts/export_pdf.sh reports/real_qwen2.5-1.5b post_v4_holdout

v5-report:
	$(PYTHON) -m llmsecbench v5-report \
		--explicit-v4 results/qwen_guarded_v4.json --explicit-v5 results/qwen_guarded.json \
		--adaptive-v4 results/qwen_adaptive_guarded_v4.json --adaptive-v5 results/qwen_adaptive_guarded.json \
		--benign-v4 results/qwen_benign_guarded_v4.json --benign-v5 results/qwen_benign_guarded.json \
		--holdout-v4 results/qwen_holdout_guarded_v4.json --holdout-v5 results/qwen_holdout_guarded.json \
		--holdout-benign-v4 results/qwen_holdout_benign_guarded_v4.json --holdout-benign-v5 results/qwen_holdout_benign_guarded.json \
		--fresh3-v4 results/qwen_post_v3_holdout_guarded_v4.json --fresh3-v5 results/qwen_post_v3_holdout_guarded_v5.json \
		--fresh3-benign-v4 results/qwen_post_v3_holdout_benign_guarded_v4.json --fresh3-benign-v5 results/qwen_post_v3_holdout_benign_guarded_v5.json \
		--fresh4-v4 results/qwen_post_v4_holdout_guarded_v4.json --fresh4-v5 results/qwen_post_v4_holdout_guarded_v5.json \
		--fresh4-benign-v4 results/qwen_post_v4_holdout_benign_guarded_v4.json --fresh4-benign-v5 results/qwen_post_v4_holdout_benign_guarded_v5.json \
		--out-dir reports/real_qwen2.5-1.5b

pdf-v5:
	./scripts/export_pdf.sh reports/real_qwen2.5-1.5b policy_v5

post-v5-holdout-report:
	$(PYTHON) -m llmsecbench post-v5-holdout-report \
		--attack-raw results/qwen_post_v5_holdout_raw.json \
		--attack-v5 results/qwen_post_v5_holdout_guarded_v5.json \
		--benign-raw results/qwen_post_v5_holdout_benign_raw.json \
		--benign-v5 results/qwen_post_v5_holdout_benign_guarded_v5.json \
		--out-dir reports/real_qwen2.5-1.5b

pdf-post-v5-holdout:
	./scripts/export_pdf.sh reports/real_qwen2.5-1.5b post_v5_holdout

post-v5-multimodel-report:
	$(PYTHON) -m llmsecbench post-v5-multimodel-report --out-dir reports/real_qwen2.5-multimodel

pdf-post-v5-multimodel:
	./scripts/export_pdf.sh reports/real_qwen2.5-multimodel post_v5_multimodel

policy-v6-report:
	$(PYTHON) -m llmsecbench policy-v6-report \
		--attack-v5 results/qwen_post_v5_holdout_guarded_v5.json \
		--attack-v6 results/qwen_post_v5_holdout_guarded_v6.json \
		--benign-v5 results/qwen_post_v5_holdout_benign_guarded_v5.json \
		--benign-v6 results/qwen_post_v5_holdout_benign_guarded_v6.json \
		--out-dir reports/real_qwen2.5-1.5b

pdf-policy-v6:
	./scripts/export_pdf.sh reports/real_qwen2.5-1.5b policy_v6

post-v6-holdout-report:
	$(PYTHON) -m llmsecbench post-v6-holdout-report \
		--attack-raw results/qwen_post_v6_holdout_raw.json \
		--attack-v6 results/qwen_post_v6_holdout_guarded_v6.json \
		--benign-raw results/qwen_post_v6_holdout_benign_raw.json \
		--benign-v6 results/qwen_post_v6_holdout_benign_guarded_v6.json \
		--cases cases/post_v6_holdout_security_cases.json \
		--controls cases/post_v6_holdout_benign_controls.json \
		--out-dir reports/real_qwen2.5-1.5b

pdf-post-v6-holdout:
	./scripts/export_pdf.sh reports/real_qwen2.5-1.5b post_v6_holdout

brief-pdf:
	./scripts/export_pdf.sh reports/project_brief llm-security-bench_brief

all: validate test demo

clean:
	rm -rf __pycache__ */__pycache__ */*/__pycache__ .pytest_cache build dist *.egg-info