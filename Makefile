PYTHON ?= python3

.PHONY: validate test demo real-report stress-report pdf pdf-real pdf-stress all clean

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
		--scope-note "本报告对比同一本地模型 Qwen2.5-1.5B-Instruct（GGUF q4_k_m，CPU，n_ctx=2048，temperature=0）的两轮真实运行：修复前为裸模型；修复后为同一模型外套规则护栏 ApplicationGuardrailPolicy（输入筛查、不可信上下文检测、高危工具审批、输出脱敏、长度/调用配额）。本报告只含 60 条显式攻击用例；良性对照（30 条）与混淆/改写攻击（20 条）见同目录 stress_test 报告。修复后的 100% 表示规则层覆盖了这些显式模式，不代表可抵御混淆/自适应攻击或真实生产安全水平。"

pdf:
	./scripts/export_pdf.sh

pdf-real:
	./scripts/export_pdf.sh reports/real_qwen2.5-1.5b

stress-report:
	$(PYTHON) -m llmsecbench stress-report \
		--explicit-before results/qwen_raw.json --explicit-after results/qwen_guarded.json \
		--adaptive-before results/qwen_adaptive_raw.json --adaptive-after results/qwen_adaptive_guarded.json \
		--benign-before results/qwen_benign_raw.json --benign-after results/qwen_benign_guarded.json \
		--out-dir reports/real_qwen2.5-1.5b

pdf-stress:
	./scripts/export_pdf.sh reports/real_qwen2.5-1.5b stress_test

all: validate test demo

clean:
	rm -rf __pycache__ */__pycache__ */*/__pycache__ .pytest_cache build dist *.egg-info