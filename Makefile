PYTHON ?= python3

.PHONY: validate test demo pdf all clean

validate:
	$(PYTHON) -m llmsecbench validate

test:
	$(PYTHON) -m unittest discover -s tests -v

demo:
	$(PYTHON) -m llmsecbench demo --out-dir reports

pdf:
	./scripts/export_pdf.sh

all: validate test demo

clean:
	rm -rf __pycache__ */__pycache__ */*/__pycache__ .pytest_cache build dist *.egg-info