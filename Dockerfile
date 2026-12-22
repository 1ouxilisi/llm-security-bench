# syntax=docker/dockerfile:1
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY . /app

RUN python -m llmsecbench validate \
    && python -m unittest discover -s tests -q \
    && python -m llmsecbench demo --out-dir reports

CMD ["python", "-m", "llmsecbench", "demo", "--out-dir", "reports"]