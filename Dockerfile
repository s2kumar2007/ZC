# CPU-only, no internet at runtime, env-var config. Adjust the CMD once adapter.py is wired to the broker kit.
FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml ./
COPY dwarpal ./dwarpal
COPY policies ./policies
RUN pip install --no-cache-dir .
ENV DWARPAL_POLICY=/app/policies/acme.yaml DWARPAL_AUDIT=/data/audit.jsonl DWARPAL_KEY=/data/audit.key
VOLUME /data
CMD ["python", "-m", "dwarpal.cli", "demo"]
