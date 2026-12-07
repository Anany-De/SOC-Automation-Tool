FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
COPY config ./config
COPY rules ./rules
COPY playbooks ./playbooks
RUN pip install --no-cache-dir . \
    && mkdir data \
    && chown 10001:10001 data
USER 10001:10001
EXPOSE 8080
ENTRYPOINT ["soc-auto", "serve", "--host", "0.0.0.0"]
