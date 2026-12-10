FROM python:3.13-slim

RUN useradd --create-home --uid 10001 ledgerline
WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY ledgerline ./ledgerline
RUN pip install --no-cache-dir .

USER ledgerline
# Inside the container it listens on all interfaces; docker-compose.yml publishes it on 127.0.0.1 only.
ENV LEDGERLINE_HOST=0.0.0.0 LEDGERLINE_PORT=8000
EXPOSE 8000
CMD ["ledgerline"]
