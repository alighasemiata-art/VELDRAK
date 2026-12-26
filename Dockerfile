FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOST=0.0.0.0 PORT=8080 VELDRAK_DB=/app/data/veld.db VELDRAK_SECURE_COOKIE=1
WORKDIR /app
COPY . /app
RUN useradd --system --uid 10001 --create-home veldrak && mkdir -p /app/data && chown -R veldrak:veldrak /app
USER veldrak
EXPOSE 8080
VOLUME ["/app/data"]
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/api/health',timeout=3)" || exit 1
CMD ["python", "server.py"]
