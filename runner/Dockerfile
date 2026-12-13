FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app ./app

RUN useradd --system --uid 10002 --no-create-home runner \
 && mkdir -p /data /textfile && chown runner /data /textfile
USER runner

# Listen on every container interface. RUNNER_BIND in .env only selects the host
# interface Docker publishes; binding 127.0.0.1 here would hide the port from Docker.
ENV RUNNER_PORT=8088

EXPOSE 8088
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD python -c "import os,urllib.request,sys; p=os.environ.get('RUNNER_PORT','8088'); sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:%s/healthz'%p, timeout=4).status==200 else 1)"

CMD ["sh", "-c", "exec uvicorn app.main:app --host 0.0.0.0 --port ${RUNNER_PORT:-8088} --no-access-log"]
