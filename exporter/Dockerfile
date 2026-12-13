FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY pyops_exporter ./pyops_exporter

# run as non-root; /data is the named volume for the month store
RUN useradd --system --uid 10001 --no-create-home exporter \
    && mkdir -p /data \
    && chown exporter:exporter /data
USER exporter

ENV EXPORTER_BIND=0.0.0.0 \
    EXPORTER_PORT=9877

EXPOSE 9877
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD python -c "import os,urllib.request,sys; p=os.environ.get('EXPORTER_PORT','9877'); sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:%s/metrics'%p, timeout=4).status==200 else 1)"

CMD ["python", "-m", "pyops_exporter"]
