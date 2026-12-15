FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /srv
COPY requirements.txt .
# Extra root CAs for networks that inspect HTTPS (for example Zscaler). Any *.crt
# file in app/certs/ is added to the image's trust store so pip can verify pypi.org.
COPY certs/ /usr/local/share/ca-certificates/lab/
RUN update-ca-certificates
RUN pip install --no-cache-dir --cert /etc/ssl/certs/ca-certificates.crt -r requirements.txt
COPY quayside ./quayside
RUN useradd --uid 10001 --create-home quayside && mkdir -p /data && chown quayside /data
USER quayside
EXPOSE 8000
CMD ["gunicorn", "--bind", "0.0.0.0:8000", "--workers", "1", "--threads", "16", "--access-logfile", "-", "quayside.wsgi:application"]
