FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN groupadd -r labstore && useradd -r -g labstore -s /sbin/nologin labstore

WORKDIR /srv/lab-store
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY store.py .
COPY config ./config
COPY seed ./seed
RUN mkdir -p /var/log/lab-store && chown labstore:labstore /var/log/lab-store

USER labstore
EXPOSE 9000
CMD ["uvicorn", "store:app", "--host", "0.0.0.0", "--port", "9000", "--no-access-log", "--no-server-header"]
