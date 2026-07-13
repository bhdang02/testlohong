# Base image CŨ cố ý (nhiều CVE tầng OS/Python runtime) để test image scanning
FROM python:3.7.2-slim

LABEL maintainer="security-test"
LABEL description="Intentionally vulnerable Flask app for scanner validation. DO NOT use in production."

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app.py .
COPY files ./files

# Cố ý chạy bằng root, không có HEALTHCHECK, không giới hạn resource
EXPOSE 5000
CMD ["python", "app.py"]
