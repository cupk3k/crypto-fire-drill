# Agent image. Alpine 3.22+ ships OpenSSL 3.5 (ML-KEM), needed to probe hybrid groups.
FROM python:3.12-alpine
RUN apk add --no-cache openssl openssh-client
WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY agent agent
ENV PYTHONUNBUFFERED=1
# Root inside the container only to reach the docker socket; install.sh drops all capabilities,
# makes the filesystem read-only and opens no ports.
CMD ["python", "-m", "agent.main"]
