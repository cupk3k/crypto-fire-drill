FROM python:3.12-alpine
RUN apk add --no-cache openssl openssh-client
WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY agent agent
USER 65534
CMD ["python", "-m", "agent.main"]
