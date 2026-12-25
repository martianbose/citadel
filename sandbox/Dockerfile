FROM python:3.12-slim

RUN groupadd -r sandbox && useradd -r -g sandbox -s /usr/sbin/nologin sandboxuser

WORKDIR /app
RUN chown -R sandboxuser:sandbox /app

USER sandboxuser

CMD ["python3", "-c", "print('Citadel sandbox active. Isolated environment ready.')"]
