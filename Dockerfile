FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 BANK_DATA=/app/data
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt \
    && groupadd --gid 10001 bank && useradd --uid 10001 --gid 10001 --no-create-home bank \
    && mkdir -p /app/data && chown bank:bank /app/data
COPY bank/ bank/
COPY run.py .
USER bank
EXPOSE 8443
CMD ["python", "run.py", "--docker"]
