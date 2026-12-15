FROM python:3.13-slim

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY bifrost_mcp ./bifrost_mcp

ENTRYPOINT ["python", "-m", "bifrost_mcp", "--state-dir", "/state"]
CMD ["serve", "--bind", "0.0.0.0"]
