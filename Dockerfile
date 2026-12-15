FROM python:3.15.3-slim
WORKDIR /app
RUN groupadd --system sentinel && useradd --system --gid sentinel --home-dir /app sentinel \
    && mkdir -p /app/data && chown sentinel:sentinel /app/data
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY main.py config.json ./
RUN python -c 'import json; p="config.json"; c=json.load(open(p)); c["bind"]="0.0.0.0"; open(p,"w").write(json.dumps(c))'
USER sentinel
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
EXPOSE 8080
CMD ["python", "main.py", "serve"]
