FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && useradd -m sentinel
COPY main.py config.json ./
RUN python -c 'import json; p="config.json"; c=json.load(open(p)); c["bind"]="0.0.0.0"; json.dump(c,open(p,"w"))' && mkdir data && chown sentinel data
USER sentinel
EXPOSE 8080
CMD ["python", "main.py", "serve"]
