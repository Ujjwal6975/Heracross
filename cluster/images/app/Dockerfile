# "Acme Corp": a small FICTIONAL company used as the Heracross lab workload.
# One image, four roles (web / api / auth / worker) picked by SERVICE_NAME.
FROM python:3.12-slim

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py .
COPY company ./company

EXPOSE 8000
CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8000"]
