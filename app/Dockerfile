FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN groupadd -r appuser && useradd -r -g appuser -s /sbin/nologin appuser

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY shop.py bi.py ./
RUN chmod 0444 /app/shop.py /app/bi.py

USER appuser
EXPOSE 8000 8001
CMD ["uvicorn", "shop:app", "--host", "0.0.0.0", "--port", "8000"]
