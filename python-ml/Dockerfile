# 1️⃣ Base image
FROM python:3.11-slim

# 2️⃣ Set working directory
WORKDIR /app

# 3️⃣ Salin requirements dulu (untuk memanfaatkan cache)
COPY requirements.txt /app/requirements.txt

# 4️⃣ Install dependencies, cache pip
RUN pip install --upgrade pip \
    && pip install --cache-dir=/root/.cache/pip -r requirements.txt

# 5️⃣ Salin seluruh source code
COPY . /app

# 6️⃣ Set environment Kafka
ENV KAFKA_TOPIC_IN="network-flows"
ENV KAFKA_TOPIC_OUT="detection-result"
ENV KAFKA_SERVER="kafka:29092"

# 7️⃣ Jalankan script
CMD ["python", "test2.py"]
