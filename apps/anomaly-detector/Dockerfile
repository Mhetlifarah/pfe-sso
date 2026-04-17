FROM python:3.10-slim

WORKDIR /app

# Installer les dépendances système
RUN apt-get update && apt-get install -y \
    gcc \
    g++ \
    librdkafka-dev \
    && rm -rf /var/lib/apt/lists/*

# Installer les packages Python
RUN pip install --no-cache-dir \
    confluent-kafka==2.3.0 \
    numpy==1.24.3 \
    scikit-learn==1.3.0

COPY config.py .
COPY detector.py .
COPY train_model.py .
COPY test_scenarios.py .
COPY models/ ./models/

RUN mkdir -p /app/models /app/data /app/logs

CMD python train_model.py && python detector.py
