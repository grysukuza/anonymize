# Build from the repository root so the anonymize_data package is in context:
#   docker build -f presidio_service/Dockerfile -t presidio-service .
FROM python:3.11-slim

# Install system dependencies
RUN apt-get update \
    && apt-get install -y --no-install-recommends gcc \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Install Python dependencies
COPY presidio_service/requirements.txt .
RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir -r requirements.txt \
    && python -m spacy download en_core_web_lg

# Copy application code (app.py imports the anonymize_data package)
COPY anonymize_data/ ./anonymize_data/
COPY presidio_service/app.py .
COPY presidio_service/security_config.py .
COPY presidio_service/throttle.py .
COPY presidio_service/templates/ ./templates/

# Run as an unprivileged user.
RUN useradd --create-home --uid 10001 app
# By number, so an orchestrator can check that the image does not run as root.
USER 10001

# Expose port
EXPOSE 5000

# --preload imports the app once before forking, so both workers share one
# loaded copy of the spaCy model instead of each loading their own.
CMD ["gunicorn", "--preload", "-w", "2", "--timeout", "120", "-b", "0.0.0.0:5000", "app:app"]
