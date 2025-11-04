FROM python:3.11-slim

# Set the working directory
WORKDIR /app

# Create a non-root user
RUN useradd --create-home appuser
USER appuser

# Copy requirements and install dependencies
COPY --chown=appuser:appuser requirements.txt .
RUN pip install --no-cache-dir --user -r requirements.txt

# Copy the rest of the application
COPY --chown=appuser:appuser . .

# Add a healthcheck
HEALTHCHECK --interval=30s --timeout=10s --retries=3 \
  CMD python -c "import socket; s = socket.socket(); s.connect((\'localhost\', 80))" || exit 1

# Set the command to run the application
CMD ["python", "main.py"]