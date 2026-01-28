FROM python:3.12-slim

WORKDIR /app

# Install dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application
COPY . .

# Create uploads/data directories
RUN mkdir -p static/data

# Initialize database
RUN python database.py

# Expose port
EXPOSE 5000

# Start command
CMD ["python", "app.py"]
