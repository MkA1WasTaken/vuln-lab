# Old, end-of-life base: Python 3.8 on Debian 10 (buster)
FROM python:3.8-slim-buster

WORKDIR /app

# Install dependencies first, so this layer is cached between builds
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app.py .

EXPOSE 5000
CMD ["python", "app.py"]
