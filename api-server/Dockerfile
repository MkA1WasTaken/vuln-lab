# Python 3.14 on Debian 13 (trixie), both supported
FROM python:3.14-slim-trixie

RUN apt-get update && apt-get upgrade -y && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Install dependencies first, so this layer is cached between builds
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && pip uninstall -y pip

COPY app.py .

EXPOSE 5000
CMD ["python", "app.py"]
