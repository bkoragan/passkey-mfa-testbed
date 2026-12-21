# Playwright image with a matching Chromium build preinstalled
FROM mcr.microsoft.com/playwright/python:v1.49.0-noble
WORKDIR /bench
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY *.py ./
ENTRYPOINT ["python"]
CMD ["bench.py", "--runs", "50", "--out", "/results"]
