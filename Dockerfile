# ForensiX — optional container deployment (local use; bind loopback via compose/run flags)
FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
EXPOSE 8501
ENV FORENSIX_HOST=127.0.0.1 FORENSIX_PORT=8501
CMD ["python", "-m", "streamlit", "run", "app.py", "--server.address=127.0.0.1", "--server.port=8501", "--server.headless=true"]
