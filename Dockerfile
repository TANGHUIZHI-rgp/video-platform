FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py .
COPY templates templates
COPY static static
RUN mkdir -p uploads \
 && useradd -m appuser \
 && chown -R appuser /app
USER appuser
ENV HOST=0.0.0.0
EXPOSE 5000
CMD ["python", "app.py"]