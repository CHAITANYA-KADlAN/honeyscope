FROM python:3.11-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt tabulate
COPY . .
ENV PYTHONPATH=/app
EXPOSE 8501
CMD ["sh", "-c", "[ -f data/raw/cowrie.json ] || python scripts/seed_demo_data.py; python src/etl.py && streamlit run src/dashboard.py --server.address=0.0.0.0"]
