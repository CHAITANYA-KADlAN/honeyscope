FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 HONEYSCOPE_DATA_DIR=/app/data
WORKDIR /app
COPY pyproject.toml README.md ./
COPY honeyscope ./honeyscope
COPY .streamlit ./.streamlit
RUN pip install ".[dashboard,geo]" && useradd -m -u 1000 hs && mkdir -p /app/data && chown hs /app/data
USER hs
EXPOSE 8501
HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import urllib.request as u;u.urlopen('http://localhost:8501/_stcore/health')"
CMD ["python", "-m", "streamlit", "run", "honeyscope/dashboard.py", "--server.address=0.0.0.0", "--server.headless=true"]
