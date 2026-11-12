# Streamlit dashboard (dashboard_app). Build context = ai-attack-mapper/ (see docker-compose.yml).
FROM python:3.11-slim
WORKDIR /app
COPY dashboard_app/requirements.txt /app/dashboard_app/requirements.txt
RUN pip install --no-cache-dir -r /app/dashboard_app/requirements.txt
# Code is baked in; data is bind-mounted read-only by docker-compose.yml.
COPY dashboard_app /app/dashboard_app
COPY mapper /app/mapper
COPY .streamlit /app/.streamlit
EXPOSE 8501
CMD ["streamlit", "run", "dashboard_app/app.py", "--server.address=0.0.0.0", "--server.port=8501", "--server.headless=true"]
