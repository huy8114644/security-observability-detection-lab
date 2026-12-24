FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml ./
COPY src ./src
COPY fixtures ./fixtures
RUN pip install --no-cache-dir .
EXPOSE 8000
CMD ["python", "-m", "http.server", "8000", "--directory", "/app/fixtures"]
