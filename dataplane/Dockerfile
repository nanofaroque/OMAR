FROM python:3.12-slim

WORKDIR /app

# Wheels are vendored by scripts/vendor-wheels.sh so the image builds without
# network access to PyPI.
COPY requirements.txt .
COPY vendor ./vendor
RUN pip install --no-cache-dir --no-index --find-links=./vendor -r requirements.txt \
    && rm -rf ./vendor

COPY policy ./policy
COPY mcpwire ./mcpwire

CMD ["python", "-m", "policy.server"]
