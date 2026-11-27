FROM python:3.12-slim

WORKDIR /app

# Wheels are vendored (see ../dataplane/scripts/vendor-wheels.sh) so the image
# builds without network access to PyPI.
COPY requirements.txt .
COPY vendor ./vendor
RUN pip install --no-cache-dir --no-index --find-links=./vendor -r requirements.txt \
    && rm -rf ./vendor

COPY __init__.py __main__.py server.py web.py ./controlplane/
COPY pap/__init__.py pap/api.py pap/cedar.py pap/store.py ./controlplane/pap/
COPY pap/seed ./controlplane/pap/seed

EXPOSE 8090
CMD ["python", "-m", "controlplane"]
