# NexaMart SQLi Range — application image (storefront, academy, collaborator, tests).
# Build context: the repository root (docker-compose.yml sets it), because the image also needs labs/ (the lab
# catalogue) and tests/. Inside the image everything lives under /srv: nexamart/, labs/, tests/, var/.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN useradd --create-home --uid 10001 nexamart
WORKDIR /srv

COPY services/nexamart/requirements.txt .
RUN pip install -r requirements.txt

COPY services/nexamart/nexamart ./nexamart
COPY labs ./labs
COPY tests ./tests
COPY docker-compose.yml ./
RUN mkdir -p /srv/var && chown -R nexamart:nexamart /srv/var

USER nexamart
EXPOSE 8000
CMD ["gunicorn", "--workers", "2", "--threads", "32", "--bind", "0.0.0.0:8000", "nexamart.wsgi:storefront_app()"]
