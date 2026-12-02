# ============================================================
# Dockerfile de la app VULNERABLE (objetivo del escaneo ZAP).
# Base Python 3.9 a propósito: es compatible con las versiones
# antiguas de Flask/Werkzeug/Jinja2 (A06) y el uso de una imagen
# vieja es en sí parte del hallazgo "contenedor inseguro".
# ============================================================
FROM python:3.9-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# Crea la base de datos de ejemplo (usuarios y comentarios)
RUN python create_db.py

EXPOSE 5000

# Sirve la app vulnerable para que ZAP la escanee.
CMD ["gunicorn", "--bind", "0.0.0.0:5000", "vulnerable_flask_app:app"]
