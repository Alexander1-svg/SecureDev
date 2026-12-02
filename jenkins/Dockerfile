# ============================================================
# Imagen de Jenkins con el CLI de Docker instalado, para que el
# pipeline pueda ejecutar 'docker build' y 'docker run' (ZAP, app).
# ============================================================
FROM jenkins/jenkins:lts

USER root

# Instalar el cliente de Docker (el pipeline lo usa a través del
# socket montado en docker-compose.yml).
RUN apt-get update && \
    apt-get install -y docker.io && \
    rm -rf /var/lib/apt/lists/*

# Nota: el servicio se ejecuta como root (user: root en compose) para
# tener acceso al socket de Docker. En un entorno real se usaría un
# grupo 'docker' con el GID correcto en lugar de root.
