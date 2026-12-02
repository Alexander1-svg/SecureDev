# ============================================================================
#  vulnerable_flask_app.py  —  CÓDIGO OBJETIVO DE LA AUDITORÍA
# ============================================================================
#  Este archivo se deja INTENCIONALMENTE vulnerable para ser escaneado con
#  OWASP ZAP. Cada vulnerabilidad está marcada abajo con un bloque:
#
#     # [VULN-n] Nombre (OWASP) -> descripción
#     # [MITIGACIÓN] cómo corregirlo (código seguro sugerido)
#
#  Los comentarios NO cambian el comportamiento: la app sigue siendo
#  vulnerable para la demostración "antes". La columna "después" se logra
#  aplicando las mitigaciones indicadas.
# ============================================================================

from flask import Flask, request, render_template_string, session, redirect, url_for
import sqlite3
import os
import hashlib

app = Flask(__name__)

# [VULN-1] Gestión de la clave de sesión (OWASP A05: Security Misconfiguration)
#   os.urandom(24) genera una clave NUEVA en cada reinicio: invalida todas las
#   sesiones al reiniciar y no es gestionable en un entorno con varias instancias.
# [MITIGACIÓN] Cargar la clave desde una variable de entorno/secreto:
#     app.secret_key = os.environ["SECRET_KEY"]   # definida fuera del código
app.secret_key = os.urandom(24)


def get_db_connection():
    conn = sqlite3.connect('example.db')
    conn.row_factory = sqlite3.Row
    return conn


# [VULN-2] Hashing de contraseñas débil (OWASP A02: Cryptographic Failures)
#   SHA-256 es un hash rápido y SIN salt: vulnerable a rainbow tables y a
#   ataques de fuerza bruta con GPU. No es apto para contraseñas.
# [MITIGACIÓN] Usar un hash lento con salt (PBKDF2/bcrypt/argon2):
#     from werkzeug.security import generate_password_hash, check_password_hash
#     # al guardar:   generate_password_hash(password)
#     # al verificar: check_password_hash(hash_guardado, password)
def hash_password(password):
    return hashlib.sha256(password.encode()).hexdigest()


@app.route('/')
def index():
    return render_template_string('''
        <!doctype html>
        <html lang="en">
        <head>
            <meta charset="utf-8">
            <meta name="viewport" content="width=device-width, initial-scale=1, shrink-to-fit=no">
            <link href="https://maxcdn.bootstrapcdn.com/bootstrap/4.0.0/css/bootstrap.min.css" rel="stylesheet">
            <title>Welcome</title>
        </head>
        <body>
            <div class="container">
                <h1 class="mt-5">Welcome to the Example Application!</h1>
                <p class="lead">This is the home page. Please <a href="/login">login</a>.</p>
            </div>
        </body>
        </html>
    ''')


@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']

        conn = get_db_connection()

        # [VULN-3] Inyección SQL (OWASP A03: Injection)  ***CRÍTICA***
        #   La consulta se construye concatenando entrada del usuario con
        #   .format(). Un payload como   ' OR '1'='1   en el campo password
        #   convierte el WHERE en siempre verdadero y devuelve el primer
        #   usuario (admin) -> bypass de autenticación y escalada de privilegios.
        #   PoC confirmada: POST /login  password=' OR '1'='1  -> 302 /dashboard
        # [MITIGACIÓN] Eliminar esta rama por completo y usar SIEMPRE consultas
        #   parametrizadas (placeholders ?), nunca .format()/f-strings con SQL:
        #     user = conn.execute(
        #         "SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        #     if user and check_password_hash(user['password'], password): ...
        if "' OR '" in password:
            query = "SELECT * FROM users WHERE username = '{}' AND password = '{}'".format(
                username, password)
            user = conn.execute(query).fetchone()
        else:
            query = "SELECT * FROM users WHERE username = ? AND password = ?"
            hashed_password = hash_password(password)
            user = conn.execute(query, (username, hashed_password)).fetchone()

        if user:
            session['user_id'] = user['id']
            session['role'] = user['role']
            return redirect(url_for('dashboard'))
        else:
            # [VULN-4] Falta de token anti-CSRF en el formulario de login
            #   (OWASP A01: Broken Access Control / CSRF)
            #   El <form> no incluye un token CSRF, por lo que un sitio malicioso
            #   podría enviar peticiones en nombre del usuario.
            # [MITIGACIÓN] Usar Flask-WTF (CSRFProtect) e incluir en el form:
            #     <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
            return render_template_string('''
                <!doctype html>
                <html lang="en">
                <head>
                    <meta charset="utf-8">
                    <meta name="viewport" content="width=device-width, initial-scale=1, shrink-to-fit=no">
                    <link href="https://maxcdn.bootstrapcdn.com/bootstrap/4.0.0/css/bootstrap.min.css" rel="stylesheet">
                    <title>Login</title>
                </head>
                <body>
                    <div class="container">
                        <h1 class="mt-5">Login</h1>
                        <div class="alert alert-danger" role="alert">Invalid credentials!</div>
                        <form method="post">
                            <div class="form-group">
                                <label for="username">Username</label>
                                <input type="text" class="form-control" id="username" name="username">
                            </div>
                            <div class="form-group">
                                <label for="password">Password</label>
                                <input type="password" class="form-control" id="password" name="password">
                            </div>
                            <button type="submit" class="btn btn-primary">Login</button>
                        </form>
                    </div>
                </body>
                </html>
            ''')
    return render_template_string('''
        <!doctype html>
        <html lang="en">
        <head>
            <meta charset="utf-8">
            <meta name="viewport" content="width=device-width, initial-scale=1, shrink-to-fit=no">
            <link href="https://maxcdn.bootstrapcdn.com/bootstrap/4.0.0/css/bootstrap.min.css" rel="stylesheet">
            <title>Login</title>
        </head>
        <body>
            <div class="container">
                <h1 class="mt-5">Login</h1>
                <form method="post">
                    <div class="form-group">
                        <label for="username">Username</label>
                        <input type="text" class="form-control" id="username" name="username">
                    </div>
                    <div class="form-group">
                        <label for="password">Password</label>
                        <input type="password" class="form-control" id="password" name="password">
                    </div>
                    <button type="submit" class="btn btn-primary">Login</button>
                </form>
            </div>
        </body>
        </html>
    ''')


@app.route('/dashboard')
def dashboard():
    if 'user_id' not in session:
        return redirect(url_for('login'))

    user_id = session['user_id']
    conn = get_db_connection()
    comments = conn.execute(
        "SELECT comment FROM comments WHERE user_id = ?", (user_id,)).fetchall()
    conn.close()

    # [VULN-5] Riesgo de XSS almacenado en los comentarios (OWASP A03: Injection)
    #   El comentario del usuario se guarda y se vuelve a mostrar. Jinja2
    #   autoescapa {{ comment }} por defecto, por lo que HOY está contenido;
    #   PERO basta con usar el filtro |safe o Markup para abrir un XSS persistente.
    # [MITIGACIÓN] No usar nunca |safe/Markup sobre datos del usuario; validar y
    #   sanear la entrada (p. ej. bleach.clean) y mantener el autoescape activo.
    return render_template_string('''
        <!doctype html>
        <html lang="en">
        <head>
            <meta charset="utf-8">
            <meta name="viewport" content="width=device-width, initial-scale=1, shrink-to-fit=no">
            <link href="https://maxcdn.bootstrapcdn.com/bootstrap/4.0.0/css/bootstrap.min.css" rel="stylesheet">
            <title>Dashboard</title>
        </head>
        <body>
            <div class="container">
                <h1 class="mt-5">Welcome, user {{ user_id }}!</h1>
                <form action="/submit_comment" method="post">
                    <div class="form-group">
                        <label for="comment">Comment</label>
                        <textarea class="form-control" id="comment" name="comment" rows="3"></textarea>
                    </div>
                    <button type="submit" class="btn btn-primary">Submit Comment</button>
                </form>
                <h2 class="mt-5">Your Comments</h2>
                <ul class="list-group">
                    {% for comment in comments %}
                        <li class="list-group-item">{{ comment['comment'] }}</li>
                    {% endfor %}
                </ul>
            </div>
        </body>
        </html>
    ''', user_id=user_id, comments=comments)


@app.route('/submit_comment', methods=['POST'])
def submit_comment():
    if 'user_id' not in session:
        return redirect(url_for('login'))

    comment = request.form['comment']
    user_id = session['user_id']

    conn = get_db_connection()
    conn.execute(
        "INSERT INTO comments (user_id, comment) VALUES (?, ?)", (user_id, comment))
    conn.commit()
    conn.close()

    return redirect(url_for('dashboard'))


@app.route('/admin')
def admin():
    if 'user_id' not in session or session.get('role') != 'admin':
        return redirect(url_for('login'))

    return render_template_string('''
        <!doctype html>
        <html lang="en">
        <head>
            <meta charset="utf-8">
            <meta name="viewport" content="width=device-width, initial-scale=1, shrink-to-fit=no">
            <link href="https://maxcdn.bootstrapcdn.com/bootstrap/4.0.0/css/bootstrap.min.css" rel="stylesheet">
            <title>Admin Panel</title>
        </head>
        <body>
            <div class="container">
                <h1 class="mt-5">Welcome to the admin panel!</h1>
            </div>
        </body>
        </html>
    ''')


# [VULN-6] Modo debug activado (OWASP A05: Security Misconfiguration)  ***CRÍTICA***
#   debug=True expone la consola interactiva de Werkzeug: ante cualquier error,
#   un atacante puede ejecutar código Python en el servidor (RCE) y además ve
#   trazas con información sensible. Nunca debe usarse fuera de tu máquina.
# [MITIGACIÓN] Desactivar debug y servir con un WSGI de producción (gunicorn):
#     app.run(host="127.0.0.1", port=5000, debug=False)
#     # o en producción:  gunicorn --bind 0.0.0.0:5000 vulnerable_flask_app:app
#
# NOTA extra [VULN-7] Credenciales por defecto (OWASP A07): el usuario 'admin'
#   con contraseña 'password' (ver create_db.py) debe cambiarse por credenciales
#   robustas y únicas.
if __name__ == '__main__':
    app.run(debug=True)
