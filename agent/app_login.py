import os
from functools import wraps
from pathlib import Path

from flask import Flask, abort, request, send_from_directory, session
from werkzeug.security import check_password_hash

app = Flask(__name__)

# Chave secreta lida do ambiente (nunca fixa no código)
secret_key = os.environ.get("FLASK_SECRET_KEY")
if not secret_key:
    raise RuntimeError("Defina a variável de ambiente FLASK_SECRET_KEY.")
app.secret_key = secret_key

# Proteções básicas para o cookie de sessão
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,   # impede leitura do cookie via JavaScript
    SESSION_COOKIE_SAMESITE="Lax",  # ajuda a mitigar CSRF
    SESSION_COOKIE_SECURE=True,     # exige HTTPS (em dev local sem HTTPS, ajuste via env)
)

# Diretório base resolvido para caminho absoluto
BASE_DIR = Path(__file__).resolve().parent
DIRETORIO_RELATORIOS = (BASE_DIR / "relatorios").resolve()

# Hash forte com salt (ex.: gerado com werkzeug.security.generate_password_hash)
admin_hash = os.environ.get("ADMIN_PASSWORD_HASH")
if not admin_hash:
    raise RuntimeError("Defina a variável de ambiente ADMIN_PASSWORD_HASH.")

USUARIOS = {
    "admin": admin_hash,
}


def login_requerido(funcao):
    """Impede acesso a rotas privadas sem sessão autenticada."""
    @wraps(funcao)
    def wrapper(*args, **kwargs):
        if "usuario" not in session:
            return "Não autorizado", 401
        return funcao(*args, **kwargs)
    return wrapper


@app.route("/login", methods=["POST"])
def login():
    usuario = request.form.get("usuario", "").strip()
    senha = request.form.get("senha", "")

    if not usuario or not senha:
        return "Usuário ou senha inválidos", 401

    hash_salvo = USUARIOS.get(usuario)

    # check_password_hash valida hash com salt e comparação em tempo constante
    if not hash_salvo or not check_password_hash(hash_salvo, senha):
        return "Usuário ou senha inválidos", 401

    # Limpa sessão anterior para evitar fixação de sessão (session fixation)
    session.clear()
    session["usuario"] = usuario
    return "Login realizado com sucesso"


@app.route("/download")
@login_requerido
def download():
    nome = request.args.get("arquivo", "")
    if not nome:
        abort(400, description="Parâmetro 'arquivo' é obrigatório.")

    # Defesa em profundidade: aceita apenas o nome simples do arquivo (sem pastas)
    if Path(nome).name != nome or nome in (".", ".."):
        abort(400, description="Nome de arquivo inválido.")

    caminho_alvo = (DIRETORIO_RELATORIOS / nome).resolve()
    if not caminho_alvo.is_relative_to(DIRETORIO_RELATORIOS) or not caminho_alvo.is_file():
        abort(404)

    # send_from_directory reforça a proteção contra Path Traversal
    return send_from_directory(DIRETORIO_RELATORIOS, nome, as_attachment=True)


if __name__ == "__main__":
    # Nunca use debug=True nem o servidor embutido do Flask em produção
    app.run(host="127.0.0.1", port=5000, debug=False)




'''
codigo antes da correção


import hashlib
from flask import Flask, request, send_file

app = Flask(__name__)
app.secret_key = "123456"

USUARIOS = {
    "admin": "e10adc3949ba59abbe56e057f20f883e"
}

@app.route("/login", methods=["POST"])
def login():
    usuario = request.form.get("usuario")
    senha = request.form.get("senha", "")
    hash_senha = hashlib.md5(senha.encode()).hexdigest()

    if USUARIOS.get(usuario) == hash_senha:
        return "Login realizado com sucesso"
    return "Usuário ou senha inválidos", 401

@app.route("/download")
def download():
    nome = request.args.get("arquivo")
    return send_file("relatorios/" + nome)

if __name__ == "__main__":
    app.run(host="0.0.0.0", debug=True)

'''