# Análise de Segurança — `app_login.py`

## Visão geral

O arquivo `app_login.py` apresenta **duas vulnerabilidades críticas** e outras falhas graves que, combinadas, podem formar uma cadeia de ataque perigosa.

---

## 1. Vulnerabilidades identificadas

### A) Crítica — Path Traversal / Travessia de Diretório (`CWE-22`)

**Trecho vulnerável — linhas 22–25:**

```python
nome = request.args.get("arquivo")
return send_file("relatorios/" + nome)
```

O código concatena o nome do arquivo recebido pela URL diretamente ao caminho da pasta `relatorios/`, sem validar se o caminho final continua dentro desse diretório. Além disso, a rota não exige autenticação (`CWE-306`).

**Como poderia ser explorada (conceitualmente):**

Um atacante poderia informar um caminho absoluto ou sequências de navegação para diretórios superiores no parâmetro `arquivo`, tentando escapar da pasta `relatorios/` e ler arquivos que o processo Flask tenha permissão para acessar — por exemplo, arquivos de configuração ou o próprio código-fonte `app_login.py`.

**Impacto adicional:**

Se o parâmetro `arquivo` não for enviado, `nome` terá o valor `None`, e a concatenação poderá provocar um `TypeError`.

### B) Crítica — `debug=True` exposto em `0.0.0.0` (`CWE-489` / `CWE-94`)

**Trecho vulnerável — linha 28:**

```python
app.run(host="0.0.0.0", debug=True)
```

O servidor escuta em todas as interfaces de rede com o modo de depuração do Flask ativado.

**Como poderia ser explorada (conceitualmente):**

Ao provocar um erro não tratado — por exemplo, omitindo o parâmetro `arquivo` em `/download` — a aplicação pode revelar detalhes internos, como código, caminhos e pilha de execução.

Além disso, o console interativo de depuração do Werkzeug pode criar risco de **execução remota de código (RCE)** caso fique acessível e seja possível ultrapassar suas proteções.

### C) Alta — Hash `MD5` sem *salt* e credencial fraca no código (`CWE-328` / `CWE-759` / `CWE-798`)

**Trechos envolvidos — linhas 8–10 e 16.**

- **MD5** é um algoritmo antigo, rápido demais e inadequado para armazenamento de senhas.
- Não há **salt** — um valor aleatório e único adicionado ao processo de geração do hash —, então senhas iguais produzem o mesmo resultado.
- O hash salvo para `admin` corresponde a uma senha numérica extremamente comum e está fixo (*hardcoded*) no código-fonte.

**Como poderia ser explorada (conceitualmente):**

Se obtiver o código-fonte — por exemplo, por meio da vulnerabilidade de Path Traversal —, um atacante poderá tentar descobrir a senha original comparando o hash com tabelas pré-calculadas ou testando listas de senhas comuns (*password cracking*).

### D) Alta — `secret_key` fraca e fixa no código (`CWE-798` / `CWE-321`)

**Trecho vulnerável — linha 6:**

```python
app.secret_key = "123456"
```

A `secret_key` assina os cookies de sessão do Flask. Uma chave trivial e exposta no código pode permitir a falsificação de cookies de sessão, caso a aplicação utilize esses cookies para autenticação.

### E) Média — Comparação insegura e falta de sessão (`CWE-208`)

**Trechos envolvidos — linhas 18–19.**

A comparação com `==` não é feita em tempo constante. Em determinadas condições, diferenças no tempo de resposta poderiam teoricamente facilitar ataques de temporização (*timing attacks*).

Além disso, a rota `/login` não cria uma sessão para proteger rotas privadas, como `/download`.

> **Cadeia de ataque:** um invasor sem autenticação poderia explorar o Path Traversal em `/download` para ler `app_login.py`, descobrir a `secret_key` e o hash MD5 do usuário `admin` e tentar quebrar a senha offline.

---

## 2. Técnicas correspondentes no MITRE ATT&CK

| Falha | Técnica MITRE ATT&CK | Tática / Contexto |
|---|---|---|
| Path Traversal e Debug exposto | **`T1190` — Exploit Public-Facing Application** | *Initial Access*: exploração de falhas em aplicação web exposta. |
| Leitura de arquivos locais via Path Traversal | **`T1005` — Data from Local System** | *Collection*: acesso a arquivos sensíveis do servidor. |
| Segredo e hash fixos no código (`secret_key` / `USUARIOS`) | **`T1552.001` — Unsecured Credentials: Credentials In Files** | *Credential Access*: obtenção de credenciais armazenadas em arquivos. |
| Quebra do hash MD5 fraco | **`T1110.002` — Brute Force: Password Cracking** | *Credential Access*: descoberta offline da senha a partir do hash. |
| Forja de sessão com `secret_key` fraca | **`T1550` — Use Alternate Authentication Material** | Uso de material de autenticação alternativo, como uma sessão forjada. |
| Possível execução de código via debugger exposto | **`T1059` — Command and Scripting Interpreter** | *Execution*: execução de código no servidor. |

---

## 3. Código reescrito de forma segura

A versão abaixo corrige as falhas identificadas utilizando recursos do Flask, do Werkzeug e da biblioteca padrão do Python.

```python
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

# Hash forte com salt (gerado com werkzeug.security.generate_password_hash)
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
```

---

## 4. Notas para execução e produção

- Gere o `ADMIN_PASSWORD_HASH` fora do código utilizando `werkzeug.security.generate_password_hash("sua_senha_forte")`.
- Gere o `FLASK_SECRET_KEY` com `secrets.token_hex(32)`.
- Em produção, execute a aplicação com um servidor WSGI, como Gunicorn ou Waitress, atrás de HTTPS.
- Adicione limite de tentativas de login (*rate limiting*).
- O `app_login.py` original não foi alterado no disco, preservando o material de estudo.

### Por que usar três verificações no download?

O código combina:

1. `Path(nome).name != nome`: rejeita nomes que contenham caminhos ou diretórios.
2. `is_relative_to(...)`: verifica se o caminho resolvido permanece dentro do diretório permitido.
3. `send_from_directory(...)`: utiliza um recurso do Flask/Werkzeug que reforça a proteção contra Path Traversal.

Essa combinação é um exemplo de **defesa em profundidade**: várias camadas de proteção reduzem a possibilidade de uma única falha permitir acesso indevido.

---

## Conclusão

A análise mostra como falhas aparentemente independentes podem se combinar e aumentar o impacto de um ataque. O Path Traversal pode expor o código-fonte; credenciais e segredos armazenados nesse código podem facilitar o comprometimento de contas ou sessões; e o modo de depuração exposto pode revelar informações internas e ampliar os riscos.

A correção exige proteger o acesso aos arquivos, exigir autenticação nas rotas privadas, armazenar segredos fora do código, utilizar hashes apropriados para senhas e desativar o modo de depuração em ambientes expostos.




