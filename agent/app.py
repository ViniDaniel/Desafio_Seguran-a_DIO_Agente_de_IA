'''import sqlite3

def fazer_login(usuario, senha):
    conexao = sqlite3.connect('banco_de_dados.db')
    cursor = conexao.cursor()

    query = f"SELECT * FROM usuarios WHERE username = '{usuario}' AND password = '{senha}'"

    cursor.execute(query)
    resultado = cursor.fetchone()
    conexao.close()

    if resultado:
        return "Acesso Permitido!"
    else:
        return "Acesso Negado."  '''

import hashlib
import hmac
import sqlite3
from contextlib import closing


def gerar_hash_senha(senha: str, salt: bytes) -> bytes:
    """Deriva um hash seguro da senha usando scrypt."""
    return hashlib.scrypt(
        senha.encode("utf-8"),
        salt=salt,
        n=2**14,
        r=8,
        p=1,
        dklen=32,
    )


def fazer_login(usuario: str, senha: str) -> str:
    if not usuario or not senha:
        return "Acesso Negado."

    # Consulta parametrizada: impede que a entrada altere a estrutura do SQL
    query = "SELECT password_hash, salt FROM usuarios WHERE username = ?"

    with closing(sqlite3.connect("banco_de_dados.db")) as conexao:
        cursor = conexao.cursor()
        cursor.execute(query, (usuario,))
        resultado = cursor.fetchone()

    if not resultado:
        return "Acesso Negado."

    hash_salvo, salt = resultado
    hash_calculado = gerar_hash_senha(senha, salt)

    # Comparação em tempo constante: dificulta ataques de temporização (timing attacks)
    if hmac.compare_digest(hash_salvo, hash_calculado):
        return "Acesso Permitido!"

    return "Acesso Negado."