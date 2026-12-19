AppSec Vulnerability Analysis And Fix



Analyzed app.py:L1-16

Analyzed persona.md:L1-29



\[app.py] Atue como um Especialista em AppSec. Leia o arquivo app.py nesta pasta. Identifique se existe alguma vulnerabilidade crítica, explique como um atacante poderia explorá-la, cite a técnica correspondente no MITRE ATTACK e reescreva o código corrigindo a falha de forma segura

> 

>



Sim, existe uma vulnerabilidade \*\*crítica\*\* em \[app.py]além de dois pontos importantes de melhoria de segurança.



\---



\### 1. Vulnerabilidade crítica: SQL Injection (`CWE-89`)



Nas linhas 7 e 9 de \[app.py]



```python

query = f"SELECT \* FROM usuarios WHERE username = '{usuario}' AND password = '{senha}'"

cursor.execute(query)

```



A consulta é montada juntando o texto digitado pelo usuário diretamente no comando SQL (via \*f-string\*). Quando você faz isso, o banco de dados não consegue separar o que é \*\*instrução\*\* do que é \*\*dado\*\*.



\#### Como um atacante poderia explorar (conceitualmente)

\* Em vez de informar um nome de usuário comum, um atacante pode inserir caracteres que têm significado especial em SQL — como aspas simples (para encerrar o texto antes da hora), operadores lógicos (para forçar a condição a ser sempre verdadeira) ou marcadores de comentário (para ignorar o restante da verificação, incluindo a senha).

\* Com a lógica da linha 13 (`if resultado:`), qualquer linha retornada já libera `"Acesso Permitido!"`. Na prática, isso permite \*\*burlar a autenticação\*\* (\*login bypass\*) e, dependendo do resto da aplicação, até consultar ou alterar dados que não deveriam estar acessíveis.



\---



\### 2. Técnica correspondente no MITRE ATT\&CK



\* \*\*Principal — `T1190`: Exploit Public-Facing Application\*\* (tática: \*Initial Access\* / Acesso Inicial)

&#x20; \* É a técnica do MITRE ATT\&CK que cobre a exploração de falhas em aplicações expostas — e \*\*SQL Injection\*\* é um dos vetores clássicos dessa técnica para ganhar acesso indevido ao sistema.

\* \*\*Secundária (relacionada às falhas abaixo) — `T1552.001`: Unsecured Credentials: Credentials In Files\*\*

&#x20; \* Se as senhas forem realmente guardadas em texto puro no arquivo `banco\_de\_dados.db`, qualquer pessoa que consiga ler esse arquivo obtém as credenciais diretamente.



\---



\### 3. Outras falhas encontradas



\* \*\*Senha em texto puro (`CWE-256` / `CWE-916`):\*\* a consulta compara `password = '{senha}'` diretamente. O correto é armazenar apenas um \*\*hash\*\* (uma "impressão digital" irreversível) gerado com \*salt\* (um valor aleatório único por usuário).

\* \*\*Uso de `SELECT \*`:\*\* traz todas as colunas da tabela sem necessidade. Pedir apenas os campos de autenticação reduz a exposição de dados em memória.

\* \*\*Fechamento da conexão:\*\* se ocorrer um erro no `cursor.execute()`, `conexao.close()` na linha 11 não será executado. No `sqlite3` do Python, usar `contextlib.closing(...)` garante o fechamento mesmo com exceção.



\---



\### 4. Código reescrito de forma segura



A versão abaixo corrige a injeção de SQL com \*\*consultas parametrizadas\*\* (o `?` faz o driver tratar a entrada sempre como dado, nunca como comando) e faz a validação de senha com `hashlib.scrypt` e `hmac.compare\_digest` — tudo usando apenas a biblioteca padrão do Python:



```python

import hashlib

import hmac

import sqlite3

from contextlib import closing





def gerar\_hash\_senha(senha: str, salt: bytes) -> bytes:

&#x20;   """Deriva um hash seguro da senha usando scrypt."""

&#x20;   return hashlib.scrypt(

&#x20;       senha.encode("utf-8"),

&#x20;       salt=salt,

&#x20;       n=2\*\*14,

&#x20;       r=8,

&#x20;       p=1,

&#x20;       dklen=32,

&#x20;   )





def fazer\_login(usuario: str, senha: str) -> str:

&#x20;   if not usuario or not senha:

&#x20;       return "Acesso Negado."



&#x20;   # Consulta parametrizada: impede que a entrada altere a estrutura do SQL

&#x20;   query = "SELECT password\_hash, salt FROM usuarios WHERE username = ?"



&#x20;   with closing(sqlite3.connect("banco\_de\_dados.db")) as conexao:

&#x20;       cursor = conexao.cursor()

&#x20;       cursor.execute(query, (usuario,))

&#x20;       resultado = cursor.fetchone()



&#x20;   if not resultado:

&#x20;       return "Acesso Negado."



&#x20;   hash\_salvo, salt = resultado

&#x20;   hash\_calculado = gerar\_hash\_senha(senha, salt)



&#x20;   # Comparação em tempo constante: dificulta ataques de temporização (timing attacks)

&#x20;   if hmac.compare\_digest(hash\_salvo, hash\_calculado):

&#x20;       return "Acesso Permitido!"



&#x20;   return "Acesso Negado."

```



> \*\*Observações práticas:\*\*

> - Essa versão espera que a tabela `usuarios` armazene `password\_hash` e `salt` como `BLOB` (`bytes`). Em sistemas reais, bibliotecas dedicadas como `argon2-cffi` ou `bcrypt` também são excelentes escolhas.

> - Se o código ficar exposto na web, vale ainda combinar isso com limite de tentativas (\*rate limiting\*) e tempo de resposta uniforme quando o usuário não existe (para evitar \*enumeração de usuários\*).

> - Não alterei o arquivo \[app.py](file:///c:/Cursos/Curso%20de%20Linux%20%20--%20%20Segurança/DioAgentSeguranca/dio-agent/agent/app.py) no disco para não sobrescrever seu arquivo de estudo sem confirmar.



Para se aprofundar no tema, vale explorar cursos e desafios práticos da área de Cibersegurança e AppSec na plataforma da DIO (especialmente sobre OWASP Top 10 e codificação segura).



Ficou claro por que o `?` resolve a falha de SQL Injection? Se quiser, posso atualizar o \[app.py](file:///c:/Cursos/Curso%20de%20Linux%20%20--%20%20Segurança/DioAgentSeguranca/dio-agent/agent/app.py) diretamente ou te mostrar como cadastrar o usuário gerando o `salt` e o `hash` corretamente.

