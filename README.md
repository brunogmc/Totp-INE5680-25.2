
# Cloud 2FA AES-GCM Starter (Python)

Implementação de referência **mínima** para a tarefa prática:
- Servidor simulado de nuvem (FastAPI + SQLite)
- Cadastro com senha (hash forte) e **TOTP** (Google Authenticator compatível)
- Autenticação em 2 fatores: senha + TOTP
- **Cliente** que **deriva** a chave com **scrypt** (ou PBKDF2) e cifra com **AES-GCM**
- Upload/Download de **arquivos cifrados** (servidor nunca vê a chave)
- Decifragem e exibição local

> Requisitos citados: derivação de chaves (PBKDF2/Scrypt), cifragem autenticada (GCM), 2FA TOTP, servidor não guarda a chave, **salt pode ficar salvo**.

## Estrutura

```
cloud2fa_aesgcm_starter/
├─ server/
│  ├─ main.py
│  ├─ models.py
│  ├─ db.py
│  ├─ security.py
│  └─ storage/
├─ client/
│  └─ cli.py
├─ requirements.txt
└─ README.md
```

## Como rodar

### 1) Ambiente
```bash
python -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

### 2) Subir o servidor
```bash
uvicorn server.main:app --reload
```
O servidor expõe por padrão em `http://127.0.0.1:8000` e cria o banco `server/cloud.db` e a pasta `server/storage`.

### 3) Fluxo pelo cliente
Em outro terminal, ainda no venv:

```bash
# Registrar usuário (cria TOTP secret e retorna URL otpauth:// para cadastrar no app)
python client/cli.py register --username alice --password 123456

# Mostrar o QR em ASCII (opcional) e salvar PNG em 'alice_totp.png'
python client/cli.py show-qr --username alice --outfile alice_totp.png

# Login passo 1 (senha) — retorna um challenge_id
python client/cli.py login-pw --username alice --password 123456

# Login passo 2 (TOTP) — informe o código do Google Authenticator
python client/cli.py login-totp --username alice --code 123456

# Enviar arquivo cifrado (deriva chave via scrypt e cifra em AES-GCM localmente)
python client/cli.py upload --username alice --password 123456 --infile exemplo.txt --remote-name meus_dados.bin

# Baixar e decifrar localmente e mostrar conteúdo
python client/cli.py download --username alice --password 123456 --remote-name meus_dados.bin --outfile baixado.txt

# Apenas imprimir decifrado na tela (sem salvar)
python client/cli.py show --username alice --password 123456 --remote-name meus_dados.bin
```

> Observações
- **Servidor não armazena chaves/IV**. Guarda apenas: username, hash da senha + salt (para verificação), secret do TOTP (necessário por definição), e o **arquivo cifrado** como foi recebido (inclui nonce e salt do KDF no cabeçalho).
- **Cliente não persiste chave**. Deriva **em tempo de execução** com **scrypt** a cada operação.
- Cifragem autenticada: **AES-256-GCM** com **nonce aleatório de 12 bytes**.
- Formato do arquivo cifrado: `b"v1" || salt(16) || nonce(12) || ciphertext || tag(16)`.

## Endpoints úteis (Swagger)
Abra `http://127.0.0.1:8000/docs` após subir o servidor.

## Segurança e escolhas
- Hash de senha no servidor com **argon2** (poderia ser PBKDF2/Bcrypt).
- TOTP com **pyotp** e **otpauth://**. O servidor expõe a URL e também um QR gerado pelo cliente (para não guardar imagem no servidor).
- Derivação da **chave de cifragem** no cliente via **scrypt** com `N=2**14, r=8, p=1` (parâmetros podem ser ajustados).
- **Salt** do KDF é armazenado **no arquivo cifrado** (permitido pelo enunciado).
- Sem chaves fixas no código. Nenhuma chave/IV em variável global para decifragem.

Boa apresentação! :)
