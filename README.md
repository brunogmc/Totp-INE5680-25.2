
# Cloud 2FA AES-GCM Starter (Python)

Implementação para a tarefa prática:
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
# 1. Registrar usuário (cria TOTP secret e retorna URL otpauth:// para cadastrar no app)
python client/cli.py register --username joao --password 123456

# 2. Mostrar o QR em ASCII (opcional) e salvar PNG em 'joao_totp.png'
python client/cli.py show-qr --username joao --outfile joao_totp.png

# 3. Login passo 1 (senha) — retorna um challenge_id e salva automaticamente
python client/cli.py login-pw --username joao --password 123456

# 4. Login passo 2 (TOTP) — use o challenge_id retornado no passo anterior
python client/cli.py login-totp --code 123456 
# 5. Criar arquivo de exemplo
echo "Este é um arquivo de teste para upload cifrado!" > exemplo.txt

# 6. Enviar arquivo cifrado (usa sessão salva automaticamente)
python client/cli.py upload --username joao --password 123456 --infile exemplo.txt --remote-name meus_dados.bin

# 7. Baixar arquivo cifrado (usa sessão salva automaticamente)
python client/cli.py download --username joao --password 123456 --remote-name meus_dados.bin --outfile baixado.txt

# 8. Visualizar conteúdo decifrado na tela (usa sessão salva automaticamente)
python client/cli.py show --username joao --password 123456 --remote-name meus_dados.bin

# 9. Logout (opcional - limpa a sessão salva)
python client/cli.py logout
```

### 4) Gerenciamento de sessão

**Sessão automática (recomendado)**
- Após fazer login, o `session_token` é salvo automaticamente em `.cloud2fa_session.json`
- Comandos subsequentes usam automaticamente o token salvo
- Funciona mesmo fechando e abrindo o terminal
- Use `python client/cli.py logout` para limpar a sessão

**Vantagens:**
- ✅ **Mais conveniente**: Não precisa passar `--session-token` a cada comando
- ✅ **Persistente**: Sessão mantida entre execuções do terminal
- ✅ **Seguro**: Token salvo localmente, não versionado no Git
- ✅ **Flexível**: Ainda pode usar `--session-token` manual se preferir

**Comandos disponíveis:**
```bash
# Login (salva automaticamente)
python client/cli.py login-pw --username joao --password 123456
python client/cli.py login-totp --code 123456 --challenge-id [CHALLENGE_ID]

# Upload/Download/Show (usa sessão salva automaticamente)
python client/cli.py upload --username joao --password 123456 --infile exemplo.txt --remote-name meus_dados.bin
python client/cli.py download --username joao --password 123456 --remote-name meus_dados.bin --outfile baixado.txt
python client/cli.py show --username joao --password 123456 --remote-name meus_dados.bin

# Logout (limpa sessão)
python client/cli.py logout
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
- **Salt** do KDF é armazenado **no arquivo cifrado** .
- Sem chaves fixas no código. Nenhuma chave/IV em variável global para decifragem.