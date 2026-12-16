# BiniTech Auth

Serviço de autenticação reutilizável, com repositório, build, testes e deploy próprios. Java 21 e Spring Boot. Não depende do código nem do JAR do PDV.

## Arquitetura hexagonal

```text
src/main/java/com/binitech/auth/
├── domain/                         Identidade, sessões, claims e erros (Java puro)
├── application/
│   ├── ports/inbound/               Contrato AuthenticationUseCase
│   ├── ports/outbound/              Contratos de persistência, revogação, tokens e senhas
│   └── usecases/                    LoginUseCase (Java puro)
├── adapters/
│   ├── inbound/web/                 HTTP, validação de requisições e tradução de erros
│   └── outbound/
│       ├── persistence/             Adaptadores MongoDB e documentos de persistência
│       └── security/                JWT e Argon2 + pepper
└── config/                         Composição dos beans, relógio, segurança HTTP e CORS
```

As dependências apontam para dentro. Domínio e aplicação usam somente Java e portas. MongoDB, JWT e hashing implementam portas de saída. `BeanConfiguration` conecta as implementações. `AccountLifecycleUseCase` controla provisionamento idempotente, troca de senha, recuperação e revogação; os adaptadores executam atualizações atômicas em um único documento, compatíveis com MongoDB standalone.

`HexagonalArchitectureTest` compila o domínio com classpath vazio e depois compila a aplicação usando somente as classes do núcleo. Uma dependência de Spring, JWT, persistência ou de adaptadores no núcleo quebra o teste. Os testes de caso de uso usam portas simuladas; os testes HTTP e de fluxo exercitam a composição e os adaptadores de segurança.

## API para aplicações consumidoras

| Método e caminho | Entrada | Sucesso |
| --- | --- | --- |
| `POST /api/auth/login` | JSON `username`, `password`, `tenantId` opcional | 200, tokens e identidade |
| `POST /api/auth/login/two-factor` | JSON `challengeToken`, `code` (TOTP ou código de recuperação) | 200, tokens e identidade |
| `POST /api/auth/refresh` | JSON `refreshToken` | 200, novos tokens |
| `GET /api/auth/session` | `Authorization: Bearer <accessToken>` | 200, `userId`, `username`, `role`, `tenantId` |
| `POST /api/auth/logout` | `Authorization: Bearer <accessToken>` | 204 |
| `GET /api/auth/two-factor` | `Authorization: Bearer <accessToken>` | 200, `enabled`, `lockedUntil`, `recoveryCodesRemaining` |
| `POST /api/auth/two-factor/setup` | `Authorization: Bearer <accessToken>` | 200, `otpauthUri`, `algorithm`, `digits`, `period` |
| `POST /api/auth/two-factor/enable` | Bearer + JSON `code` | 200, `recoveryCodes` |
| `POST /api/auth/two-factor/recovery-codes` | Bearer + JSON `code` (TOTP ou recuperação) | 200, novos `recoveryCodes` |
| `POST /api/auth/two-factor/disable` | Bearer + JSON `code` (TOTP ou recuperação) | 204 |
| `POST /api/internal/identities/two-factor/reset` | `X-Auth-Service-Key` + JSON `identityId` | 200, `reset` |
| `POST /api/internal/identities/link` | `X-Auth-Service-Key` + JSON `identityId`, `ownerIdentityId`, `tenantId` | 204 |
| `POST /api/internal/identities/switch` | `X-Auth-Service-Key` + Bearer + JSON `identityId` | 200, tokens e identidade |
| `GET /actuator/health` | Nenhuma | 200 quando saudável |

Login e refresh retornam:

```json
{
  "accessToken": "<jwt>",
  "refreshToken": "<token opaco>",
  "username": "operador",
  "role": null,
  "tenantId": "<id da loja>"
}
```

Credenciais/sessões inválidas retornam 401, requisições inválidas retornam 400 e falhas de persistência retornam 503. As respostas HTTP não expõem senhas ou hashes. Sem `tenantId`, exatamente uma conta deve corresponder às credenciais. Cada aplicação aplica suas próprias permissões sobre a identidade retornada; `role` e `tenantId` são metadados de identidade, não autorização automática para todas as aplicações. Este serviço REST não implementa OAuth2/OIDC.

Aplicações podem consultar `/api/auth/session` pelo backend, sem receber segredos JWT ou credenciais de banco. Configure uma URL fixa e timeout, use HTTPS fora de desenvolvimento e rejeite a operação se a sessão não puder ser validada. CORS autoriza somente as origens configuradas e não substitui autorização de usuários.

## Segundo fator (TOTP)

TOTP conforme RFC 6238 com HMAC-SHA1 (padrão), HMAC-SHA256 ou HMAC-SHA512. A chave é gerada com `SecureRandom` no tamanho da saída do hash (20, 32 ou 64 bytes) e armazenada cifrada com AES-256-GCM, com chave derivada do `SECURITY_PEPPER` via HMAC-SHA256; um vazamento do banco não expõe as chaves 2FA. O algoritmo fica gravado junto com a chave de cada usuário, então trocar `AUTH_TOTP_ALGORITHM` só afeta novas ativações. O código é calculado com o contador `floor(epochSeconds / período)` em 8 bytes big-endian, HMAC com a chave e truncamento dinâmico (offset nos 4 bits finais do hash, 31 bits, módulo `10^dígitos`). A `otpauthUri` leva a chave em base32 para leitura por QR code. Google Authenticator, Microsoft Authenticator e Authy ignoram `algorithm=SHA256/SHA512` e calculam com SHA1, por isso o padrão é SHA1.

Ativação: `setup` gera uma chave pendente; `enable` confirma com um código válido. Com 2FA ativo, `login` responde 200 com `{"twoFactorRequired": true, "challengeToken", "expiresAt"}` em vez de tokens. O desafio vale 5 minutos, aceita 5 tentativas, é guardado apenas como SHA-256 e consumido uma única vez em `/login/two-factor`. Cada passo de tempo aceito é gravado (`totpLastCounter`), então um código não pode ser reutilizado. Troca de senha entre o login e o segundo fator invalida o desafio. Código errado em `/login/two-factor` ou `disable` retorna 422 `INVALID_TWO_FACTOR_CODE` com `remainingAttempts`. Na terceira falha seguida o usuário fica bloqueado por 1 hora: a resposta é 423 `TWO_FACTOR_LOCKED` com `lockedUntil` e a mensagem pronta para a tela, e enquanto durar o bloqueio o login com senha correta, a conclusão do segundo fator e o `disable` também retornam 423. Um código aceito zera o contador. Estado incompatível retorna 409 `TWO_FACTOR_CONFLICT`.

Códigos de recuperação: `enable` devolve 10 códigos `XXXXX-XXXXX` (alfabeto sem 0/O/1/I, cerca de 50 bits cada), exibidos uma única vez. O banco guarda apenas HMAC-SHA256 com chave derivada do `SECURITY_PEPPER`. Cada código substitui o TOTP uma vez no login, no `disable` ou em `recovery-codes`, é removido atomicamente ao ser usado e falhas contam para o mesmo bloqueio de 3 tentativas. `recovery-codes` gera um novo conjunto e invalida o anterior. O reset interno remove chave, códigos, contador e bloqueio de uma identidade para o administrador do PDV; o usuário pode ativar de novo em seguida.

## Várias lojas para a mesma pessoa

`link` cria, em outra loja, uma identidade ligada à principal (`ownerIdentityId`). A identidade ligada não tem senha, segundo fator nem contato de recuperação próprios e não aparece no login: senha, 2FA, recuperação e versão de sessão são sempre os da principal. `switch` troca a sessão atual por uma da outra identidade da mesma pessoa e encerra a anterior, então a regra de sessão única continua valendo entre as lojas. Se a loja da identidade principal for excluída (`purge-tenant`), uma das ligadas herda a credencial e as demais passam a apontar para ela.

## Persistência e compatibilidade

O Auth é o único dono do banco `binitech_auth`: `identities`, `refresh_tokens`, `revoked_tokens`, `two_factor_challenges` e controle da migração. Não acessa MongoDB ou Redis do PDV. Os IDs legados são preservados como texto, inclusive quando têm formato ObjectId. O PDV mantém seus vínculos e permissões locais; `role` não é uma autorização global e fica nulo para identidades migradas.

Cada refresh é consumido atomicamente uma única vez. O logout invalida o access token apresentado e remove refresh tokens do usuário/tenant; outros access tokens continuam até expirar. Troca/redefinição de senha incrementa a versão de sessão na mesma atualização atômica do hash. O PDV consulta `/session` a cada requisição autenticada e verifica seu vínculo local; indisponibilidade do Auth falha de forma fechada.

Tokens de recuperação são armazenados somente como SHA-256 e consumidos atomicamente. O contato de recuperação legado é migrado explicitamente como `legacy-tenant-billing-contact`, não como e-mail pessoal verificado. O PDV permanece adaptador de entrega de e-mail; não escolhe o destinatário nem armazena o token. A identidade do administrador de plataforma é migrada com credencial gerenciada, sem sincronizar senhas no startup do PDV.

### API interna de ciclo de vida

Todos os `POST /api/internal/identities/{provision,change-password,recovery,reset-password,revoke}` exigem `X-Auth-Service-Key`. Tokens de usuário não concedem esse acesso. A chave é vinculada ao namespace `AUTH_APPLICATION_ID` (inicialmente `pdv`); operações de ciclo de vida filtram esse namespace. Não compartilhe essa chave com navegadores ou clientes não confiáveis. Novas aplicações precisam de uma política de cadastro/namespace e credenciais próprias antes de receber acesso administrativo.

O endpoint interno de recuperação retorna destinatário/token apenas ao adaptador de e-mail autenticado. A API pública do PDV nunca devolve esses dados. Não há callbacks nem destinatários arbitrários na solicitação de recuperação.

## Configuração

| Variável | Uso/padrão |
| --- | --- |
| `AUTH_MONGODB_URI` | Conexão MongoDB, obrigatória |
| `AUTH_MONGODB_DATABASE` | Banco exclusivo; `binitech_auth` |
| `AUTH_SERVICE_KEY` | Credencial interna, pelo menos 32 caracteres |
| `AUTH_APPLICATION_ID` | Namespace administrativo; `pdv` |
| `JWT_SECRET` | Chave exclusiva do Auth, pelo menos 32 bytes; não entregue ao PDV |
| `SECURITY_PEPPER` | Mesmo pepper dos hashes existentes; também deriva a chave que cifra os segredos TOTP |
| `JWT_ACCESS_EXPIRATION` | Validade em ms; `900000` |
| `JWT_REFRESH_EXPIRATION` | Validade em ms; `86400000` |
| `AUTH_TOTP_ALGORITHM` | `SHA1`, `SHA256` ou `SHA512`; `SHA1` |
| `AUTH_TOTP_DIGITS` | 6 a 8; `6` |
| `AUTH_TOTP_PERIOD` | Passo em segundos; `30` |
| `AUTH_TOTP_WINDOW` | Passos aceitos antes/depois do atual (0 a 5); `1` |
| `AUTH_TOTP_ISSUER` | Emissor exibido no autenticador; `BiniTech` |
| `AUTH_CORS_ALLOWED_ORIGINS` | Origens separadas por vírgula; `http://localhost:4200` |
| `PORT` | `8081` |

## Rodar localmente com Docker

```sh
cp .env.example .env
docker compose up --build
```

Antes de subir, troque no `.env` os três valores obrigatórios (`AUTH_SERVICE_KEY`, `JWT_SECRET` e `SECURITY_PEPPER`); `openssl rand -base64 48` gera um valor adequado para cada um. O compose sobe o MongoDB em `127.0.0.1:27019` e o serviço em `http://localhost:8081`. A porta do Mongo não conflita com a do compose do PDV.

## Deploy

```sh
railway up --project 0fb63aa2-ccbd-4dcb-a451-6324960b0b22 --environment production --service BiniTech-Auth --detach
```

Endpoint público: https://binitech-auth-production.up.railway.app.
