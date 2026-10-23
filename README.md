# Keycloak OAuth2 (Authorization Code + PKCE)
[![](https://img.shields.io/badge/HyperPowered-Use%20the%20official%20repository-yellow?color=%23279BF8&cacheSeconds=3600)](https://maven.dev.hyperpowered.net/#/releases/balbucio/keycloakoauth/keycloak-oauth2-java/)

Biblioteca Java de autenticação **OAuth2/OIDC Authorization Code + PKCE** para Keycloak.
Abre o login no navegador do usuário, escuta o callback em `localhost`, troca o código por
tokens e cuida de **refresh**, **logout** e **descoberta OIDC**.

Voltada a **clientes públicos** — apps desktop, CLIs e serviços, sem `client_secret`.

- Authorization Code + **PKCE S256** obrigatório
- Callback **loopback** (`127.0.0.1`) com servidor que fica aberto entre logins
- **Descoberta OIDC** (`.well-known/openid-configuration`) com fallback para endpoints derivados
- **Refresh** de token (client público), com preservação de tokens omitidos na resposta
- **Logout** RP-initiated (`end_session_endpoint` + `id_token_hint`)
- **Validação de ID token** por claims (`iss`/`aud`/`exp`/`nonce`)
- `state` single-use com TTL e `nonce` por login
- **Java 8+**; API síncrona

---

## Pré-requisitos

- **JDK 8** (ou superior)
- **Maven 3.x**
- **Keycloak** rodando (ex.: `http://localhost:8080`) com um realm e um client configurado

---

## Configuração no Keycloak

1. Acesse o **Keycloak Admin** (ex.: `http://localhost:8080/admin`).
2. Crie ou escolha um **realm** (ex.: `myrealm`).
3. Em **Clients**, crie um client **público** (Client authentication: *off*):
   - **Valid redirect URIs**: exatamente a URL do callback, ex. `http://localhost:8765/callback`
   - **Web origins**: pode usar `+` se precisar de CORS.
4. Salve.

A `redirect_uri` usada na autorização e na troca de tokens é sempre
`http://localhost:{redirectPort}{redirectPath}` e precisa bater com o **Valid redirect URIs**.

## Uso

```java
KeycloakAuthConfig config = KeycloakAuthConfig.builder()
        .baseUrl("http://localhost:8080")
        .realm("myrealm")
        .clientId("meu-client")
        .redirectPort(8765)
        .scope("openid profile")
        .build();

try (KeycloakClient client = new KeycloakClient(config)) {
    // abre o navegador, espera o callback e troca o código por tokens
    Session session = client.login();

    if (session.getClaims() != null) {
        System.out.println("Logado como " + session.getClaims().getPreferredUsername());
    }

    if (session.expired()) {
        session.refresh();
    }

    // encerra a sessão SSO no navegador
    session.logout(null);
}
```

Para controlar o navegador por fora (ex.: abrir a URL numa janela própria), use
`beginLogin()`/`completeLogin()`:

```java
LoginFlow flow = client.beginLogin();          // sobe o loopback, gera state/nonce/PKCE
// abra flow.getUrl() por conta própria, então:
Session session = client.completeLogin(flow);  // valida state, troca código, valida ID token

TokenData tokens = client.refreshTokens(session.getTokens());       // renovação avulsa
UserInfo info = client.userinfo(session.getTokens().getAccessToken()); // perfil do usuário
String url = client.endSessionUrl(session.getTokens().getIdToken(), null);
```

### Configuração

| Parâmetro | Default | Descrição |
|---|---|---|
| `baseUrl` | `http://localhost:8080` | URL base do Keycloak |
| `realm` | `master` | Nome do realm |
| `clientId` | *(obrigatório)* | Client ID público no Keycloak |
| `scope` | `openid` | Escopos OAuth2 |
| `redirectPort` | `8765` | Porta do servidor loopback (`0` = porta efêmera por login) |
| `redirectPath` | `/callback` | Caminho do callback (deve casar com o client no Keycloak) |
| `httpTimeout` | 15s | Timeout das chamadas HTTP (token, userinfo, descoberta) |
| `callbackTimeout` | 5 min | Tempo máximo esperando o callback do navegador |
| `useDiscovery` | `true` | Descoberta OIDC; em falha cai nos endpoints derivados |
| `validateIdToken` | `true` | Valida claims do ID token (`iss`/`aud`/`exp`/`nonce`) |
| `idTokenLeeway` | 30s | Tolerância relógio na validação de `exp` |

Erros da API são **checked**: `KeycloakException` e subtipos (`TokenRejectedException`,
`AuthorizationRejectedException`, `InvalidIdTokenException`, `CallbackTimeoutException`,
`InvalidStateException`, `UserInfoException` etc.). Configuração inválida no `build()`
falha com `IllegalArgumentException`.

## Exemplo completo

Com o Keycloak local no ar (ver `examples/LoginExample.java`):

```bash
KEYCLOAK_BASE_URL=http://localhost:8080 \
KEYCLOAK_REALM=myrealm \
KEYCLOAK_CLIENT_ID=meu-client \
# compile com: mvn -q package -DskipTests  e rode a classe do exemplo pela IDE
```

O exemplo faz login, mostra claims, renova o token e encerra a sessão no navegador.

### Subir um Keycloak de teste (docker)

```bash
docker run --rm -p 8080:8080 \
  -e KEYCLOAK_ADMIN=admin -e KEYCLOAK_ADMIN_PASSWORD=admin \
  quay.io/keycloak/keycloak start-dev
```

Depois: criar o realm, criar um client **público** com redirect
`http://localhost:8765/callback` e criar um usuário de teste.

## Testes

```bash
mvn test
```

Unitários (PKCE RFC 7636, validação de ID token, endpoints derivados) e de integração com
MockWebServer (descoberta, troca de código, refresh, userinfo, callback loopback) — sem rede externa.

## Migração 1.x → 2.0.0

- **Nova API principal**: `KeycloakClient` + `Session` + `LoginFlow`. As classes
  `KeycloakAuthProvider`, `CallbackHandler` e `CallbackResult` continuam funcionando, mas estão
  `@Deprecated` (delegam à nova API); **remoção prevista na 3.0.0**.
- **`KeycloakAuthConfig.devMode` removido**: ele despejava o JSON bruto dos tokens na página de
  sucesso do callback (vazamento). Não há substituto.
- **`IdTokenData.getAud()` agora é `List<String>`** (antes `String` com só o primeiro audience);
  use `getFirstAudience()` para o comportamento antigo. `IdTokenData.fromJwt` lança
  `InvalidIdTokenException` em vez de retornar `null`.
- **`TokenData` ganhou** `sessionState`, `expiresAt`, `expired()` e `timeLeftSeconds()`.
- **Javalin removido** das dependências da lib: o callback usa o servidor HTTP do JDK
  (`com.sun.net.httpserver`). Se você usava Javalin por transitividade, declare-o no seu projeto.
- **`build()` valida** a configuração (`clientId` obrigatório, `baseUrl` http(s),
  `redirectPath` começando com `/`) e falha com `IllegalArgumentException`.

## Escopo

**v2:** o listado acima. **Futuro (sob decisão):** verificação de assinatura do ID token via
JWKS, API async e client confidencial. Decisões em `docs/DECISOES.md`; arquitetura em
`docs/ARQUITETURA.md`.

## Licença

MIT (ver `license.txt`).
