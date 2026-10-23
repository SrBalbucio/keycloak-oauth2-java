# Arquitetura — keycloak-oauth2-java

Lib Java de **OAuth2/OIDC (Authorization Code + PKCE)** para Keycloak, voltada a aplicações
desktop (cliente público, sem `client_secret`): login no navegador, callback loopback, troca
de código, refresh, logout (RP-initiated), userinfo e descoberta OIDC.

Documentação de uso: `README.md`. Decisões: `docs/DECISOES.md`.
Biblioteca irmã em Rust: `keycloak-oauth2-rust` (mesmos conceitos, outra linguagem).

---

## Módulos (pacote `balbucio.keycloakoauth`)

| Classe | Responsabilidade |
|---|---|
| `KeycloakAuthConfig` | Configuração (`baseUrl`, `realm`, `clientId`, escopo, porta/path, timeouts, flags) e validação no `build()`. |
| `Endpoints` | URLs OIDC — derivadas de `baseUrl`/`realm` (fallback) ou vindas da descoberta. |
| `OidcDiscovery` | Fetch/cache do `.well-known/openid-configuration` do realm. |
| `PkceUtil` | Geração de `code_verifier` e `code_challenge` S256 (vetores do RFC 7636 em teste). |
| `CallbackServer` | Servidor loopback (`com.sun.net.httpserver`, `127.0.0.1`), páginas HTML de sucesso/erro, fila de callbacks e draining de órfãos. |
| `TokenData` | Tokens (access/refresh/id, `expiresIn`, `expiresAt` calculado, `sessionState`). |
| `IdTokenData` | Decodificação e validação de claims do ID token (`iss`/`aud`/`exp`/`nonce`/`azp`), com `extra` e `realm_access`. |
| `UserInfo` | Perfil tipado do endpoint `userinfo`, com `extra`. |
| `KeycloakClient` | Orquestra `beginLogin`/`completeLogin`/`login`, troca de código, refresh, logout; devolve `Session`. |
| `Session` / `LoginFlow` | Sessão do consumidor (`refresh`, `expired`, `logout`) e fluxo iniciado (URL + `redirect_uri` efetivo). |
| `KeycloakException` (+ subtipos) | Erros checked tipados (`TokenRejected`, `AuthorizationRejected`, `InvalidIdToken`, `CallbackTimeout` etc.). |

Legados da 1.x (`KeycloakAuthProvider`, `CallbackHandler`, `CallbackResult`) são
`@Deprecated` desde a 2.0.0 e delegam ao `KeycloakClient`; remoção prevista na 3.0.0 (D-012).

## Fluxo de login

```
beginLogin()                 completeLogin(flow)
  │                            │
  │ endpoints() ── descoberta? │ laço (fila até callbackTimeout):
  │   ├─ cache                 │  path errado      → 404, continua
  │   └─ falha → derivados     │  error do IdP     → página de erro + AuthorizationRejectedException
  │ state/nonce/verifier novos │  state inválido   → página invalid_state, continua (não consome)
  │ pending = {state, verifier,│  code + state ok  → página de sucesso, troca o código
  │            TTL 10 min}     │                    └─ POST token (grant_type=authorization_code,
  │ servidor loopback aberto   │                       code_verifier, redirect_uri, client_id)
  │ URL de autorização         │ ID token presente → decodifica + valida claims (iss/aud/exp/nonce)
  ▼                            ▼
LoginFlow { url, redirectUri }  Session { tokens, claims }
```

- `login()` = `beginLogin` + abrir navegador (`java.awt.Desktop`) + `completeLogin`.
- O servidor de callback **fica aberto** entre logins (D-010), preso a `127.0.0.1`.
- `state` é single-use com TTL (D-008); requests órfãos são drenados no próximo login.
- Porta `0` → porta efêmera por login (útil em testes; `LoginFlow.redirectUri` sempre reflete a porta real).

## Renovação e encerramento

- `Session.refresh()` → `grant_type=refresh_token` (client público: só `client_id`); preserva
  `refreshToken`/`idToken` antigos se a resposta omitir (D-011).
- `Session.logout()` → abre o navegador no `end_session_endpoint` com `id_token_hint`
  (e `post_logout_redirect_uri` opcional). `KeycloakClient.endSessionUrl(...)` expõe a URL para fluxos custom.

## HTTP

- OkHttp com timeout configurável (`httpTimeout`) para token/userinfo/descoberta.
- Callback com o servidor HTTP do JDK, threads daemon nomeadas; API síncrona (D-002).

## Segurança (resumo)

- Somente cliente público com PKCE S256 (D-003); nenhum segredo na lib.
- Tokens não são persistidos pela lib (D-006).
- ID token validado por claims na origem direta do token endpoint (D-005); JWKS é feature futura.
- Callback preso a loopback; state single-use com TTL; `nonce` ligando login ↔ ID token.
