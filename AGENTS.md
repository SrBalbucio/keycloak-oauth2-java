# AGENTS — keycloak-oauth2-java

Regras de trabalho para este repositório. Decisões detalhadas em `docs/DECISOES.md`.

## Idioma e commits

- Documentação, mensagens de erro e Javadoc em **pt-BR**; termos técnicos podem ficar em inglês.
- Commits curtos e imperativos, agrupando mudanças coesas.
- **Nunca** versionar segredos, tokens ou chaves.

## Build e qualidade (obrigatório antes de commit)

- `mvn -B verify`
- Itens públicos documentados com Javadoc.

## Arquitetura e segurança

- **Apenas cliente público OAuth2 (PKCE S256)** — não adicionar suporte a `client_secret` sem decisão nova em `docs/DECISOES.md`.
- **Sem armazenamento de tokens na lib** — a lib devolve `TokenData`/`Session`; persistência é responsabilidade do consumidor (storage seguro do SO no desktop).
- Validação de ID token por **claims** (iss/aud/exp/nonce) na v2; assinatura via JWKS é feature futura (D-005).
- **Baseline Java 8** — nada de records, `var`, text blocks ou APIs posteriores ao Java 8; bytecode major 52.
- Erros da API são **checked** (`KeycloakException`); config inválida é `IllegalArgumentException` no `build()` (D-012).
- `state` e `nonce` são single-use com TTL; não enfraquecer.
- Versionamento **semver**; mudanças que quebram API só em major. Legados 1.x são `@Deprecated` e só saem na 3.0.0.

## Testes

- Vetores de teste do RFC 7636 para PKCE não podem ser alterados.
- Testes de integração usam MockWebServer (OkHttp) — nada de rede externa real.
- A validação ponta a ponta contra Keycloak local é manual, via `examples/LoginExample.java` — roteiro no README.
