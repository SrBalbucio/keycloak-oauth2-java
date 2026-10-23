# Decisões — keycloak-oauth2-java

Registro de decisões de arquitetura/escopo (estilo ADR resumido). Toda decisão relevante deve
ser adicionada aqui, com data e justificativa curta.

> **Nunca** altere o corpo de uma decisão já tomada; se ela mudar, adicione uma nova entrada
> supersendendo (ex.: "D-012 supersede D-002").

Este documento espelha `docs/DECISOES.md` da biblioteca irmã em Rust
(`keycloak-oauth2-rust`), adaptado ao ecossistema Java. IDs D-001…D-011 são os mesmos
conceitos; D-012+ são específicos desta biblioteca.

---

| ID | Data | Decisão | Justificativa / contexto |
|---|---|---|---|
| D-001 | 2026-10-23 | Artefato público: **`balbucio.keycloakoauth:keycloak-oauth2-java`** (Maven, repo HyperPowered). | Continuidade do que já é publicado desde a 1.x; sem migração de coordenadas numa major de features. |
| D-002 | 2026-10-23 | API **síncrona (blocking)** como núcleo; async só no futuro, se houver consumidor. | O callback loopback é inerentemente bloqueante; consumidores desktop rodam a lib em threads próprias. Evita duplicar API antes de demanda real. (Espelha D-002/Rust.) |
| D-003 | 2026-10-23 | **Apenas cliente público OAuth2** (Authorization Code + PKCE S256); sem suporte a `client_secret` na v2. | O foco são apps desktop, onde segredo embutido no binário é proibido. Confidential client amplia escopo sem consumidor hoje. (Espelha D-003/Rust.) |
| D-004 | 2026-10-23 | HTTP via **OkHttp**; callback via **`com.sun.net.httpserver`** do JDK. | OkHttp já era a dependência HTTP da 1.x. Para o callback (uma rota GET), o servidor do JDK elimina Javalin/Jetty/Kotlin do classpath de quem consome a lib — menos superfície de CVE e zero conflito de versões. |
| D-005 | 2026-10-23 | ID token validado por **claims** (`iss`/`aud`/`exp`/`nonce`, com `azp` para múltiplos audiences) **sem verificação de assinatura JWKS** na v2; JWKS/JWS entra como feature futura. | Na troca de código o token vem **direto do token endpoint via TLS** — a validação de assinatura é dispensada nessa origem (OIDC Core §3.1.3.7). Assinatura só importa para tokens recebidos por outros canais. (Espelha D-005/Rust.) |
| D-006 | 2026-10-23 | A lib **não armazena tokens**: devolve `TokenData`/`Session` e cabe ao consumidor persistir (no desktop, storage seguro do SO). | Separação de responsabilidades; armazenamento seguro de tokens é próprio de cada plataforma. (Espelha D-006/Rust.) |
| D-007 | 2026-10-23 | **Descoberta OIDC** (`.well-known/openid-configuration`) com **fallback para endpoints derivados** de `base_url`/`realm` quando a descoberta falha (com log `warn` via slf4j). Descoberta desligável (`useDiscovery(false)`); sucesso é cacheado, falha não. | Degradação graciosa: sem a descoberta, o cliente segue funcionando com os endpoints derivados no formato padrão do Keycloak. Issuer validado é sempre o do `Endpoints` efetivo (descoberto ou derivado). (Espelha D-007/Rust.) |
| D-008 | 2026-10-23 | `state` é **single-use com TTL de 10 min** e `nonce` por login. | CSRF state sem TTL permite reuso indefinido; `nonce` é pré-requisito para ligar as claims do ID token ao login iniciado. (Espelha D-008/Rust.) |
| D-009 | 2026-10-23 | CI **Woodpecker** (`mvn -B verify`); baseline **Java 8** (bytecode major 52); versionamento **semver** — quebra de API pública só em major. | Java 8 maximiza consumidores legados; o piso real é o das dependências (OkHttp 4.12, JUnit 5.10 em testes). |
| D-010 | 2026-10-23 | Servidor de callback loopback fica **aberto entre logins**, sempre em `127.0.0.1`; `redirectPort=0` cria porta efêmera por login (útil em testes e para evitar colisão). Requests fora do fluxo corrente recebem página de erro e não consomem o fluxo. | Reabrir a porta a cada login cria janelas de colisão. Bind em loopback restringe a superfície à própria máquina. (Espelha D-010/Rust.) |
| D-011 | 2026-10-23 | Renovação preserva `refresh_token` e `id_token` antigos quando a resposta de refresh os omite. | Keycloak normalmente os devolve, mas o comportamento é opcional no protocolo; preservar evita perder sessão por resposta mínima. (Espelha D-011/Rust.) |
| D-012 | 2026-10-23 | Erros da API nova são **checked** (`KeycloakException` e subtipos); erro de **configuração** no `build()` é unchecked (`IllegalArgumentException`). Legados (`KeycloakAuthProvider`, `CallbackHandler`, `CallbackResult`) ficam `@Deprecated` como delegação fina, com remoção prevista na **3.0.0**. | Checked combina com o estilo `throws IOException` da 1.x e força o consumidor a tratar timeout/state/rejeição. Config inválida é erro de programação e `build()` não pode declarar checked. Remoção de API pública é quebra: só em major (semver). |
