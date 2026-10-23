package balbucio.keycloakoauth;

import java.io.BufferedReader;
import java.io.InputStreamReader;

/**
 * Exemplo completo contra um Keycloak local (login/refresh/logout no navegador).
 *
 * <p>Compilar e rodar a partir da raiz do repositório (requer o jar da lib e as
 * dependências no classpath; a forma mais simples é via IDE, ou:
 *
 * <pre>
 * mvn -q package -DskipTests
 * java -cp target/classes;examples &lt;dependências&gt; balbucio.keycloakoauth.LoginExample
 * </pre>
 *
 * Variáveis de ambiente: {@code KEYCLOAK_BASE_URL}, {@code KEYCLOAK_REALM},
 * {@code KEYCLOAK_CLIENT_ID}.
 */
public class LoginExample {

    public static void main(String[] args) throws Exception {
        String baseUrl = env("KEYCLOAK_BASE_URL", "http://localhost:8080");
        String realm = env("KEYCLOAK_REALM", "master");
        String clientId = env("KEYCLOAK_CLIENT_ID", "meu-client");

        KeycloakAuthConfig config = KeycloakAuthConfig.builder()
                .baseUrl(baseUrl)
                .realm(realm)
                .clientId(clientId)
                .redirectPort(8765)
                .build();

        try (KeycloakClient client = new KeycloakClient(config)) {
            System.out.println("Abrindo navegador para login (realm: " + realm + ")...");
            Session session = client.login();

            if (session.getClaims() != null) {
                String username = session.getClaims().getPreferredUsername();
                System.out.println("Usuário: " + (username != null ? username : session.getClaims().getSub()));
            }
            System.out.println("Access token expira em " + session.timeLeftSeconds() + "s");
            try {
                UserInfo user = client.userinfo(session.getTokens().getAccessToken());
                System.out.println("userinfo.sub = " + user.getSub());
            } catch (KeycloakException ignored) {
                // userinfo é opcional no exemplo
            }

            prompt("Pressione Enter para renovar os tokens...");
            session.refresh();
            System.out.println("Renovado. Novo access token expira em " + session.timeLeftSeconds() + "s");

            prompt("Pressione Enter para encerrar a sessão no navegador...");
            try {
                session.logout(null);
                System.out.println("Logout solicitado no navegador. Fim.");
            } catch (BrowserException e) {
                System.out.println("Logout falhou: " + e.getMessage());
                System.out.println("Abra manualmente: "
                        + client.endSessionUrl(session.getTokens().getIdToken(), null));
            }
        }
    }

    private static String env(String name, String fallback) {
        String value = System.getenv(name);
        return value != null && !value.isEmpty() ? value : fallback;
    }

    private static void prompt(String message) throws Exception {
        System.out.print(message + " ");
        System.out.flush();
        new BufferedReader(new InputStreamReader(System.in)).readLine();
    }
}
