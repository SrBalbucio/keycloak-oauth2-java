package balbucio.keycloakoauth;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import lombok.Getter;
import org.jetbrains.annotations.Nullable;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.Executors;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;

/**
 * Loopback callback server bound to {@code 127.0.0.1}, kept open between logins.
 * Requests are queued for {@link KeycloakClient} to consume in order (mirrors
 * {@code callback.rs}/{@code tiny_http} usage in the Rust sibling library):
 * requests of an older flow are drained (and answered) when a new login begins.
 */
final class CallbackServer {

    /** One received callback request, already answered to the browser when completed. */
    static final class CallbackRequest {
        final String path;
        final Map<String, String> query;

        CallbackRequest(String path, Map<String, String> query) {
            this.path = path;
            this.query = query;
        }
    }

    private final HttpServer server;
    @Getter
    private final int port;
    private final BlockingQueue<QueuedRequest> queue = new ArrayBlockingQueue<>(64);
    private volatile boolean closed;

    private CallbackServer(HttpServer server, int port) {
        this.server = server;
        this.port = port;
    }

    /**
     * Binds the server on {@code 127.0.0.1:{port}} (port {@code 0} = ephemeral).
     *
     * @throws CallbackException if the port is unavailable
     */
    static CallbackServer bind(int port) throws CallbackException {
        final HttpServer httpServer;
        try {
            InetAddress loopback = InetAddress.getByName("127.0.0.1");
            httpServer = HttpServer.create(new InetSocketAddress(loopback, port), 0);
        } catch (IOException e) {
            throw new CallbackException("porta de callback " + port + " indisponível", e);
        }
        CallbackServer callback = new CallbackServer(httpServer, httpServer.getAddress().getPort());
        httpServer.createContext("/", callback::handle);
        ThreadFactory daemon = runnable -> {
            Thread thread = new Thread(runnable, "keycloak-oauth2-callback");
            thread.setDaemon(true);
            return thread;
        };
        httpServer.setExecutor(Executors.newCachedThreadPool(daemon));
        httpServer.start();
        return callback;
    }

    private void handle(HttpExchange exchange) throws IOException {
        try {
            if (!"GET".equalsIgnoreCase(exchange.getRequestMethod())) {
                respond(exchange, 405, errorPage("method_not_allowed", "Método não suportado."));
                return;
            }
            String rawPath = exchange.getRequestURI().getRawPath();
            String path = rawPath != null ? rawPath : "/";
            Map<String, String> query = parseQuery(exchange.getRequestURI().getRawQuery());
            // Hand the request to the waiting login loop; it decides the page.
            // If nobody is consuming (stale tab), answer with an expired page.
            PendingResponse pending = new PendingResponse();
            if (!queue.offer(new QueuedRequest(path, query, pending))) {
                respond(exchange, 200, errorPage("expired", "Este callback já expirou; inicie o login novamente."));
                return;
            }
            Answer answer = pending.awaitAnswer();
            respond(exchange, answer.status, answer.html);
        } finally {
            exchange.close();
        }
    }

    /** Takes the next callback request, or null on timeout/interruption. */
    @Nullable
    QueuedRequest take(long timeout, TimeUnit unit) {
        try {
            return queue.poll(timeout, unit);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return null;
        }
    }

    /** Discards callbacks orphaned by previous flows, answering each with an expired page. */
    void drain() {
        QueuedRequest stale;
        while ((stale = queue.poll()) != null) {
            stale.answer(200, errorPage("expired", "Este callback já expirou; inicie o login novamente."));
        }
    }

    void close() {
        closed = true;
        server.stop(0);
    }

    boolean isClosed() {
        return closed;
    }

    private void respond(HttpExchange exchange, int status, String html) throws IOException {
        byte[] body = html.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "text/html; charset=UTF-8");
        exchange.sendResponseHeaders(status, body.length);
        OutputStream out = exchange.getResponseBody();
        out.write(body);
        out.close();
    }

    static Map<String, String> parseQuery(@Nullable String rawQuery) {
        Map<String, String> result = new LinkedHashMap<>();
        if (rawQuery == null || rawQuery.isEmpty()) {
            return result;
        }
        for (String pair : rawQuery.split("&")) {
            int idx = pair.indexOf('=');
            String key = idx >= 0 ? pair.substring(0, idx) : pair;
            String value = idx >= 0 ? pair.substring(idx + 1) : "";
            result.put(urlDecode(key), urlDecode(value));
        }
        return result;
    }

    private static String urlDecode(String value) {
        try {
            return URLDecoder.decode(value, "UTF-8");
        } catch (Exception e) {
            return value;
        }
    }

    static String successPage() {
        return "<!DOCTYPE html><html lang=\"pt-BR\"><head><meta charset=\"UTF-8\">"
                + "<title>Login realizado</title></head><body><h1>Login realizado com sucesso</h1>"
                + "<p>Você já pode fechar esta página e voltar ao aplicativo.</p></body></html>";
    }

    static String errorPage(String error, String description) {
        return "<!DOCTYPE html><html lang=\"pt-BR\"><head><meta charset=\"UTF-8\">"
                + "<title>Falha no login</title></head><body><h1>Falha no login</h1>"
                + "<p><strong>" + escapeHtml(error) + "</strong></p><p>" + escapeHtml(description)
                + "</p></body></html>";
    }

    static String escapeHtml(@Nullable String value) {
        if (value == null) {
            return "";
        }
        return value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;");
    }

    /** A queued callback together with the latch used to answer its HTTP response. */
    static final class QueuedRequest {
        final CallbackRequest request;
        private final PendingResponse pending;

        QueuedRequest(String path, Map<String, String> query, PendingResponse pending) {
            this.request = new CallbackRequest(path, query);
            this.pending = pending;
        }

        void answer(int status, String html) {
            pending.complete(new Answer(status, html));
        }
    }

    private static final class Answer {
        final int status;
        final String html;

        Answer(int status, String html) {
            this.status = status;
            this.html = html;
        }
    }

    private static final class PendingResponse {
        private final java.util.concurrent.CountDownLatch latch = new java.util.concurrent.CountDownLatch(1);
        private volatile Answer answer;

        void complete(Answer value) {
            this.answer = value;
            latch.countDown();
        }

        Answer awaitAnswer() {
            try {
                // The login loop always answers; the timeout is only a safety net.
                if (latch.await(120, TimeUnit.SECONDS) && answer != null) {
                    return answer;
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            return new Answer(200, errorPage("expired", "Este callback já expirou; inicie o login novamente."));
        }
    }
}
