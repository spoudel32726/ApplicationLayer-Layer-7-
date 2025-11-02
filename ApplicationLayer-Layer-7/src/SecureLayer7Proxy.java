// SecureLayer7Proxy.java
import com.sun.net.httpserver.*;
import javax.net.ssl.*;
import java.io.*;
import java.net.*;
import java.security.KeyStore;
import java.util.*;
import java.util.concurrent.*;

    public class SecureLayer7Proxy {

        private static final Map<String, Integer> requestCount = new ConcurrentHashMap<>();
        private static final Map<String, Long> lastRequestTime = new ConcurrentHashMap<>();
        private static final int RATE_LIMIT = 100; // requests per minute
        private static final long WINDOW_MS = 60_000;

        // Common attack patterns (SQLi, XSS)
        private static final String[] BLOCKED_PATTERNS = {
                "(?i)union.*select.*from", "(?i)script.*alert", "<script", "javascript:", "onload=", "eval\\(",
                "(?i)drop\\s+table", "(?i)--", "(?i)or\\s+1\\s*=\\s*1"
        };

        public static void main(String[] args) throws Exception {
            int port = 8443;
            HttpsServer server = HttpsServer.create(new InetSocketAddress(port), 0);

            // === TLS Setup ===
            SSLContext sslContext = createSSLContext();
            server.setHttpsConfigurator(new HttpsConfigurator(sslContext));
            server.createContext("/", new SecureProxyHandler());
            server.setExecutor(Executors.newFixedThreadPool(20));
            server.start();

            System.out.println("Secure Layer 7 Proxy started on https://localhost:" + port);
            System.out.println("Backend: https://localhost:" +port + " | TLS: Enabled | Rate Limit: " + RATE_LIMIT + "/min");
        }

        private static SSLContext createSSLContext() throws Exception {
            char[] password = "changeit".toCharArray();
            KeyStore ks = KeyStore.getInstance("JKS");
            ks.load(new FileInputStream("keystore.jks"), password);

            KeyManagerFactory kmf = KeyManagerFactory.getInstance("SunX509");
            kmf.init(ks, password);
            TrustManagerFactory tmf = TrustManagerFactory.getInstance("SunX509");
            tmf.init(ks);

            SSLContext ssl = SSLContext.getInstance("TLSv1.3");
            ssl.init(kmf.getKeyManagers(), tmf.getTrustManagers(), null);
            return ssl;
        }

        static class SecureProxyHandler implements HttpHandler {
            @Override
            public void handle(HttpExchange exchange) throws IOException {
                String clientIP = exchange.getRemoteAddress().getAddress().getHostAddress();

                // === 1. Rate Limiting ===
                if (!allowRequest(clientIP)) {
                    respond(exchange, 429, "Rate limit exceeded. Try again later.");
                    return;
                }

                // === 2. Input Validation ===
                String query = exchange.getRequestURI().getQuery();
                String body = readStream(exchange.getRequestBody());
                if (isMalicious(query) || isMalicious(body)) {
                    respond(exchange, 400, "Blocked: Malicious payload detected (SQLi/XSS).");
                    return;
                }

                // === 3. Forward to Backend ===
                forwardToBackend(exchange, body);
            }
        }

        private static boolean allowRequest(String ip) {
            synchronized (requestCount) {
                long now = System.currentTimeMillis();
                long last = lastRequestTime.getOrDefault(ip, 0L);

                if (now - last > WINDOW_MS) {
                    requestCount.put(ip, 1);
                    lastRequestTime.put(ip, now);
                    return true;
                }
                int count = requestCount.getOrDefault(ip, 0) + 1;
                if (count > RATE_LIMIT) return false;
                requestCount.put(ip, count);
                return true;
            }
        }

        private static boolean isMalicious(String input) {
            if (input == null) return false;
            return Arrays.stream(BLOCKED_PATTERNS).anyMatch(input::matches);
        }

        private static void forwardToBackend(HttpExchange exchange, String body) throws IOException {
            String path = exchange.getRequestURI().getPath();
            String query = exchange.getRequestURI().getQuery();
            URL backendUrl = new URL("http://localhost:8080" + path + (query != null ? "?" + query : ""));

            HttpURLConnection conn = (HttpURLConnection) backendUrl.openConnection();
            conn.setRequestMethod(exchange.getRequestMethod());
            conn.setDoOutput(true);

            if (body != null && !body.isEmpty()) {
                try (OutputStream os = conn.getOutputStream()) {
                    os.write(body.getBytes());
                }
            }

            int code = conn.getResponseCode();
            String response = code >= 400 ? readStream(conn.getErrorStream()) : readStream(conn.getInputStream());

            respond(exchange, code, response != null ? response : "");
        }

        private static String readStream(InputStream is) throws IOException {
            if (is == null) return "";
            try (BufferedReader br = new BufferedReader(new InputStreamReader(is))) {
                return br.lines().collect(java.util.stream.Collectors.joining("\n"));
            }
        }

        private static void respond(HttpExchange ex, int code, String msg) throws IOException {
            ex.sendResponseHeaders(code, msg.getBytes().length);
            try (OutputStream os = ex.getResponseBody()) {
                os.write(msg.getBytes());
            }
        }
    }

