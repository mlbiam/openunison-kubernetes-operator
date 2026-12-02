package com.tremolosecurity.openunison.operator;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import com.tremolosecurity.openunison.kubernetes.ClusterConnection;
import org.junit.jupiter.api.Test;

import javax.net.ssl.SSLContext;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.FutureTask;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class OperatorWatchTest {
    private static final String EXPIRED = """
            {"kind":"Status","status":"Failure","reason":"Expired","code":410,
             "message":"too old resource version: 20 (1000)"}
            """.replace("\n", "");

    @Test
    void resumesFromBookmarkAfterEofAndTransientFailure() throws Exception {
        try (var api = new WatchApi(list("10"), bookmark("20"), response(503, ""), silentWatch());
             var watch = api.runOperator(60)) {
            api.expectList();
            api.expectWatch("10");
            api.expectWatch("20");
            api.expectWatch("20");
        }
    }

    @Test
    void retriesStartupListAfterRetryAfterDelay() throws Exception {
        Reply throttled = (exchange, release) -> {
            exchange.getResponseHeaders().set("Retry-After", "2");
            response(429, "").send(exchange, release);
        };
        try (var api = new WatchApi(throttled, list("10"), silentWatch());
             var watch = api.runOperator(60)) {
            long firstList = api.expectList();
            long secondList = api.expectList();
            assertTrue(secondList - firstList >= TimeUnit.MILLISECONDS.toNanos(1500),
                    "LIST retried before the server's requested delay");
            api.expectWatch("10");
        }
    }

    @Test
    void relistsAfterHttpGone() throws Exception {
        assertExpiredWatchRecovers(response(410, EXPIRED));
    }

    @Test
    void relistsAfterInStreamGone() throws Exception {
        assertExpiredWatchRecovers(response(200, "{\"type\":\"ERROR\",\"object\":" + EXPIRED + "}\n"));
    }

    @Test
    void cancelsAnOpenSilentWatchOnShutdown() throws Exception {
        var bodyOpened = new CountDownLatch(1);
        try (var api = new WatchApi(list("10"), silentWatch(bodyOpened));
             var watch = api.runOperator(60)) {
            api.expectList();
            api.expectWatch("10");
            assertTrue(bodyOpened.await(5, TimeUnit.SECONDS), "watch response did not open");
        }
    }

    @Test
    void reconnectsWhileTheServerStillHoldsThePreviousBodyOpen() throws Exception {
        var firstBodyOpened = new CountDownLatch(1);
        try (var api = new WatchApi(list("10"), silentWatch(firstBodyOpened), silentWatch());
             var watch = api.runOperator(1, Duration.ofMillis(200))) {
            api.expectList();
            api.expectWatch("10");
            assertTrue(firstBodyOpened.await(5, TimeUnit.SECONDS), "first watch response did not open");
            // The server holds both responses open until the fixture closes.
            api.expectWatch("10");
        }
    }

    private static void assertExpiredWatchRecovers(Reply expired) throws Exception {
        try (var api = new WatchApi(list("10"), bookmark("20"), expired, list("30"), silentWatch());
             var watch = api.runOperator(60)) {
            api.expectList();
            api.expectWatch("10");
            api.expectWatch("20");
            api.expectList();
            api.expectWatch("30");
        }
    }

    private static Reply list(String version) {
        return response(200, "{\"metadata\":{\"resourceVersion\":\"" + version + "\"},\"items\":[]}");
    }

    private static Reply bookmark(String version) {
        return response(200, "{\"type\":\"BOOKMARK\",\"object\":{\"metadata\":{\"resourceVersion\":\""
                + version + "\"}}}\n");
    }

    private static Reply response(int status, String json) {
        return (exchange, release) -> {
            byte[] payload = json.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(status, payload.length == 0 ? -1 : payload.length);
            if (payload.length != 0) {
                exchange.getResponseBody().write(payload);
            }
        };
    }

    private static Reply silentWatch() {
        return silentWatch(new CountDownLatch(1));
    }

    private static Reply silentWatch(CountDownLatch opened) {
        return (exchange, release) -> {
            exchange.sendResponseHeaders(200, 0);
            opened.countDown();
            release.await();
        };
    }

    @FunctionalInterface
    private interface Reply {
        void send(HttpExchange exchange, CountDownLatch release) throws IOException, InterruptedException;
    }

    private static final class WatchApi implements AutoCloseable {
        private final HttpServer server;
        private final ExecutorService requests = Executors.newVirtualThreadPerTaskExecutor();
        private final BlockingQueue<ObservedRequest> observedRequests = new LinkedBlockingQueue<>();
        private final AtomicInteger nextReply = new AtomicInteger();
        private final CountDownLatch release = new CountDownLatch(1);

        private WatchApi(Reply... replies) throws IOException {
            server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            server.setExecutor(requests);
            server.createContext("/openunisons", exchange -> {
                try (exchange) {
                    int index = nextReply.getAndIncrement();
                    observedRequests.add(new ObservedRequest(exchange.getRequestURI(), System.nanoTime()));
                    Reply reply = index < replies.length ? replies[index] : response(500, "");
                    reply.send(exchange, release);
                } catch (InterruptedException interrupted) {
                    Thread.currentThread().interrupt();
                }
            });
            server.start();
        }

        private RunningWatch runOperator(int timeoutSeconds) throws Exception {
            return runOperator(timeoutSeconds, Duration.ofSeconds(15));
        }

        private RunningWatch runOperator(int timeoutSeconds, Duration gracePeriod) throws Exception {
            String endpoint = "http://127.0.0.1:" + server.getAddress().getPort() + "/openunisons";
            var cluster = new ClusterConnection(null, "test", null, null, new String[0]) {
                @Override
                public String getWatchUrl() {
                    return endpoint;
                }

                @Override
                public SSLContext generateSSLContext() throws Exception {
                    return SSLContext.getDefault();
                }

                @Override
                public String loadToken() {
                    return "test-token";
                }
            };
            var operator = new Operator(cluster, timeoutSeconds, List.of(), List.of(), gracePeriod);
            return new RunningWatch(operator);
        }

        private long expectList() throws InterruptedException {
            ObservedRequest request = nextRequest();
            assertNull(parameter(request.uri(), "watch"));
            assertNull(parameter(request.uri(), "resourceVersion"));
            return request.receivedAtNanos();
        }

        private void expectWatch(String version) throws InterruptedException {
            URI request = nextRequest().uri();
            assertEquals("true", parameter(request, "watch"));
            assertEquals("true", parameter(request, "allowWatchBookmarks"));
            assertEquals(version, parameter(request, "resourceVersion"));
            assertTrue(Integer.parseInt(parameter(request, "timeoutSeconds")) > 0, "watch timeout must be positive");
        }

        private ObservedRequest nextRequest() throws InterruptedException {
            ObservedRequest request = observedRequests.poll(5, TimeUnit.SECONDS);
            assertNotNull(request, "the operator never sent the expected request");
            return request;
        }

        private static String parameter(URI uri, String name) {
            String query = uri.getRawQuery();
            if (query == null) {
                return null;
            }
            String prefix = name + "=";
            for (String parameter : query.split("&")) {
                if (parameter.startsWith(prefix)) {
                    return URLDecoder.decode(parameter.substring(prefix.length()), StandardCharsets.UTF_8);
                }
            }
            return null;
        }

        @Override
        public void close() {
            release.countDown();
            server.stop(0);
            requests.close();
        }
    }

    private record ObservedRequest(URI uri, long receivedAtNanos) { }

    private static final class RunningWatch implements AutoCloseable {
        private final Operator operator;
        private final FutureTask<Void> result;

        private RunningWatch(Operator operator) {
            this.operator = operator;
            result = new FutureTask<>(() -> {
                operator.runWatch();
                return null;
            });
            Thread.startVirtualThread(result);
        }

        @Override
        public void close() throws Exception {
            operator.endWatch();
            try {
                result.get(5, TimeUnit.SECONDS);
            } finally {
                result.cancel(true);
            }
        }
    }
}
