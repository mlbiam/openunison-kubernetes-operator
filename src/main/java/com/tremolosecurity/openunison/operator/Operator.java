package com.tremolosecurity.openunison.operator;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.UnsupportedEncodingException;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpResponse.BodyHandlers;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.text.ParseException;
import java.time.Duration;
import java.time.Instant;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.List;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;

import org.joda.time.DateTime;
import org.json.simple.JSONArray;
import org.json.simple.JSONObject;
import org.json.simple.parser.JSONParser;

import com.tremolosecurity.openunison.JSON;
import com.tremolosecurity.openunison.crd.OpenUnison;
import com.tremolosecurity.openunison.deployment.Updater;
import com.tremolosecurity.openunison.kubernetes.ClusterConnection;
import com.tremolosecurity.openunison.obj.WsResponse;
import com.tremolosecurity.openunison.secret.Generator;
import com.tremolosecurity.openunison.secret.SecretWatcher;
import com.tremolosecurity.openunison.webhooks.WebHookManager;

public class Operator {
    private static final int DEFAULT_WATCH_TIMEOUT_SECONDS = 240;
    private static final int MIN_WATCH_TIMEOUT_SECONDS = 120;
    private static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(10);
    private static final Duration HEADER_TIMEOUT = Duration.ofSeconds(20);
    private static final Duration LIST_BODY_TIMEOUT = Duration.ofSeconds(30);
    private static final long INITIAL_RETRY_MILLIS = 1_000;
    private static final long MAX_RETRY_MILLIS = 30_000;

    private final ClusterConnection cluster;
    private final int timeoutSeconds;
    private final Duration watchGracePeriod;
    private final List<String> mutationHooks;
    private final List<String> admmissionHooks;
    private final SecretWatcher secretsToWatch;

    private String lastProcessedVersion;
    private volatile boolean stopped;
    private Thread watchThread;

    public Operator(ClusterConnection cluster, int timeoutSeconds, List<String> admmissionHooks,
            List<String> mutationHooks) throws Exception {
        this(cluster, timeoutSeconds, admmissionHooks, mutationHooks, Duration.ofSeconds(15));
    }

    Operator(ClusterConnection cluster, int timeoutSeconds, List<String> admmissionHooks,
            List<String> mutationHooks, Duration watchGracePeriod) throws Exception {
        if (timeoutSeconds < 0 || watchGracePeriod.isNegative()) {
            throw new IllegalArgumentException("Watch timeouts must be nonnegative");
        }
        this.cluster = cluster;
        this.timeoutSeconds = timeoutSeconds == 0 ? DEFAULT_WATCH_TIMEOUT_SECONDS : timeoutSeconds;
        this.watchGracePeriod = watchGracePeriod;
        this.admmissionHooks = admmissionHooks;
        this.mutationHooks = mutationHooks;
        this.secretsToWatch = new SecretWatcher(cluster);
    }

    public void init() throws Exception {
        JSON.setGson(JSON.createGson().create());
        try (HttpClient http = newHttpClient();
                ScheduledThreadPoolExecutor deadlines = newDeadlineExecutor()) {
            listAndReconcile(http, deadlines);
        }
    }

    public void runWatch() throws Exception {
        synchronized (this) {
            if (watchThread != null) {
                throw new IllegalStateException("Watch is already running");
            }
            watchThread = Thread.currentThread();
        }

        try {
            if (stopped) {
                return;
            }
            JSON.setGson(JSON.createGson().create());
            try (HttpClient http = newHttpClient();
                    ScheduledThreadPoolExecutor deadlines = newDeadlineExecutor()) {
                watchWithRetries(http, deadlines);
            }
        } catch (InterruptedException e) {
            if (!stopped) {
                throw e;
            }
        } finally {
            synchronized (this) {
                stopped = true;
                watchThread = null;
            }
            secretsToWatch.shutdown();
            System.out.println("OpenUnison watch ended");
        }
    }

    private HttpClient newHttpClient() throws Exception {
        return HttpClient.newBuilder()
                .sslContext(cluster.generateSSLContext())
                .connectTimeout(CONNECT_TIMEOUT)
                .build();
    }

    private static ScheduledThreadPoolExecutor newDeadlineExecutor() {
        ScheduledThreadPoolExecutor deadlines = new ScheduledThreadPoolExecutor(1);
        deadlines.setRemoveOnCancelPolicy(true);
        return deadlines;
    }

    private void watchWithRetries(HttpClient http, ScheduledThreadPoolExecutor deadlines) throws Exception {
        long backoffMillis = INITIAL_RETRY_MILLIS;
        while (!stopped) {
            String versionBeforeWatch = lastProcessedVersion;
            String failure;
            Duration retryAfter = Duration.ZERO;

            try {
                if (lastProcessedVersion == null) {
                    listAndReconcile(http, deadlines);
                }
                if (stopped) {
                    return;
                }

                versionBeforeWatch = lastProcessedVersion;
                long started = System.nanoTime();
                watchOnce(http, deadlines);
                Duration elapsed = Duration.ofNanos(System.nanoTime() - started);
                if (elapsed.compareTo(Duration.ofMillis(Math.min(5, timeoutSeconds) * 500L)) >= 0) {
                    backoffMillis = INITIAL_RETRY_MILLIS;
                    System.out.println("OpenUnison watch reached EOF after " + elapsed
                            + ", reconnecting from " + lastProcessedVersion);
                    continue;
                }
                failure = "watch reached EOF shortly after opening";
            } catch (WatchHttpException e) {
                if (e.statusCode == 410) {
                    lastProcessedVersion = null;
                } else if (!e.isRetryable()) {
                    throw e;
                }
                failure = e.getMessage();
                retryAfter = e.retryAfter;
            } catch (IOException | org.json.simple.parser.ParseException e) {
                if (Thread.currentThread().isInterrupted() && !stopped) {
                    InterruptedException interrupted = new InterruptedException("OpenUnison watch interrupted");
                    interrupted.initCause(e);
                    throw interrupted;
                }
                failure = e.toString();
            }

            if (stopped) {
                return;
            }
            if (lastProcessedVersion != null && !lastProcessedVersion.equals(versionBeforeWatch)) {
                backoffMillis = INITIAL_RETRY_MILLIS;
            }
            long jitteredMillis = ThreadLocalRandom.current().nextLong(backoffMillis / 2, backoffMillis + 1);
            Duration delay = Duration.ofMillis(jitteredMillis);
            if (retryAfter.compareTo(delay) > 0) {
                delay = retryAfter;
            }
            System.err.println("OpenUnison watch: " + failure + "; retrying in " + delay);
            Thread.sleep(delay);
            backoffMillis = Math.min(backoffMillis * 2, MAX_RETRY_MILLIS);
        }
    }

    private void listAndReconcile(HttpClient http, ScheduledThreadPoolExecutor deadlines) throws Exception {
        HttpResponse<InputStream> response = http.send(apiRequest(cluster.getWatchUrl()), BodyHandlers.ofInputStream());
        JSONObject snapshot;
        try (InputStream body = response.body()) {
            requireOk(response, "LIST");
            ScheduledFuture<?> deadline = closeAtDeadline(deadlines, body, LIST_BODY_TIMEOUT, "LIST");
            try {
                snapshot = parseObject(new String(body.readAllBytes(), StandardCharsets.UTF_8));
            } finally {
                deadline.cancel(false);
            }
        }

        String snapshotVersion = resourceVersion(snapshot);
        if (!(snapshot.get("items") instanceof JSONArray items)) {
            throw new IOException("OpenUnison LIST response lacks items");
        }
        for (Object item : items) {
            if (stopped) {
                return;
            }
            if (!(item instanceof JSONObject object)) {
                throw new IOException("Invalid OpenUnison LIST item");
            }
            reconcile(object, true);
        }
        lastProcessedVersion = snapshotVersion;
        System.out.println("OpenUnison LIST reconciled at resource version " + snapshotVersion);
    }

    private void watchOnce(HttpClient http, ScheduledThreadPoolExecutor deadlines) throws Exception {
        int minimumTimeout = Math.min(MIN_WATCH_TIMEOUT_SECONDS, timeoutSeconds);
        int serverTimeout = (int) ThreadLocalRandom.current().nextLong(minimumTimeout, (long) timeoutSeconds + 1);
        String url = cluster.getWatchUrl() + "?watch=true&allowWatchBookmarks=true&timeoutSeconds="
                + serverTimeout + "&resourceVersion=" + URLEncoder.encode(lastProcessedVersion, StandardCharsets.UTF_8);

        System.out.println("Starting OpenUnison watch at resource version " + lastProcessedVersion
                + " with server timeout " + serverTimeout + "s");
        HttpResponse<InputStream> response = http.send(apiRequest(url), BodyHandlers.ofInputStream());
        try (InputStream body = response.body()) {
            requireOk(response, "WATCH");
            Duration timeout = Duration.ofSeconds(serverTimeout).plus(watchGracePeriod);
            ScheduledFuture<?> deadline = closeAtDeadline(deadlines, body, timeout, "WATCH");
            try (BufferedReader reader = new BufferedReader(new InputStreamReader(body, StandardCharsets.UTF_8))) {
                while (!stopped) {
                    String line = reader.readLine();
                    if (line == null) {
                        return;
                    }
                    if (!stopped && !line.isBlank()) {
                        handleEvent(parseObject(line));
                    }
                }
            } finally {
                deadline.cancel(false);
            }
        }
    }

    private HttpRequest apiRequest(String url) {
        return HttpRequest.newBuilder(URI.create(url))
                .timeout(HEADER_TIMEOUT)
                .header("Authorization", "Bearer " + cluster.loadToken())
                .header("Accept", "application/json")
                .GET()
                .build();
    }

    private static ScheduledFuture<?> closeAtDeadline(ScheduledThreadPoolExecutor deadlines, InputStream body,
            Duration timeout, String operation) {
        return deadlines.schedule(() -> {
            System.err.println("OpenUnison " + operation + " response body exceeded " + timeout + "; closing it");
            try {
                // Closing the raw body can wake a blocked readLine without taking the reader's lock.
                body.close();
            } catch (IOException e) {
                System.err.println("Could not close OpenUnison " + operation + " response body: " + e);
            }
        }, timeout.toMillis(), TimeUnit.MILLISECONDS);
    }

    private static void requireOk(HttpResponse<?> response, String operation) throws WatchHttpException {
        if (response.statusCode() != 200) {
            Duration retryAfter = response.headers().firstValue("Retry-After")
                    .map(Operator::parseRetryAfter)
                    .orElse(Duration.ZERO);
            throw new WatchHttpException(operation, response.statusCode(), null, retryAfter);
        }
    }

    private static Duration parseRetryAfter(String value) {
        try {
            return Duration.ofSeconds(Math.max(0, Long.parseLong(value)));
        } catch (NumberFormatException ignored) {
            try {
                Duration delay = Duration.between(Instant.now(),
                        ZonedDateTime.parse(value, DateTimeFormatter.RFC_1123_DATE_TIME).toInstant());
                return delay.isNegative() ? Duration.ZERO : delay;
            } catch (DateTimeParseException invalidDate) {
                return Duration.ZERO;
            }
        }
    }

    private static JSONObject parseObject(String json) throws IOException, org.json.simple.parser.ParseException {
        if (new JSONParser().parse(json) instanceof JSONObject object) {
            return object;
        }
        throw new IOException("Expected an OpenUnison API JSON object");
    }

    private static String resourceVersion(JSONObject object) throws IOException {
        if (object.get("metadata") instanceof JSONObject metadata
                && metadata.get("resourceVersion") instanceof String version && !version.isBlank()) {
            return version;
        }
        throw new IOException("OpenUnison API object lacks metadata.resourceVersion");
    }

    private void handleEvent(JSONObject event) throws Exception {
        if (!(event.get("type") instanceof String type) || !(event.get("object") instanceof JSONObject object)) {
            throw new IOException("Invalid OpenUnison watch event");
        }
        if ("ERROR".equals(type)) {
            // A watch ERROR is a Kubernetes Status, not an OpenUnison resource.
            int statusCode;
            if (object.get("code") instanceof Number code) {
                statusCode = code.intValue();
            } else if ("Expired".equals(object.get("reason")) || "Gone".equals(object.get("reason"))) {
                statusCode = 410;
            } else {
                statusCode = 0;
            }
            Duration retryAfter = Duration.ZERO;
            if (object.get("details") instanceof JSONObject details
                    && details.get("retryAfterSeconds") instanceof Number seconds) {
                retryAfter = Duration.ofSeconds(Math.max(0, seconds.longValue()));
            }
            String message = object.get("message") instanceof String text ? text : null;
            throw new WatchHttpException("WATCH", statusCode, message, retryAfter);
        }

        String version = resourceVersion(object);
        switch (type) {
            case "ADDED", "MODIFIED" -> reconcile(object, false);
            case "DELETED" -> reconcileDeletion(object);
            case "BOOKMARK" -> { }
            default -> throw new IOException("Unknown OpenUnison watch event type " + type);
        }
        lastProcessedVersion = version;
        System.out.println("OpenUnison watch handled " + type + " at resource version " + version);
    }

    private void reconcile(JSONObject object, boolean fromList) throws Exception {
        String version = resourceVersion(object);
        JSONObject metadata = (JSONObject) object.get("metadata");
        OpenUnison ou = JSON.getGson().fromJson(object.toString(), OpenUnison.class);
        if (hasObjectChanged(object)) {
            System.out.println("Resource " + version + " changed, processing");
            boolean succeeded = false;
            try {
                processObject(ou, object, (String) metadata.get("name"));
                succeeded = true;
            } catch (InterruptedException e) {
                throw e;
            } catch (Exception e) {
                System.err.println("Could not process request:");
                e.printStackTrace();
            }
            patchStatus(object, metadata, succeeded);
        } else if (fromList) {
            // Items whose spec is already applied still need to be registered with the Secret watcher.
            ou.getSpec().getKeyStore().getKeyPairs().getKeys().forEach(keySpec -> {
                String targetNs = keySpec.getCreateData().getTargetNamespace();
                if (targetNs == null || targetNs.isBlank()) {
                    targetNs = cluster.getNamespace();
                }
                String secretName = keySpec.getTlsSecretName();
                if (secretName == null || secretName.isBlank()) {
                    secretName = keySpec.getName();
                }
                secretsToWatch.addSecret(targetNs, secretName, keySpec.getName(), ou);
            });
        }
    }

    private void reconcileDeletion(JSONObject object) throws InterruptedException {
        JSONObject metadata = (JSONObject) object.get("metadata");
        OpenUnison ou = JSON.getGson().fromJson(object.toString(), OpenUnison.class);
        try {
            Generator generator = new Generator();
            generator.deleteSecrets(ou, cluster, (String) metadata.get("name"));
            new WebHookManager(object, ou, cluster, generator).onDelete();
        } catch (InterruptedException e) {
            throw e;
        } catch (Exception e) {
            System.err.println("Could not process deletion:");
            e.printStackTrace();
        }
    }

    private static final class WatchHttpException extends IOException {
        private final int statusCode;
        private final Duration retryAfter;

        private WatchHttpException(String operation, int statusCode, String message, Duration retryAfter) {
            super(operation + " failed with status " + statusCode + (message == null ? "" : ": " + message));
            this.statusCode = statusCode;
            this.retryAfter = retryAfter;
        }

        private boolean isRetryable() {
            return statusCode == 0 || statusCode == 401 || statusCode == 408 || statusCode == 429
                    || (statusCode >= 500 && statusCode < 600);
        }
    }

    private void patchStatus(JSONObject obj, JSONObject metadata, boolean succeeded)
            throws NoSuchAlgorithmException, UnsupportedEncodingException, org.json.simple.parser.ParseException,
            URISyntaxException, IOException, InterruptedException {
        JSONObject patch = new JSONObject();
        JSONObject status = new JSONObject();
        patch.put("status",status);
        status.put("digest",this.generateCheckSum(this.generateCleanCR(obj)));
        JSONObject conditions = new JSONObject();
        status.put("conditions",conditions);
        conditions.put("lastTransitionTime", DateTime.now().toString());
        if (succeeded) {
            conditions.put("status","True");
            conditions.put("type","Completed");
        } else {
            conditions.put("status","True");
            conditions.put("type","Failed");
        }

        System.out.println(patch.toJSONString());

        WsResponse res = cluster.patch(cluster.getUriPath() + "/" + metadata.get("name") + "/status", patch.toJSONString());
        if (res.getResult() == 200) {
            System.out.println("Resource patched");
        } else {
            System.out.println("Unable to patch : " + res.getResult() + " / " + res.getBody().toString());
        }
    }

    public synchronized void endWatch() {
        stopped = true;
        if (watchThread != null && watchThread != Thread.currentThread()) {
            watchThread.interrupt();
        }
    }

    private void processObject(com.tremolosecurity.openunison.crd.OpenUnison ou,JSONObject ouJson,String name) throws Exception {
        Generator gensecret = new Generator();
        boolean updateAmq = gensecret.load(ou,cluster,cluster.getNamespace(),name,this.admmissionHooks,this.mutationHooks,this.secretsToWatch);
        new Updater(cluster,cluster.getNamespace(),name,updateAmq).rollout();

        WebHookManager whm = new WebHookManager(ouJson,ou,this.cluster,gensecret);
        whm.onAddOrModify();
    }
    

    private boolean hasStatus(JSONObject object) {
        return object.get("status") != null;
    }

    private  boolean hasObjectChanged(JSONObject cr)
            throws ParseException, NoSuchAlgorithmException, UnsupportedEncodingException, org.json.simple.parser.ParseException {
        if (!hasStatus(cr)) {
            // no status, nothing to compare against so it has changed
            return true;
        }

        JSONObject chkObj = generateCleanCR(cr);

        String digestBase64 = generateCheckSum(chkObj);

        String existingDigest = (String) ((JSONObject) cr.get("status")).get("digest");
        return existingDigest == null || !existingDigest.equals(digestBase64);
    }

    private String generateCheckSum(JSONObject chkObj)
            throws NoSuchAlgorithmException, UnsupportedEncodingException {
        String jsonForChecksum = chkObj.toJSONString();
        MessageDigest digest = java.security.MessageDigest.getInstance("SHA-256");
        digest.update(jsonForChecksum.getBytes("UTF-8"), 0, jsonForChecksum.getBytes("UTF-8").length);
        byte[] digestBytes = digest.digest();
        String digestBase64 = java.util.Base64.getEncoder().encodeToString(digestBytes);
        return digestBase64;
    }

    private  JSONObject generateCleanCR(JSONObject cr) throws org.json.simple.parser.ParseException {
        JSONParser parser = new JSONParser();

        JSONObject chkObj = new JSONObject();
        chkObj.put("apiVersion", cr.get("apiVersion"));
        chkObj.put("kind", cr.get("kind"));
        chkObj.put("spec", cr.get("spec"));

        JSONObject metadata = (JSONObject) parser.parse(((JSONObject) cr.get("metadata")).toJSONString());

        metadata.remove("creationTimestamp");
        metadata.remove("generation");
        metadata.remove("resourceVersion");
        metadata.remove("managedFields");

        chkObj.put("metadata", metadata);
        return chkObj;
    }
}
