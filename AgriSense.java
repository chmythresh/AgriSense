import com.sun.net.httpserver.Headers;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.sql.*;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

// ================= MAIN JAVA APPLICATION =================

public class AgriSense {

    static final String DB = "jdbc:sqlite:agrisense.db";

    // ================= OOP: ABSTRACTION =================

    static abstract class Person {
        protected String name;
        protected String phone;

        Person(String name, String phone) {
            this.name = name;
            this.phone = phone;
        }

        abstract String getRole();
    }

    // ================= OOP: INHERITANCE =================

    static class Farmer extends Person {

        Farmer(String name, String phone) {
            super(name, phone);
        }

        @Override
        String getRole() {
            return "Farmer";
        }
    }

    // ================= OOP: ENCAPSULATION =================

    static class Crop {
        private String cropName;
        private String status;

        Crop(String cropName, String status) {
            this.cropName = cropName;
            this.status = status;
        }

        public String getCropName() {
            return cropName;
        }

        public String getStatus() {
            return status;
        }
    }

    // ================= DATABASE CONNECTION =================

    static Connection connect() throws SQLException {
        return DriverManager.getConnection(DB);
    }

    static final SecureRandom SECURE_RANDOM = new SecureRandom();
    static final Base64.Encoder BASE64_URL = Base64.getUrlEncoder().withoutPadding();
    static final int PASSWORD_ITERATIONS = 600_000;
    static final long SESSION_DURATION_SECONDS = 12 * 60 * 60;
    static final long LOGIN_WINDOW_MILLIS = 15 * 60 * 1000L;
    static final int MAX_LOGIN_FAILURES = 5;
    static final Map<String, LoginAttempt> LOGIN_ATTEMPTS = new ConcurrentHashMap<>();

    static final class LoginAttempt {
        final int failures;
        final long windowStarted;
        final long lockedUntil;

        LoginAttempt(int failures, long windowStarted, long lockedUntil) {
            this.failures = failures;
            this.windowStarted = windowStarted;
            this.lockedUntil = lockedUntil;
        }
    }

    static final class Account {
        final String username;
        final String salt;
        final String passwordHash;

        Account(String username, String salt, String passwordHash) {
            this.username = username;
            this.salt = salt;
            this.passwordHash = passwordHash;
        }
    }

    static String derivePasswordHash(String password, byte[] salt)
            throws GeneralSecurityException {
        char[] passwordChars = password.toCharArray();
        PBEKeySpec spec = new PBEKeySpec(
            passwordChars, salt, PASSWORD_ITERATIONS, 256
        );
        try {
            byte[] derived = SecretKeyFactory
                .getInstance("PBKDF2WithHmacSHA256")
                .generateSecret(spec)
                .getEncoded();
            return Base64.getEncoder().encodeToString(derived);
        } finally {
            spec.clearPassword();
            Arrays.fill(passwordChars, '\0');
        }
    }

    static boolean passwordMatches(String password, String saltText,
                                   String expectedHash)
            throws GeneralSecurityException {
        byte[] salt = Base64.getDecoder().decode(saltText);
        byte[] expected = Base64.getDecoder().decode(expectedHash);
        byte[] actual = Base64.getDecoder().decode(
            derivePasswordHash(password, salt)
        );
        return MessageDigest.isEqual(expected, actual);
    }

    static boolean adminAccountExists() throws SQLException {
        try (Connection con = connect();
             Statement st = con.createStatement();
             ResultSet rs = st.executeQuery("SELECT 1 FROM auth_users WHERE id=1")) {
            return rs.next();
        }
    }

    static String sessionToken(HttpExchange ex) {
        String cookieHeader = ex.getRequestHeaders().getFirst("Cookie");
        if (cookieHeader == null) return null;
        for (String cookie : cookieHeader.split(";")) {
            String[] pair = cookie.trim().split("=", 2);
            if (pair.length == 2 && "AGRI_SESSION".equals(pair[0])) {
                return pair[1];
            }
        }
        return null;
    }

    static String hashSessionToken(String token) throws GeneralSecurityException {
        byte[] hash = MessageDigest.getInstance("SHA-256")
            .digest(token.getBytes(StandardCharsets.US_ASCII));
        return Base64.getUrlEncoder().withoutPadding().encodeToString(hash);
    }

    static String authenticatedUsername(HttpExchange ex)
            throws SQLException, GeneralSecurityException {
        String token = sessionToken(ex);
        if (token == null || !token.matches("[A-Za-z0-9_-]{43}")) return null;
        try (Connection con = connect();
             PreparedStatement ps = con.prepareStatement(
                 "SELECT username FROM auth_sessions WHERE token_hash=? AND expires_at>?")) {
            ps.setString(1, hashSessionToken(token));
            ps.setLong(2, System.currentTimeMillis() / 1000);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() ? rs.getString("username") : null;
            }
        }
    }

    static void setSessionCookie(HttpExchange ex, String token, long maxAge) {
        String forwardedProto = ex.getRequestHeaders().getFirst("X-Forwarded-Proto");
        String publicProto = forwardedProto == null ? ""
            : forwardedProto.split(",", 2)[0].trim();
        boolean secure = "https".equalsIgnoreCase(publicProto);
        String sameSite = secure ? "None" : "Lax";
        String cookie = "AGRI_SESSION=" + token + "; Path=/; Max-Age=" + maxAge
            + "; HttpOnly; SameSite=" + sameSite;
        if (secure) cookie += "; Secure";
        ex.getResponseHeaders().add("Set-Cookie", cookie);
    }

    static void createSession(HttpExchange ex, String username)
            throws SQLException, GeneralSecurityException {
        byte[] tokenBytes = new byte[32];
        SECURE_RANDOM.nextBytes(tokenBytes);
        String token = BASE64_URL.encodeToString(tokenBytes);
        long now = System.currentTimeMillis() / 1000;
        long expiresAt = now + SESSION_DURATION_SECONDS;
        try (Connection con = connect()) {
            try (PreparedStatement cleanup = con.prepareStatement(
                    "DELETE FROM auth_sessions WHERE expires_at<=?")) {
                cleanup.setLong(1, now);
                cleanup.executeUpdate();
            }
            try (PreparedStatement insert = con.prepareStatement(
                    "INSERT INTO auth_sessions(token_hash, username, expires_at) VALUES(?,?,?)")) {
                insert.setString(1, hashSessionToken(token));
                insert.setString(2, username);
                insert.setLong(3, expiresAt);
                insert.executeUpdate();
            }
        }
        setSessionCookie(ex, token, SESSION_DURATION_SECONDS);
    }

    static void revokeSession(HttpExchange ex)
            throws SQLException, GeneralSecurityException {
        String token = sessionToken(ex);
        if (token != null && token.matches("[A-Za-z0-9_-]{43}")) {
            try (Connection con = connect();
                 PreparedStatement ps = con.prepareStatement(
                     "DELETE FROM auth_sessions WHERE token_hash=?")) {
                ps.setString(1, hashSessionToken(token));
                ps.executeUpdate();
            }
        }
        setSessionCookie(ex, "", 0);
    }

    static String clientKey(HttpExchange ex) {
        InetSocketAddress remote = ex.getRemoteAddress();
        return remote == null ? "unknown" : remote.getAddress().getHostAddress();
    }

    static boolean isLoginBlocked(String key) {
        LoginAttempt attempt = LOGIN_ATTEMPTS.get(key);
        return attempt != null && attempt.lockedUntil > System.currentTimeMillis();
    }

    static void noteFailedLogin(String key) {
        long now = System.currentTimeMillis();
        LOGIN_ATTEMPTS.compute(key, (ignored, previous) -> {
            if (previous == null || now - previous.windowStarted > LOGIN_WINDOW_MILLIS) {
                return new LoginAttempt(1, now, 0);
            }
            int failures = previous.failures + 1;
            long lockedUntil = failures >= MAX_LOGIN_FAILURES
                ? now + LOGIN_WINDOW_MILLIS : 0;
            return new LoginAttempt(failures, previous.windowStarted, lockedUntil);
        });
    }

    static boolean isCrossSiteRequest(HttpExchange ex) {
        return "cross-site".equalsIgnoreCase(
            ex.getRequestHeaders().getFirst("Sec-Fetch-Site")
        );
    }

    static void createDatabase() {
        String[] tables = {
            "CREATE TABLE IF NOT EXISTS farmers (" +
            "id INTEGER PRIMARY KEY AUTOINCREMENT," +
            "name TEXT NOT NULL, phone TEXT, village TEXT," +
            "land_area REAL)",

            "CREATE TABLE IF NOT EXISTS farms (" +
            "id INTEGER PRIMARY KEY AUTOINCREMENT," +
            "farmer_id INTEGER, location TEXT, soil_type TEXT," +
            "area REAL, crop_name TEXT)",

            "CREATE TABLE IF NOT EXISTS crops (" +
            "id INTEGER PRIMARY KEY AUTOINCREMENT," +
            "name TEXT, variety TEXT, sowing_date TEXT," +
            "harvest_date TEXT, status TEXT)",

            "CREATE TABLE IF NOT EXISTS tasks (" +
            "id INTEGER PRIMARY KEY AUTOINCREMENT," +
            "title TEXT, assigned_to TEXT, due_date TEXT," +
            "status TEXT DEFAULT 'Pending')",

            "CREATE TABLE IF NOT EXISTS irrigation (" +
            "id INTEGER PRIMARY KEY AUTOINCREMENT," +
            "field_name TEXT, method TEXT, irrigation_date TEXT," +
            "water_litres REAL, status TEXT)",

            "CREATE TABLE IF NOT EXISTS equipment (" +
            "id INTEGER PRIMARY KEY AUTOINCREMENT," +
            "name TEXT, category TEXT, condition TEXT," +
            "last_service TEXT)",

            "CREATE TABLE IF NOT EXISTS labor (" +
            "id INTEGER PRIMARY KEY AUTOINCREMENT," +
            "name TEXT, role TEXT, phone TEXT, daily_wage REAL)",

            "CREATE TABLE IF NOT EXISTS harvests (" +
            "id INTEGER PRIMARY KEY AUTOINCREMENT," +
            "crop_name TEXT, harvest_date TEXT," +
            "quantity_tons REAL, selling_price REAL, quality TEXT)",

            "CREATE TABLE IF NOT EXISTS sensor_readings (" +
            "id INTEGER PRIMARY KEY AUTOINCREMENT," +
            "field_name TEXT, ph REAL, temperature REAL," +
            "water_level REAL, recorded_at TEXT DEFAULT CURRENT_TIMESTAMP)",

            "CREATE TABLE IF NOT EXISTS auth_users (" +
            "id INTEGER PRIMARY KEY CHECK(id=1)," +
            "username TEXT NOT NULL COLLATE NOCASE UNIQUE," +
            "password_salt TEXT NOT NULL, password_hash TEXT NOT NULL," +
            "created_at TEXT DEFAULT CURRENT_TIMESTAMP)",

            "CREATE TABLE IF NOT EXISTS auth_sessions (" +
            "token_hash TEXT PRIMARY KEY, username TEXT NOT NULL," +
            "expires_at INTEGER NOT NULL)"
        };

        try (Connection con = connect();
             Statement st = con.createStatement()) {
            for (String sql : tables) {
                st.execute(sql);
            }
            for (String column : List.of("latitude", "longitude")) {
                boolean exists = false;
                try (ResultSet rs = st.executeQuery("PRAGMA table_info(farms)")) {
                    while (rs.next()) if (column.equals(rs.getString("name"))) exists = true;
                }
                if (!exists) st.execute("ALTER TABLE farms ADD COLUMN " + column + " REAL");
            }
            System.out.println("Database created successfully!");
        } catch (SQLException e) {
            System.err.println("Could not create the database. Check that the SQLite JDBC JAR is on the classpath.");
            e.printStackTrace();
        }
    }

    // ================= DATABASE OPERATIONS =================

    static final Map<String, List<String>> MODULES = new LinkedHashMap<>();

    static {
        MODULES.put("farmers",
            Arrays.asList("name", "phone", "village", "land_area"));
        MODULES.put("farms",
            Arrays.asList("farmer_id", "location", "soil_type", "area", "crop_name", "latitude", "longitude"));
        MODULES.put("crops",
            Arrays.asList("name", "variety", "sowing_date", "harvest_date", "status"));
        MODULES.put("tasks",
            Arrays.asList("title", "assigned_to", "due_date"));
        MODULES.put("irrigation",
            Arrays.asList("field_name", "method", "irrigation_date", "water_litres", "status"));
        MODULES.put("equipment",
            Arrays.asList("name", "category", "condition", "last_service"));
        MODULES.put("labor",
            Arrays.asList("name", "role", "phone", "daily_wage"));
        MODULES.put("harvests",
            Arrays.asList("crop_name", "harvest_date", "quantity_tons", "selling_price", "quality"));
        MODULES.put("sensor_readings",
            Arrays.asList("field_name", "ph", "temperature", "water_level"));
    }

    static List<Map<String, Object>> getRecords(String table) throws SQLException {
        if (!MODULES.containsKey(table)) {
            throw new IllegalArgumentException("Invalid module");
        }

        List<Map<String, Object>> records = new ArrayList<>();

        try (Connection con = connect();
             Statement st = con.createStatement();
             ResultSet rs = st.executeQuery(
                 "SELECT * FROM " + table + " ORDER BY id DESC")) {

            ResultSetMetaData md = rs.getMetaData();

            while (rs.next()) {
                Map<String, Object> row = new LinkedHashMap<>();
                for (int i = 1; i <= md.getColumnCount(); i++) {
                    row.put(md.getColumnName(i), rs.getObject(i));
                }
                records.add(row);
            }
        }

        return records;
    }

    static void addRecord(String table, Map<String, String> data) throws SQLException {
        if (!MODULES.containsKey(table)) {
            throw new IllegalArgumentException("Invalid module");
        }

        List<String> fields = MODULES.get(table);
        List<String> requiredFields = Arrays.asList(
            "name", "title", "location", "field_name", "crop_name", "assigned_to"
        );

        for (String field : fields) {
            String value = data.getOrDefault(field, "").trim();
            if (requiredFields.contains(field) && value.isEmpty()) {
                throw new IllegalArgumentException(field + " is required");
            }
        }

        if ("farms".equals(table)) {
            coordinate(data.get("latitude"), 90);
            coordinate(data.get("longitude"), 180);
        }
        String columns = String.join(",", fields);
        String placeholders = String.join(",",
            Collections.nCopies(fields.size(), "?"));
        String sql = "INSERT INTO " + table + " (" + columns +
            ") VALUES (" + placeholders + ")";

        List<String> numericFields = Arrays.asList(
            "farmer_id", "area", "land_area", "water_litres",
            "daily_wage", "quantity_tons", "selling_price",
            "ph", "temperature", "water_level", "latitude", "longitude"
        );

        try (Connection con = connect();
             PreparedStatement ps = con.prepareStatement(sql)) {

            for (int i = 0; i < fields.size(); i++) {
                String field = fields.get(i);
                String value = data.getOrDefault(field, "").trim();

                if (value.isEmpty()) {
                    ps.setNull(i + 1, numericFields.contains(field)
                        ? Types.REAL : Types.VARCHAR);
                } else if (numericFields.contains(field)) {
                    try {
                        ps.setDouble(i + 1, Double.parseDouble(value));
                    } catch (NumberFormatException e) {
                        throw new IllegalArgumentException(
                            "Please enter a valid number for " + field
                        );
                    }
                } else {
                    ps.setString(i + 1, value);
                }
            }

            ps.executeUpdate();
        }
    }

    static double coordinate(String value, double limit) {
        try {
            double n = Double.parseDouble(value);
            if (Double.isFinite(n) && Math.abs(n) <= limit) return n;
        } catch (RuntimeException ignored) {}
        throw new IllegalArgumentException("Invalid or missing GPS coordinate");
    }

    static void updateTask(int id, String action) throws SQLException {
        String sql;

        if ("complete".equals(action)) {
            sql = "UPDATE tasks SET status='Completed' WHERE id=?";
        } else if ("delete".equals(action)) {
            sql = "DELETE FROM tasks WHERE id=?";
        } else {
            throw new IllegalArgumentException("Invalid action");
        }

        try (Connection con = connect();
             PreparedStatement ps = con.prepareStatement(sql)) {
            ps.setInt(1, id);
            int affected = ps.executeUpdate();
            if (affected == 0) {
                throw new IllegalArgumentException("Task not found");
            }
        }
    }

    // ================= DASHBOARD STATISTICS =================

    static Map<String, Object> getDashboard() throws SQLException {
        Map<String, Object> data = new LinkedHashMap<>();

        try (Connection con = connect();
             Statement st = con.createStatement()) {

            String[] tables = {"farmers", "farms", "crops", "tasks", "harvests"};

            for (String table : tables) {
                try (ResultSet rs = st.executeQuery(
                    "SELECT COUNT(*) FROM " + table)) {
                    rs.next();
                    data.put(table, rs.getInt(1));
                }
            }

            try (ResultSet rs = st.executeQuery(
                "SELECT COALESCE(SUM(quantity_tons),0) FROM harvests")) {
                rs.next();
                data.put("yield", rs.getDouble(1));
            }

            try (ResultSet rs = st.executeQuery(
                "SELECT COALESCE(AVG(ph),0), " +
                "COALESCE(AVG(temperature),0), " +
                "COALESCE(AVG(water_level),0) FROM sensor_readings")) {
                rs.next();
                data.put("ph", rs.getDouble(1));
                data.put("temperature", rs.getDouble(2));
                data.put("water", rs.getDouble(3));
            }
        }

        return data;
    }

    // ================= JSON CONVERSION =================

    static String json(Object obj) {
        if (obj == null) return "null";

        if (obj instanceof Number || obj instanceof Boolean) {
            return obj.toString();
        }

        if (obj instanceof Map<?, ?> map) {
            StringJoiner result = new StringJoiner(",", "{", "}");
            map.forEach((key, value) ->
                result.add(json(key.toString()) + ":" + json(value)));
            return result.toString();
        }

        if (obj instanceof Iterable<?> list) {
            StringJoiner result = new StringJoiner(",", "[", "]");
            for (Object item : list) {
                result.add(json(item));
            }
            return result.toString();
        }

        StringBuilder escaped = new StringBuilder("\"");
        String value = obj.toString();

        for (int i = 0; i < value.length(); i++) {
            char ch = value.charAt(i);
            switch (ch) {
                case '"' -> escaped.append("\\\"");
                case '\\' -> escaped.append("\\\\");
                case '\b' -> escaped.append("\\b");
                case '\f' -> escaped.append("\\f");
                case '\n' -> escaped.append("\\n");
                case '\r' -> escaped.append("\\r");
                case '\t' -> escaped.append("\\t");
                default -> {
                    if (ch < 0x20) {
                        escaped.append(String.format("\\u%04x", (int) ch));
                    } else {
                        escaped.append(ch);
                    }
                }
            }
        }

        return escaped.append('"').toString();
    }

    // ================= HTTP REQUEST HANDLING =================

    static Map<String, String> readForm(HttpExchange ex) throws IOException {
        byte[] requestBody = ex.getRequestBody().readNBytes(16_385);
        if (requestBody.length > 16_384) {
            throw new IllegalArgumentException("Form submission is too large.");
        }
        String body = new String(requestBody, StandardCharsets.UTF_8);

        Map<String, String> data = new HashMap<>();

        if (body.isEmpty()) return data;

        for (String pair : body.split("&")) {
            String[] parts = pair.split("=", 2);
            String key = URLDecoder.decode(parts[0], StandardCharsets.UTF_8);
            String value = parts.length == 2
                ? URLDecoder.decode(parts[1], StandardCharsets.UTF_8)
                : "";
            data.put(key, value);
        }

        return data;
    }

    static void send(HttpExchange ex, int status,
                     String response, String type) throws IOException {
        byte[] bytes = response.getBytes(StandardCharsets.UTF_8);
        Headers headers = ex.getResponseHeaders();
        headers.set("Content-Type", type + "; charset=UTF-8");
        headers.set("Cache-Control", "no-store");
        headers.set("X-Content-Type-Options", "nosniff");
        headers.set("Referrer-Policy", "strict-origin-when-cross-origin");
        if ("https".equalsIgnoreCase(
                ex.getRequestHeaders().getFirst("X-Forwarded-Proto"))) {
            headers.set("Strict-Transport-Security", "max-age=63072000");
        }

        ex.sendResponseHeaders(status, bytes.length);
        try (OutputStream out = ex.getResponseBody()) {
            out.write(bytes);
        }
    }

    static Account findAccount(String username) throws SQLException {
        try (Connection con = connect();
             PreparedStatement ps = con.prepareStatement(
                 "SELECT username, password_salt, password_hash FROM auth_users WHERE username=?")) {
            ps.setString(1, username);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() ? new Account(
                    rs.getString("username"),
                    rs.getString("password_salt"),
                    rs.getString("password_hash")
                ) : null;
            }
        }
    }

    static void handleAuth(HttpExchange ex, String[] parts, String method)
            throws IOException, SQLException, GeneralSecurityException {
        if (parts.length != 2) {
            send(ex, 404, "{\"error\":\"Not found\"}", "application/json");
            return;
        }

        String action = parts[1];
        if ("status".equals(action) && "GET".equals(method)) {
            String username = authenticatedUsername(ex);
            Map<String, Object> result = new LinkedHashMap<>();
            result.put("setupRequired", !adminAccountExists());
            result.put("authenticated", username != null);
            if (username != null) result.put("username", username);
            send(ex, 200, json(result), "application/json");
            return;
        }

        if (!"POST".equals(method)) {
            send(ex, 405, "{\"error\":\"Method not allowed\"}",
                "application/json");
            return;
        }

        if ("logout".equals(action)) {
            revokeSession(ex);
            send(ex, 200, "{\"success\":true}", "application/json");
            return;
        }

        Map<String, String> data = readForm(ex);
        String username = data.getOrDefault("username", "").trim();
        String password = data.getOrDefault("password", "");
        if (!username.matches("[A-Za-z0-9._@+-]{3,100}")
                || password.length() < 12 || password.length() > 128) {
            send(ex, 400,
                "{\"error\":\"Enter a valid username and a password between 12 and 128 characters.\"}",
                "application/json");
            return;
        }

        if ("setup".equals(action)) {
            if (!password.equals(data.getOrDefault("confirm", ""))) {
                send(ex, 400, "{\"error\":\"Passwords do not match.\"}",
                    "application/json");
                return;
            }
            byte[] salt = new byte[16];
            SECURE_RANDOM.nextBytes(salt);
            String saltText = Base64.getEncoder().encodeToString(salt);
            String passwordHash = derivePasswordHash(password, salt);
            try (Connection con = connect();
                 PreparedStatement ps = con.prepareStatement(
                     "INSERT INTO auth_users(id, username, password_salt, password_hash) VALUES(1,?,?,?)")) {
                ps.setString(1, username);
                ps.setString(2, saltText);
                ps.setString(3, passwordHash);
                ps.executeUpdate();
            } catch (SQLException e) {
                if (e.getErrorCode() == 19 || (e.getMessage() != null
                        && e.getMessage().toLowerCase(Locale.ROOT).contains("constraint"))) {
                    send(ex, 409,
                        "{\"error\":\"Admin setup has already been completed. Please sign in.\"}",
                        "application/json");
                    return;
                }
                throw e;
            }
            createSession(ex, username);
            LOGIN_ATTEMPTS.remove(clientKey(ex));
            send(ex, 201, json(Map.of("success", true, "username", username)),
                "application/json");
            return;
        }

        if ("login".equals(action)) {
            String client = clientKey(ex);
            if (isLoginBlocked(client)) {
                send(ex, 429,
                    "{\"error\":\"Too many sign-in attempts. Try again in 15 minutes.\"}",
                    "application/json");
                return;
            }
            Account account = findAccount(username);
            String salt = account == null
                ? Base64.getEncoder().encodeToString(new byte[16])
                : account.salt;
            String expected = account == null
                ? Base64.getEncoder().encodeToString(new byte[32])
                : account.passwordHash;
            boolean validPassword = passwordMatches(password, salt, expected);
            if (account == null || !validPassword) {
                noteFailedLogin(client);
                send(ex, 401,
                    "{\"error\":\"Incorrect username or password.\"}",
                    "application/json");
                return;
            }
            createSession(ex, account.username);
            LOGIN_ATTEMPTS.remove(client);
            send(ex, 200,
                json(Map.of("success", true, "username", account.username)),
                "application/json");
            return;
        }

        send(ex, 404, "{\"error\":\"Not found\"}", "application/json");
    }

    static void handleAPI(HttpExchange ex) throws IOException {
        try {
            String path = ex.getRequestURI().getPath();
            String apiPath = path.replaceFirst("^/api/?", "");
            String[] parts = apiPath.split("/");
            String module = parts[0];
            String method = ex.getRequestMethod();

            if (isCrossSiteRequest(ex)) {
                send(ex, 403, "{\"error\":\"Cross-site request blocked\"}",
                    "application/json");
                return;
            }

            if ("auth".equals(module)) {
                handleAuth(ex, parts, method);
                return;
            }

            if (!"GET".equals(method) && !"POST".equals(method)) {
                send(ex, 405, "{\"error\":\"Method not allowed\"}",
                    "application/json");
                return;
            }

            if (authenticatedUsername(ex) == null) {
                send(ex, 401, "{\"error\":\"Authentication required\"}",
                    "application/json");
                return;
            }

            if ("dashboard".equals(module) && "GET".equals(method)) {
                send(ex, 200, json(getDashboard()), "application/json");
                return;
            }

            if ("tasks".equals(module) && parts.length == 2
                    && "POST".equals(method)) {
                Map<String, String> data = readForm(ex);
                updateTask(Integer.parseInt(parts[1]), data.get("action"));
                send(ex, 200, "{\"success\":true}", "application/json");
                return;
            }

            if ("GET".equals(method)) {
                send(ex, 200, json(getRecords(module)), "application/json");
            } else {
                addRecord(module, readForm(ex));
                send(ex, 201, "{\"success\":true}", "application/json");
            }

        } catch (IllegalArgumentException e) {
            send(ex, 400, json(Map.of("error", e.getMessage())),
                "application/json");
        } catch (SQLException e) {
            e.printStackTrace();
            send(ex, 500, "{\"error\":\"Database error\"}",
                "application/json");
        } catch (Exception e) {
            e.printStackTrace();
            send(ex, 500, "{\"error\":\"Server error\"}",
                "application/json");
        }
    }

    // ================= FRONTEND HTML =================

    static final String HTML = """
    <!DOCTYPE html>
    <html>
    <head>
        <title>AgriSense - Digital Farming Assistant</title>
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
        <link rel="stylesheet" href="https://unpkg.com/leaflet@1.9.4/dist/leaflet.css">
        <script src="https://unpkg.com/leaflet@1.9.4/dist/leaflet.js"></script>
        <style>
        *{box-sizing:border-box}
        body{margin:0;font-family:Arial;background:#f1f5f2;color:#26372b}
        .sidebar{width:235px;background:#fff;height:100vh;position:fixed;padding:20px;overflow-y:auto}
        .brand{font-size:25px;color:#198b45;font-weight:bold;margin-bottom:30px}
        .sidebar a{display:block;padding:13px;color:#59665c;text-decoration:none;border-radius:7px;margin:5px 0}
        .sidebar a:hover,.sidebar a.active{background:#e5f5e9;color:#16833e}
        .main{margin-left:235px;padding:25px}
        header{background:white;padding:18px 25px;border-radius:10px;margin-bottom:22px;display:flex;justify-content:space-between}
        h1{font-size:25px}
        h2{font-size:19px}
        .cards{display:grid;grid-template-columns:repeat(4,1fr);gap:15px;margin-bottom:20px}
        .card,.panel{background:white;padding:20px;border-radius:12px;margin-bottom:18px;box-shadow:0 2px 8px #00000008}
        .card h2{font-size:28px;color:#168c46}
        .card p,.muted{color:#819087}
        .grid{display:grid;grid-template-columns:1fr 1fr;gap:15px}
        form{display:flex;flex-wrap:wrap;gap:10px;margin:15px 0}
        input,select{padding:11px;border:1px solid #dce5df;border-radius:6px;flex:1;min-width:130px}
        button{background:#168d46;color:white;padding:11px 16px;border:0;border-radius:6px;cursor:pointer}
        button:hover{background:#107538}
        table{width:100%;border-collapse:collapse;min-width:500px}
        th,td{text-align:left;padding:12px;border-bottom:1px solid #e9eee9}
        th{background:#f2f8f3}
        .tablebox{overflow-x:auto}
        .weather{background:#e8f6eb;padding:20px;border-radius:10px}
        .status{color:#168d46;font-weight:bold}
        .section{scroll-margin-top:20px}
        #farmMap{height:340px;border-radius:10px;margin:15px 0;z-index:0}
        .sidebar details a{padding-left:24px}.sidebar summary{cursor:pointer;padding:13px;color:#16833e;font-weight:bold}
        .weatherResult{white-space:pre-line;line-height:1.7}
        footer{text-align:center;color:#87958b;padding:20px}
        [hidden]{display:none!important}
        .auth-screen{min-height:100vh;display:flex;align-items:center;justify-content:center;padding:24px;background:linear-gradient(145deg,#e8f6eb,#f1f5f2 55%,#e3f2e7)}
        .auth-card{width:min(100%,440px);padding:28px 32px;background:#fff;border:1px solid #e1ebe3;border-radius:18px;box-shadow:0 18px 48px #203c2917}
        .auth-brand{display:flex;align-items:center;gap:10px;margin-bottom:19px;color:#168b45;font-size:25px;font-weight:700}
        .auth-mark{display:grid;place-items:center;width:42px;height:42px;border-radius:13px;background:#e8f6eb;font-size:21px}
        .auth-eyebrow{margin:0 0 9px;color:#168b45;font-size:11px;font-weight:700;letter-spacing:.12em}
        .auth-card h1{margin:0 0 10px;color:#26372b;font-size:26px;line-height:1.2}
        .auth-copy{margin:0;color:#718078;line-height:1.6}
        .auth-card form{display:grid;grid-template-columns:1fr;gap:12px;margin:18px 0 0}
        .auth-field{display:grid;gap:7px;color:#39483d;font-size:13px;font-weight:600}
        .auth-hint{color:#819087;font-size:12px;font-weight:400}
        .auth-field input{width:100%;min-width:0;padding:12px 13px;border:1px solid #dce5df;border-radius:8px;font:inherit;font-weight:400;outline:none}
        .auth-field input:focus{border-color:#168b45;box-shadow:0 0 0 3px #168b4520}
        .auth-card button{width:100%;margin-top:5px;padding:13px;font-weight:700}
        .auth-card button:disabled{cursor:wait;opacity:.65}
        .auth-status{min-height:20px;margin:18px 0 0;color:#16833e;font-size:13px;line-height:1.5}
        .auth-status[data-error=true]{color:#b42318}
        .auth-footer{margin:17px 0 0;padding-top:13px;border-top:1px solid #edf1ed;color:#87958b;font-size:12px;line-height:1.5}
        .account-actions{display:flex;align-items:center;gap:12px}
        .logout-button{padding:8px 12px;background:#eff6f0;color:#16833e;font-size:13px}
        .logout-button:hover{background:#e1f1e4}
        @media(max-width:900px){.sidebar{width:180px}.main{margin-left:180px}.cards{grid-template-columns:repeat(2,1fr)}}
        @media(max-width:600px){.sidebar{position:relative;width:100%;height:auto}.sidebar a{display:inline-block;padding:8px}.main{margin:0;padding:12px}.cards,.grid{grid-template-columns:1fr}header{font-size:12px}.auth-card{padding:28px 22px}.account-actions{gap:7px}}
        @media(max-height:700px){.auth-screen{padding:12px}.auth-card{padding:22px 28px}.auth-brand{margin-bottom:14px}.auth-mark{width:36px;height:36px}.auth-card h1{font-size:24px}.auth-copy{line-height:1.4}.auth-card form{gap:9px;margin-top:14px}.auth-field{gap:5px}.auth-field input{padding:9px 12px}.auth-status{margin-top:12px}.auth-footer{margin-top:10px;padding-top:9px}}
        </style>
    </head>
    <body>
    <div class="auth-screen" id="authScreen">
        <main class="auth-card">
            <div class="auth-brand"><span class="auth-mark" aria-hidden="true">A</span>AgriSense</div>
            <p class="auth-eyebrow">FARM OPERATIONS PORTAL</p>
            <h1 id="authTitle">Secure sign in</h1>
            <p class="auth-copy" id="authCopy">Checking administrator account setup…</p>
            <form id="setupPanel" hidden>
                <label class="auth-field" for="setupUsername">Administrator username
                    <input id="setupUsername" name="username" type="text" autocomplete="username" minlength="3" maxlength="100" required>
                </label>
                <label class="auth-field" for="setupPassword">Create password
                    <input id="setupPassword" name="password" type="password" autocomplete="new-password" minlength="12" maxlength="128" aria-describedby="passwordHint" required>
                    <span class="auth-hint" id="passwordHint">Use a password between 12 and 128 characters.</span>
                </label>
                <label class="auth-field" for="setupConfirm">Confirm password
                    <input id="setupConfirm" name="confirm" type="password" autocomplete="new-password" minlength="12" maxlength="128" required>
                </label>
                <button type="submit">Create administrator account</button>
            </form>
            <form id="loginPanel" hidden>
                <label class="auth-field" for="loginUsername">Username
                    <input id="loginUsername" name="username" type="text" autocomplete="username" minlength="3" maxlength="100" required>
                </label>
                <label class="auth-field" for="loginPassword">Password
                    <input id="loginPassword" name="password" type="password" autocomplete="current-password" minlength="12" maxlength="128" required>
                </label>
                <button type="submit">Sign in</button>
            </form>
            <p class="auth-status" id="authStatus" role="status" aria-live="polite"></p>
            <p class="auth-footer">Administrator access is protected. Passwords are stored as salted hashes and sessions expire automatically.</p>
        </main>
    </div>
    <div id="appShell" hidden>
    <div class="sidebar">
        <div class="brand">🌱 AgriSense</div>
        <a href="#dashboard">▦ Dashboard</a>
        <a href="#farmers">♙ Farmers</a>
        <a href="#farms">⌂ Farms</a>
        <a href="#crops">🌾 Crop Management</a>
        <details open><summary>🌿 Crop Evaluation</summary>
        <a href="#sensor_readings">🌱 Soil & Water</a>
        <a href="#weather">☀ Weather</a>
        <a href="#irrigation">💧 Irrigation</a>
        <a href="#cropRecommendation">🌾 Crop Recommendation</a>
        </details>
        <a href="#equipment">⚙ Equipment</a>
        <a href="#tasks">☷ Task Management</a>
        <a href="#labor">♟ Labor Management</a>
        <a href="#harvests">🌾 Harvest & Sales</a>
        <a href="#reports">📊 Reports</a>
    </div>

    <div class="main">
    <header>
        <b>AgriSense Digital Farming Assistant</b>
        <div class="account-actions">
            <span>👤 <span id="headerAccount">Farm Administrator</span></span>
            <button class="logout-button" id="logoutBtn" type="button">Log out</button>
        </div>
    </header>

    <section id="dashboard" class="section">
        <h1>Good Morning, Farmer! 🌱</h1>
        <p>Manage your farm operations in one place.</p>
        <div class="cards">
            <div class="card"><p>Total Farmers</p><h2 id="farmersCount">0</h2></div>
            <div class="card"><p>Total Farms</p><h2 id="farmsCount">0</h2></div>
            <div class="card"><p>Crop Records</p><h2 id="cropsCount">0</h2></div>
            <div class="card"><p>Harvest Yield</p><h2 id="yieldCount">0</h2><small>Tons</small></div>
        </div>

        <div class="grid">
            <div class="panel">
                <h2>Harvest Analytics</h2>
                <canvas id="chart"></canvas>
            </div>
            <div class="panel">
                <h2>Soil & Water Metrics</h2>
                <div class="weather">
                    <h3>Average Soil pH: <span id="ph">0</span></h3>
                    <h3>Temperature: <span id="temp">0</span> °C</h3>
                    <h3>Water Level: <span id="water">0</span> L</h3>
                </div>
            </div>
        </div>
    </section>

    <div id="modules"></div>

    <section id="weather" class="panel section">
        <h2>☀ Weather Information</h2>
        <p>Select the actual field on the map, use your device location while at the farm, or enter GPS coordinates.</p>
        <form id="locationForm">
          <select id="savedFarm"><option value="">Choose a saved farm</option></select>
          <input id="farmLabel" placeholder="Village / landmark / field name">
          <input id="latitude" type="number" step="any" min="-90" max="90" placeholder="Latitude" required>
          <input id="longitude" type="number" step="any" min="-180" max="180" placeholder="Longitude" required>
          <button type="button" onclick="detectGPS()">Detect My Location</button>
          <button type="submit">Get Farm Weather</button>
          <button type="button" onclick="copyToFarm()">Use in Farm Registration</button>
        </form>
        <div id="farmMap"></div>
        <p id="locationStatus" role="status">Map starts near Mangalagiri for navigation only. No farm selected.</p>
        <div class="cards">
            <div class="card">Temperature<h2 id="wt">—</h2></div>
            <div class="card">Humidity<h2 id="wh">—</h2></div>
            <div class="card">Wind Speed<h2 id="ww">—</h2></div>
            <div class="card">Rain Chance<h2 id="wr">—</h2></div>
        </div>
        <p id="weatherResult" class="muted" role="status">Select a farm to retrieve live weather.</p>
        <p class="muted">Weather is a model-based estimate for the selected coordinates, not an on-farm sensor reading. Soil and irrigation records remain manually entered.</p>
    </section>

    <section id="cropRecommendation" class="panel section">
        <h2>🌾 Crop Recommendation</h2>
        <p>Crop suggestions appear automatically after fetching farm weather. Optional soil details refine the shortlist.</p>
        <form onsubmit="recommendCrop();return false">
            <select id="recSoil"><option value="">Soil type</option><option value="clay">Clay / black soil</option><option value="loam">Loam / alluvial</option><option value="sand">Sandy / sandy loam</option></select>
            <input id="recPH" type="number" min="0" max="14" step="any" placeholder="Soil pH">
            <input id="recTemp" type="number" step="any" placeholder="Live temperature (°C)" readonly>
            <select id="recWater"><option value="">Water availability</option><option value="low">Low</option><option value="medium">Medium</option><option value="high">High</option></select>
            <select id="recSeason"><option value="">Season</option><option value="kharif">Kharif</option><option value="rabi">Rabi</option><option value="summer">Summer</option></select>
            <button type="submit">Recommend Crops</button>
        </form>
        <div id="recResult" class="weather" role="status">Select a field and fetch weather to get crop suggestions.</div>
        <p class="muted">Indicative rule-based screening only. Confirm with local agricultural experts, soil tests, drainage and seasonal forecasts before planting. Current weather is not a seasonal forecast.</p>
    </section>

    <section id="reports" class="panel section">
        <h2>📊 Reports & Analytics</h2>
        <p>Export your farming records as CSV files.</p>
        <button onclick="exportData()">Export Reports</button>
    </section>

    <footer>AgriSense © 2026 | Digital Farming Assistant</footer>
    </div>
    </div>

    <script>
    const config = {
      farmers: {
        title:"Farmer Management",
        fields:[["name","Farmer Name","text"],["phone","Phone","text"],["village","Village","text"],["land_area","Land Area (acres)","number"]],
        columns:["id","name","phone","village","land_area"]
      },
      farms: {
        title:"Farm Management",
        fields:[["farmer_id","Farmer ID","number"],["location","Location","text"],["soil_type","Soil Type","text"],["area","Area (acres)","number"],["crop_name","Crop Name","text"],["latitude","Latitude","number"],["longitude","Longitude","number"]],
        columns:["id","farmer_id","location","soil_type","area","crop_name","latitude","longitude"]
      },
      crops: {
        title:"Crop Management",
        fields:[["name","Crop Name","text"],["variety","Variety","text"],["sowing_date","Sowing Date","date"],["harvest_date","Harvest Date","date"],["status","Status","text"]],
        columns:["id","name","variety","sowing_date","harvest_date","status"]
      },
      sensor_readings: {
        title:"Soil & Water Monitoring",
        fields:[["field_name","Field Name","text"],["ph","Soil pH","number"],["temperature","Temperature","number"],["water_level","Water Level (L)","number"]],
        columns:["id","field_name","ph","temperature","water_level","recorded_at"]
      },
      irrigation: {
        title:"Irrigation Management",
        fields:[["field_name","Field Name","text"],["method","Method","text"],["irrigation_date","Date","date"],["water_litres","Water Litres","number"],["status","Status","text"]],
        columns:["id","field_name","method","irrigation_date","water_litres","status"]
      },
      equipment: {
        title:"Equipment Management",
        fields:[["name","Equipment Name","text"],["category","Category","text"],["condition","Condition","text"],["last_service","Last Service","date"]],
        columns:["id","name","category","condition","last_service"]
      },
      tasks: {
        title:"Task Management",
        fields:[["title","Task Name","text"],["assigned_to","Assigned To","text"],["due_date","Due Date","date"]],
        columns:["id","title","assigned_to","due_date","status"]
      },
      labor: {
        title:"Labor Management",
        fields:[["name","Worker Name","text"],["role","Role","text"],["phone","Phone","text"],["daily_wage","Daily Wage","number"]],
        columns:["id","name","role","phone","daily_wage"]
      },
      harvests: {
        title:"Harvest & Sales",
        fields:[["crop_name","Crop Name","text"],["harvest_date","Harvest Date","date"],["quantity_tons","Quantity (tons)","number"],["selling_price","Selling Price","number"],["quality","Quality","text"]],
        columns:["id","crop_name","harvest_date","quantity_tons","selling_price","quality"]
      }
    };

    let chart;
    let appInitialized = false;

    function setAuthMessage(message, isError = false) {
      const status = document.getElementById("authStatus");
      status.textContent = message;
      status.dataset.error = String(isError);
    }

    function displayAuthForm(setupRequired) {
      document.getElementById("authScreen").hidden = false;
      document.getElementById("appShell").hidden = true;
      document.getElementById("setupPanel").hidden = !setupRequired;
      document.getElementById("loginPanel").hidden = setupRequired;
      document.getElementById("authTitle").textContent = setupRequired
        ? "Create your administrator account" : "Welcome back";
      document.getElementById("authCopy").textContent = setupRequired
        ? "Set up the administrator sign-in for this AgriSense workspace."
        : "Sign in to securely manage your farm operations.";
    }

    function showApplication(username) {
      document.getElementById("authScreen").hidden = true;
      document.getElementById("appShell").hidden = false;
      document.getElementById("headerAccount").textContent = username;
      initializeApplication();
    }

    async function loadAuthState() {
      try {
        const response = await fetch("/api/auth/status", {
          credentials: "same-origin",
          cache: "no-store"
        });
        const result = await response.json();
        if (!response.ok) throw new Error(result.error || "Could not check account status.");
        if (result.authenticated) {
          showApplication(result.username);
          return;
        }
        displayAuthForm(result.setupRequired);
        setAuthMessage("");
      } catch (error) {
        displayAuthForm(false);
        setAuthMessage("Could not reach AgriSense. Check that the app is running, then try again.", true);
      }
    }

    async function submitAuth(event, action) {
      event.preventDefault();
      const form = event.currentTarget;
      const button = form.querySelector("button[type=submit]");
      button.disabled = true;
      setAuthMessage(action === "setup" ? "Creating your account…" : "Signing in…");

      try {
        const response = await fetch("/api/auth/" + action, {
          method: "POST",
          credentials: "same-origin",
          headers: {"Content-Type": "application/x-www-form-urlencoded"},
          body: new URLSearchParams(new FormData(form))
        });
        const result = await response.json();
        if (!response.ok) {
          if (response.status === 409 && action === "setup") {
            await loadAuthState();
            setAuthMessage(result.error, true);
            return;
          }
          throw new Error(result.error || "Sign-in failed.");
        }
        form.reset();
        setAuthMessage("");
        showApplication(result.username);
      } catch (error) {
        setAuthMessage(error.message, true);
      } finally {
        button.disabled = false;
      }
    }

    async function signOut() {
      const button = document.getElementById("logoutBtn");
      button.disabled = true;
      try {
        await fetch("/api/auth/logout", {
          method: "POST",
          credentials: "same-origin"
        });
      } finally {
        button.disabled = false;
        displayAuthForm(false);
        setAuthMessage("You have been signed out.");
        document.getElementById("loginPanel").reset();
      }
    }

    document.getElementById("setupPanel")
      .addEventListener("submit", event => submitAuth(event, "setup"));
    document.getElementById("loginPanel")
      .addEventListener("submit", event => submitAuth(event, "login"));

    function makeModules() {
      const root = document.getElementById("modules");

      for (const [module, c] of Object.entries(config)) {
        const section = document.createElement("section");
        section.id = module;
        section.className = "panel section";

        const fields = c.fields.map(f =>
          `<input name="${f[0]}" type="${f[2]}" ${["latitude","longitude"].includes(f[0]) ? 'step="any"' : ""} placeholder="${f[1]}" required>`
        ).join("");

        let headers = c.columns.map(x =>
          `<th>${x.replaceAll("_"," ")}</th>`
        ).join("");

        if (module === "tasks") headers += "<th>Actions</th>";

        section.innerHTML = `
          <h2>${c.title}</h2>
          <form id="form-${module}">
            ${fields}
            <button type="submit">Add Record</button>
          </form>
          <div class="tablebox">
            <table>
              <thead><tr>${headers}</tr></thead>
              <tbody id="table-${module}"></tbody>
            </table>
          </div>
        `;

        root.appendChild(section);

        document.getElementById("form-" + module)
          .addEventListener("submit", e => saveRecord(e, module));
      }

      Object.keys(config).forEach(loadRecords);
    }

    async function api(url, options = {}) {
      const response = await fetch(url, {
        ...options,
        credentials: "same-origin"
      });
      const result = await response.json();

      if (response.status === 401) {
        displayAuthForm(false);
        setAuthMessage("Your session expired. Sign in again.", true);
      }
      if (!response.ok) {
        throw new Error(result.error || "Request failed");
      }

      return result;
    }

    function escapeHTML(value) {
      return String(value ?? "").replace(/[&<>"']/g, c => ({
        "&":"&amp;", "<":"&lt;", ">":"&gt;",
        '"':"&quot;", "'":"&#39;"
      })[c]);
    }

    async function saveRecord(event, module) {
      event.preventDefault();
      const form = event.target;

      try {
        await api("/api/" + module, {
          method:"POST",
          headers:{"Content-Type":"application/x-www-form-urlencoded"},
          body:new URLSearchParams(new FormData(form))
        });

        form.reset();
        await loadRecords(module);
        if (module === "farms") await refreshFarms();
        await loadDashboard();
        alert("Record added successfully!");
      } catch (error) {
        alert(error.message);
      }
    }

    async function loadRecords(module) {
      try {
        const records = await api("/api/" + module);
        const columns = config[module].columns;
        const tbody = document.getElementById("table-" + module);

        tbody.innerHTML = records.map(row => {
          let cells = columns.map(key =>
            `<td>${escapeHTML(row[key])}</td>`
          ).join("");

          if (module === "tasks") {
            cells += `<td>
              ${row.status !== "Completed"
                ? `<button onclick="taskAction(${Number(row.id)},'complete')">Complete</button>`
                : ""}
              <button onclick="taskAction(${Number(row.id)},'delete')">Delete</button>
            </td>`;
          }

          return `<tr>${cells}</tr>`;
        }).join("");
      } catch (error) {
        console.error("Could not load " + module + ":", error);
      }
    }

    async function taskAction(id, action) {
      try {
        await api("/api/tasks/" + id, {
          method:"POST",
          headers:{"Content-Type":"application/x-www-form-urlencoded"},
          body:new URLSearchParams({action})
        });

        await loadRecords("tasks");
        await loadDashboard();
      } catch (error) {
        alert(error.message);
      }
    }

    async function loadDashboard() {
      try {
        const data = await api("/api/dashboard");

        document.getElementById("farmersCount").textContent = data.farmers;
        document.getElementById("farmsCount").textContent = data.farms;
        document.getElementById("cropsCount").textContent = data.crops;
        document.getElementById("yieldCount").textContent = data.yield;
        document.getElementById("ph").textContent = Number(data.ph).toFixed(1);
        document.getElementById("temp").textContent = Number(data.temperature).toFixed(1);
        document.getElementById("water").textContent = Number(data.water).toFixed(1);

        const harvests = await api("/api/harvests");

        if (chart) chart.destroy();

        chart = new Chart(document.getElementById("chart"), {
          type:"bar",
          data:{
            labels:harvests.map(x => x.crop_name),
            datasets:[{
              label:"Harvest Quantity (tons)",
              data:harvests.map(x => x.quantity_tons),
              backgroundColor:"#28a45d"
            }]
          },
          options:{responsive:true}
        });
      } catch (error) {
        console.error("Could not load dashboard:", error);
      }
    }

    async function exportData() {
      try {
        for (const module of Object.keys(config)) {
          const records = await api("/api/" + module);
          if (!records.length) continue;

          const columns = config[module].columns;
          const csv = [
            columns.join(","),
            ...records.map(row =>
              columns.map(key =>
                '"' + String(row[key] ?? "").replaceAll('"', '""') + '"'
              ).join(",")
            )
          ].join("\\n");

          const blobUrl = URL.createObjectURL(
            new Blob([csv], {type:"text/csv;charset=utf-8;"})
          );

          const link = document.createElement("a");
          link.href = blobUrl;
          link.download = module + ".csv";
          document.body.appendChild(link);
          link.click();
          link.remove();
          URL.revokeObjectURL(blobUrl);
        }

        alert("Reports exported successfully!");
      } catch (error) {
        alert("Export failed: " + error.message);
      }
    }

    let farmMap, farmMarker, weatherRequest = 0, locationVersion = 0, cropWeather = null;
    const el = id => document.getElementById(id);
    function coords() {
      const a = el("latitude").value, b = el("longitude").value;
      const lat = Number(a), lon = Number(b);
      if (!a || !b || !Number.isFinite(lat) || !Number.isFinite(lon) || Math.abs(lat)>90 || Math.abs(lon)>180)
        throw new Error("Enter valid latitude and longitude.");
      return {lat,lon};
    }
    function clearWeather() { cropWeather = null; el("recTemp").value=""; el("recResult").textContent="Fetch weather for the selected field first."; for (const id of ["wt","wh","ww","wr"]) el(id).textContent = "—"; }
    function setLocation(lat, lon, message) {
      locationVersion++;
      weatherRequest++;
      clearWeather();
      el("weatherResult").textContent = "Location changed. Get Farm Weather to refresh.";
      el("latitude").value = lat.toFixed(6);
      el("longitude").value = lon.toFixed(6);
      el("locationStatus").textContent = message;
      if (farmMap) {
        if (farmMarker) farmMarker.setLatLng([lat,lon]);
        else farmMarker = L.marker([lat,lon]).addTo(farmMap);
        farmMap.setView([lat,lon], Math.max(farmMap.getZoom(),15));
      }
    }
    function detectGPS() {
      if (!navigator.geolocation) { el("locationStatus").textContent = "GPS unavailable. Select on map or enter coordinates."; return; }
      el("locationStatus").textContent = "Requesting device location...";
      const version = ++locationVersion;
      navigator.geolocation.getCurrentPosition(p => {
        if (version !== locationVersion) return;
        el("farmLabel").value = "";
        setLocation(p.coords.latitude,p.coords.longitude,"Device location; reported accuracy ±" + Math.round(p.coords.accuracy) + " m. Confirm this is your farm.");
      }, e => { if (version === locationVersion) el("locationStatus").textContent = "Location unavailable: " + e.message + ". Use map or coordinates."; }, {enableHighAccuracy:true,timeout:15000,maximumAge:0});
    }
    function copyToFarm() {
      try {
        const {lat,lon} = coords();
        const form = el("form-farms");
        form.elements.latitude.value = lat;
        form.elements.longitude.value = lon;
        form.elements.location.value = el("farmLabel").value.trim() || `${lat}, ${lon}`;
        el("farms").scrollIntoView();
      } catch(e) { alert(e.message); }
    }
    async function refreshFarms() {
      try {
        const farms = await api("/api/farms");
        el("savedFarm").replaceChildren(new Option("Choose a saved farm", ""));
        for (const f of farms) {
          if (f.latitude == null || f.longitude == null) continue;
          const option = new Option(`${f.location} — ${f.crop_name}`, String(f.id));
          option.dataset.lat = f.latitude; option.dataset.lon = f.longitude;
          option.dataset.label = f.location;
          el("savedFarm").append(option);
        }
      } catch(e) { el("locationStatus").textContent = "Could not load saved farms: " + e.message; }
    }
    async function getWeather(event) {
      event.preventDefault();
      const request = ++weatherRequest;
      try {
        const {lat,lon} = coords();
        setLocation(lat,lon,"Selected coordinates: " + lat + ", " + lon);
        const active = weatherRequest;
        el("weatherResult").textContent = "Fetching live weather...";
        const params = new URLSearchParams({latitude:lat,longitude:lon,current:"temperature_2m,relative_humidity_2m,precipitation,wind_speed_10m,weather_code",daily:"precipitation_sum,precipitation_probability_max",timezone:"auto",forecast_days:2});
        const response = await fetch("https://api.open-meteo.com/v1/forecast?" + params);
        if (!response.ok) throw new Error("Weather service unavailable");
        const data = await response.json();
        if (active !== weatherRequest) return;
        const c = data.current, d = data.daily;
        el("wt").textContent = c.temperature_2m + "°C";
        el("wh").textContent = c.relative_humidity_2m + "%";
        el("ww").textContent = c.wind_speed_10m + " km/h";
        el("wr").textContent = d.precipitation_probability_max[0] + "%";
        el("weatherResult").textContent = "Open-Meteo • " + lat + ", " + lon + " • " + c.time;
        cropWeather = {t:c.temperature_2m, humidity:c.relative_humidity_2m, rain:d.precipitation_sum[0], chance:d.precipitation_probability_max[0], date:c.time};
        el("recTemp").value = cropWeather.t;
        recommendCrop();
      } catch(e) { if (weatherRequest === request || weatherRequest === request+1) el("weatherResult").textContent = "Weather unavailable: " + e.message; }
    }
    function recommendCrop(){
        if (!cropWeather || !Number.isFinite(cropWeather.t)) {el("recResult").textContent="Fetch farm weather first.";return;}
        const soil=el("recSoil").value, ph=el("recPH").value, t=cropWeather.t, water=el("recWater").value;
        const month=Number(cropWeather.date.slice(5,7));
        const season=el("recSeason").value || (month>=6&&month<=10?"kharif":month>=3&&month<=5?"summer":"rabi");
        const rules=[
            ["Paddy (rice)",["clay","loam"],5.5,7.5,20,35,["high"],["kharif","rabi"]],
            ["Cotton",["clay","loam"],6,8,21,35,["medium"],["kharif"]],
            ["Maize",["loam","sand"],5.5,7.5,18,32,["medium","high"],["kharif","rabi"]],
            ["Groundnut",["sand","loam"],5.5,7,22,32,["low","medium"],["kharif","rabi","summer"]],
            ["Sorghum",["clay","loam","sand"],5.5,8,20,35,["low","medium"],["kharif","rabi"]],
            ["Chickpea",["loam","clay"],6,8,15,28,["low","medium"],["rabi"]],
            ["Green gram",["loam","sand"],6,7.5,25,35,["low","medium"],["kharif","summer"]]
        ];
        const ranked=rules.map(r=>{
          const checks=[["temperature",t>=r[4]&&t<=r[5]],["season",r[7].includes(season)]];
          if(soil)checks.push(["soil",r[1].includes(soil)]);
          if(ph!=="")checks.push(["pH",Number(ph)>=r[2]&&Number(ph)<=r[3]]);
          if(water)checks.push(["water availability",r[6].includes(water)]);
          return {name:r[0],checks,score:checks.filter(x=>x[1]).length/checks.length};
        }).sort((a,b)=>b.score-a.score);
        const result=el("recResult"); result.replaceChildren();
        const intro=document.createElement("p");
        intro.textContent=`Weather: ${t}°C, humidity ${cropWeather.humidity??"unknown"}%, today's forecast rain ${cropWeather.rain??"unknown"} mm. Season: ${season} (approximate unless selected).`;
        result.append(intro);
        const list=document.createElement("ol");
        ranked.slice(0,3).forEach(r=>{const item=document.createElement("li");const failed=r.checks.filter(x=>!x[1]).map(x=>x[0]);item.textContent=r.name+" — "+Math.round(r.score*100)+"% rule match. "+(failed.length?"Check: "+failed.join(", "):"Matches available inputs.");list.append(item);});
        result.append(list);
        const note=document.createElement("p");note.textContent="Weather-based preliminary shortlist, not planting advice. Humidity and daily rain are context only; they cannot establish seasonal water availability. Enter soil and irrigation details to refine results. Low scores indicate poor matches.";result.append(note);

    }
    function initializeApplication() {
      if (appInitialized) return;
      appInitialized = true;
      makeModules();
      loadDashboard();
      refreshFarms();
      document.getElementById("logoutBtn")
        .addEventListener("click", signOut);
      if (typeof L !== "undefined") {
        farmMap = L.map("farmMap").setView([16.43,80.55],12);
        L.tileLayer("https://tile.openstreetmap.org/{z}/{x}/{y}.png",{maxZoom:19,attribution:"© OpenStreetMap contributors"}).addTo(farmMap);
        farmMap.on("click", e => { el("farmLabel").value = ""; setLocation(e.latlng.lat,e.latlng.lng,"Manually selected field. Enter its village or landmark above."); });
      } else el("farmMap").textContent = "Map unavailable. GPS and manual coordinates remain available.";
      el("savedFarm").addEventListener("change", e => {
        const o = e.target.selectedOptions[0];
        if (!o.value) return;
        el("farmLabel").value = o.dataset.label;
        setLocation(Number(o.dataset.lat),Number(o.dataset.lon),"Saved farm selected.");
      });
      for (const id of ["latitude","longitude"]) el(id).addEventListener("input", () => {locationVersion++; weatherRequest++; clearWeather(); el("weatherResult").textContent="Coordinates changed. Refresh weather.";});
      el("locationForm").addEventListener("submit",getWeather);
    }

    loadAuthState();
    </script>
    </body>
    </html>
    """;

    // ================= START SERVER =================

    public static void main(String[] args) throws Exception {
        createDatabase();

        HttpServer server = HttpServer.create(
            new InetSocketAddress(8080), 0
        );

        server.createContext("/api/", AgriSense::handleAPI);

        server.createContext("/", exchange -> {
            if (!"GET".equals(exchange.getRequestMethod())) {
                send(exchange, 405, "Method not allowed", "text/plain");
                return;
            }
            exchange.getResponseHeaders().set("X-Frame-Options", "SAMEORIGIN");
            exchange.getResponseHeaders().set(
                "Permissions-Policy", "geolocation=(self), camera=(), microphone=()"
            );
            send(exchange, 200, HTML, "text/html");
        });

        server.setExecutor(
            java.util.concurrent.Executors.newCachedThreadPool()
        );

        server.start();

        System.out.println("----------------------------------");
        System.out.println("AgriSense Website Started!");
        System.out.println("Open: http://localhost:8080");
        System.out.println("----------------------------------");
    }
}
