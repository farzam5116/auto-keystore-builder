
package com.autokeystore;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.http.*;
import java.io.*;
import java.nio.file.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.regex.*;

@SpringBootApplication
@RestController
public class KeystoreApplication {

    private final Map<String, Path> files = new ConcurrentHashMap<>();

    public static void main(String[] args) {
        SpringApplication.run(KeystoreApplication.class, args);
    }

    private String page(String body) {
        return """
        <!DOCTYPE html>
        <html lang="fa" dir="rtl">
        <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width,initial-scale=1">
        <title>Auto Keystore Pro</title>
        <style>
        body{background:#101827;color:#fff;font-family:tahoma;padding:15px}
        .panel{max-width:520px;margin:20px auto;background:#1e293b;
        padding:22px;border-radius:15px}
        input,select,button{width:100%;padding:13px;margin:9px 0;
        border:0;border-radius:8px;box-sizing:border-box}
        button{background:#f59e0b;font-weight:bold}
        h2{color:#fbbf24}
        a{color:#38bdf8}
        pre{white-space:pre-wrap;overflow-wrap:anywhere;
        direction:ltr;text-align:left;background:#0b1220;padding:12px}
        </style></head><body>
        <div class="panel">
        <h2>Auto Keystore Pro</h2>
        """ + body + """
        </div></body></html>
        """;
    }

    @GetMapping("/")
    public String home() {
        return page("""
        <h3>ساخت Keystore جدید</h3>
        <form action="/api/create" method="post">
        <input name="alias" placeholder="نام Alias" required>
        <input name="password" type="password"
        placeholder="رمز عبور حداقل ۶ کاراکتر" required>
        <select name="format">
        <option value="both">هر دو استاندارد</option>
        <option value="JKS">JKS</option>
        <option value="PKCS12">PKCS12</option>
        </select>
        <button>ساخت و آزمایش</button>
        </form>
        <hr>
        <h3>بررسی فایل موجود</h3>
        <form action="/api/verify" method="post"
        enctype="multipart/form-data">
        <label>انتخاب فایل Keystore</label>
        <input type="file" name="file" required>
        <input type="password" name="password"
        placeholder="رمز Keystore" required>
        <select name="format">
        <option value="JKS">JKS</option>
        <option value="PKCS12">PKCS12</option>
        </select>
        <button>بررسی و نمایش اطلاعات</button>
        </form>
        """);
    }

    private String runKeytool(Path path, String password,
                              String format) throws Exception {
        Process process = new ProcessBuilder(
            "keytool", "-list", "-v",
            "-keystore", path.toString(),
            "-storepass", password,
            "-storetype", format
        ).redirectErrorStream(true).start();

        ExecutorService executor = Executors.newSingleThreadExecutor();
        Future<String> output = executor.submit(() -> {
            try (InputStream in = process.getInputStream()) {
                return new String(in.readAllBytes(),
                    java.nio.charset.StandardCharsets.UTF_8);
            }
        });

        try {
            if (!process.waitFor(30, TimeUnit.SECONDS)) {
                process.destroyForcibly();
                throw new RuntimeException("مهلت آزمایش تمام شد");
            }

            String result = output.get(5, TimeUnit.SECONDS);

            if (process.exitValue() != 0) {
                throw new RuntimeException(
                    "رمز، نوع فایل یا ساختار Keystore معتبر نیست.");
            }

            return result;
        } finally {
            executor.shutdownNow();
        }
    }

    @PostMapping("/api/verify")
    public ResponseEntity<String> verify(
        @RequestParam("file") MultipartFile file,
        @RequestParam String password,
        @RequestParam String format) {

        Path temp = null;

        try {
            if (file.isEmpty() || file.getSize() > 10_000_000) {
                throw new RuntimeException("فایل خالی یا بزرگ‌تر از ۱۰ مگابایت است");
            }

            if (password.isEmpty() ||
                !List.of("JKS", "PKCS12").contains(format)) {
                throw new RuntimeException("ورودی نامعتبر است");
            }

            temp = Files.createTempFile("keystore-check-", ".tmp");
            file.getInputStream().transferTo(
                Files.newOutputStream(temp));

            String output = runKeytool(temp, password, format);

            Pattern pattern = Pattern.compile(
                "(?m)^Alias name: (.+)$");
            Matcher matcher = pattern.matcher(output);

            StringBuilder aliases = new StringBuilder();
            int count = 0;

            while (matcher.find()) {
                count++;
                aliases.append("<p>Alias: ")
                    .append(escape(matcher.group(1)))
                    .append("</p>");
            }

            String details = output.length() > 14000
                ? output.substring(0, 14000) : output;

            return ResponseEntity.ok(page(
                "<h2>آزمایش موفق بود</h2>" +
                "<p>استاندارد: " + format + "</p>" +
                "<p>تعداد Alias: " + count + "</p>" +
                aliases +
                "<h3>اطلاعات گواهی و کلید</h3><pre>" +
                escape(details) + "</pre>" +
                "<a href='/'>بازگشت</a>"
            ));

        } catch (Exception e) {
            return ResponseEntity.badRequest().body(page(
                "<h2>آزمایش ناموفق</h2><p>" +
                escape(e.getMessage()) +
                "</p><a href='/'>بازگشت</a>"
            ));
        } finally {
            if (temp != null) {
                try { Files.deleteIfExists(temp); }
                catch (IOException ignored) {}
            }
        }
    }

    private String escape(String value) {
        return value.replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace("\"", "&quot;")
            .replace("'", "&#39;");
    }

    @PostMapping("/api/create")
    public ResponseEntity<String> create(
        @RequestParam String alias,
        @RequestParam String password,
        @RequestParam String format) {

        Path dir = null;

        try {
            if (!alias.matches("[A-Za-z0-9._-]{1,40}") ||
                password.length() < 6 ||
                !List.of("both","JKS","PKCS12").contains(format)) {
                throw new RuntimeException("اطلاعات ورودی نامعتبر است");
            }

            dir = Files.createTempDirectory("keystore-");
            List<String> types = format.equals("both")
                ? List.of("JKS","PKCS12") : List.of(format);

            StringBuilder result = new StringBuilder(
                "<h2>نتیجه ساخت و آزمایش</h2>");

            for (String type : types) {
                Path output = dir.resolve(alias +
                    (type.equals("JKS") ? ".jks" : ".p12"));

                Process process = new ProcessBuilder(
                    "keytool", "-genkeypair",
                    "-alias", alias,
                    "-keyalg", "RSA",
                    "-keysize", "2048",
                    "-validity", "3650",
                    "-dname", "CN=" + alias,
                    "-storetype", type,
                    "-keystore", output.toString(),
                    "-storepass", password,
                    "-keypass", password
                ).redirectErrorStream(true).start();

                String log;
                try (InputStream in = process.getInputStream()) {
                    log = new String(in.readAllBytes());
                }

                if (!process.waitFor(30, TimeUnit.SECONDS) ||
                    !Files.exists(output)) {
                    process.destroyForcibly();
                    throw new RuntimeException("ساخت " + type + " ناموفق");
                }

                runKeytool(output, password, type);

                String id = UUID.randomUUID().toString();
                files.put(id, output);

                result.append("<p>").append(type)
                    .append(": ساخته و آزمایش شد. ")
                    .append("<a href='/api/download/")
                    .append(id).append("'>دانلود فایل</a></p>");
            }

            return ResponseEntity.ok(page(
                result + "<p>عملیات با موفقیت انجام شد.</p>" +
                "<a href='/'>بازگشت</a>"
            ));

        } catch (Exception e) {
            return ResponseEntity.internalServerError().body(
                page("<h3>خطا</h3><p>" +
                escape(e.getMessage()) + "</p><a href='/'>بازگشت</a>")
            );
        }
    }

    @GetMapping("/api/download/{id}")
    public ResponseEntity<byte[]> download(@PathVariable String id)
        throws IOException {

        Path path = files.get(id);

        if (path == null || !Files.exists(path)) {
            return ResponseEntity.notFound().build();
        }

        byte[] data = Files.readAllBytes(path);

        return ResponseEntity.ok()
            .header(HttpHeaders.CONTENT_DISPOSITION,
                "attachment; filename=\"" +
                path.getFileName() + "\"")
            .contentType(MediaType.APPLICATION_OCTET_STREAM)
            .body(data);
    }
}
