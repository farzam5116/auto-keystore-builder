
package com.autokeystore;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.web.bind.annotation.*;
import org.springframework.http.*;
import java.io.*;
import java.nio.file.*;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

@SpringBootApplication
@RestController
public class KeystoreApplication {

    private static final Map<String, String> files =
        new ConcurrentHashMap<>();

    public static void main(String[] args) {
        SpringApplication.run(KeystoreApplication.class, args);
    }

    @GetMapping("/")
    public String home() {
        return """
        <!DOCTYPE html>
        <html lang="fa" dir="rtl">
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width,initial-scale=1">
        <title>Auto Keystore Builder</title>
        <style>
        body{background:#101827;color:white;font-family:tahoma;
        padding:25px;text-align:center}
        .panel{max-width:480px;margin:30px auto;background:#1e293b;
        padding:25px;border-radius:16px}
        input,select,button{width:100%;padding:13px;margin:9px 0;
        border-radius:8px;border:0;box-sizing:border-box}
        button{background:#f59e0b;font-weight:bold;cursor:pointer}
        a{color:#38bdf8}
        </style>
        <div class="panel">
        <h2>Auto Keystore Builder</h2>
        <p>ساخت و آزمایش واقعی Keystore</p>
        <form action="/api/create" method="post">
        <input name="alias" placeholder="نام Alias" required>
        <input name="password" type="password"
        placeholder="رمز عبور (حداقل ۶ کاراکتر)" minlength="6" required>
        <select name="format">
        <option value="both">هر دو استاندارد</option>
        <option value="JKS">JKS</option>
        <option value="PKCS12">PKCS12</option>
        </select>
        <button>ساخت و تست Keystore</button>
        </form>
        <div id="result"></div>
        </div>
        </html>
        """;
    }

    @PostMapping("/api/create")
    public ResponseEntity<String> create(
        @RequestParam String alias,
        @RequestParam String password,
        @RequestParam String format) {

        if (!alias.matches("[A-Za-z0-9._-]{1,40}")
            || password.length() < 6
            || !List.of("both","JKS","PKCS12").contains(format)) {
            return ResponseEntity.badRequest().body("ورودی نامعتبر است");
        }

        Path dir = Paths.get(System.getProperty("java.io.tmpdir"),
            "keystore-" + UUID.randomUUID());
        List<String> results = new ArrayList<>();

        try {
            Files.createDirectories(dir);

            List<String> types = format.equals("both")
                ? List.of("JKS","PKCS12") : List.of(format);

            for (String type : types) {
                Path output = dir.resolve(alias + "." +
                    (type.equals("JKS") ? "jks" : "p12"));

                List<String> command = new ArrayList<>(List.of(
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
                ));

                Process process = new ProcessBuilder(command)
                    .redirectErrorStream(true).start();

                String log;
                try (InputStream in = process.getInputStream()) {
                    log = new String(in.readAllBytes());
                }

                if (process.waitFor() != 0 || !Files.exists(output)) {
                    throw new RuntimeException("ساخت " + type + " ناموفق: " + log);
                }

                Process test = new ProcessBuilder(
                    "keytool", "-list", "-keystore",
                    output.toString(), "-storepass", password,
                    "-storetype", type
                ).redirectErrorStream(true).start();

                String testLog;
                try (InputStream in = test.getInputStream()) {
                    testLog = new String(in.readAllBytes());
                }

                if (test.waitFor() != 0) {
                    throw new RuntimeException("آزمایش " + type + " ناموفق");
                }

                String id = UUID.randomUUID().toString();
                files.put(id, output.toString());

                results.add("<p>" + type +
                    " ساخته و آزمایش شد: <a href='/api/download/" +
                    id + "'>دانلود فایل</a></p>");
            }

            return ResponseEntity.ok(
                "<html lang='fa' dir='rtl'><meta charset='UTF-8'>" +
                "<h2>نتیجه عملیات</h2>" +
                String.join("", results) +
                "<p>آزمایش با موفقیت انجام شد.</p>" +
                "<a href='/'>بازگشت</a></html>"
            );

        } catch (Exception e) {
            return ResponseEntity.internalServerError().body(
                "خطا: " + e.getMessage());
        }
    }

    @GetMapping("/api/download/{id}")
    public ResponseEntity<byte[]> download(@PathVariable String id)
        throws IOException {

        String path = files.get(id);
        if (path == null || !Files.exists(Paths.get(path))) {
            return ResponseEntity.notFound().build();
        }

        byte[] data = Files.readAllBytes(Paths.get(path));
        String name = Paths.get(path).getFileName().toString();

        return ResponseEntity.ok()
            .header(HttpHeaders.CONTENT_DISPOSITION,
                "attachment; filename=\"" + name + "\"")
            .contentType(MediaType.APPLICATION_OCTET_STREAM)
            .body(data);
    }
}
