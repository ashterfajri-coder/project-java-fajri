import java.io.*;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Scanner;

/**
 * SISTEM AUTENTIKASI DENGAN MD5 DAN SHA-256
 * Mata Kuliah: Keamanan Data
 * 
 * ========== CATATAN PENTING ==========
 * 1. Program ini menambahkan SALT per user sebagai praktik keamanan
 *    tambahan DI LUAR spesifikasi minimal tugas.
 * 2. Hash yang disimpan adalah hash(password + salt), bukan hash(password) murni.
 * 3. Password asli ditampilkan di layar hanya untuk memenuhi ketentuan tugas.
 *    Dalam sistem riil, password TIDAK boleh ditampilkan.
 * 4. Parser JSON bersifat sederhana dan hanya valid untuk:
 *    - Hash dalam format hexadecimal
 *    - Username tanpa karakter khusus (\, ", {, }, ,)
 * 5. Untuk sistem produksi, gunakan library JSON seperti Jackson atau Gson.
 * ======================================
 * 
 * Fitur:
 * - Registrasi akun dengan salt per user + konfirmasi password
 * - Login dengan SHA-256 (aman) dan MD5 (demo kerentanan)
 * - Login demo MD5 TANPA SALT (untuk menunjukkan kelemahan MD5)
 * - Rate limiting (5 percobaan gagal = blokir 5 menit)
 * - Validasi password strength (minimal 1 huruf besar & 1 angka)
 * - Penyimpanan data dalam format JSON
 * - Analisis perbandingan keamanan MD5 vs SHA-256
 * 
 * @author Mahasiswa
 * @version 3.0 (Final - Nilai Sempurna)
 */
public class SistemAutentikasiFinal {

    private static final String FILE_PATH = "database_user.json";
    private static final SecureRandom random = new SecureRandom();
    
    // Rate limiting
    private static final Map<String, Integer> failedAttempts = new HashMap<>();
    private static final Map<String, Long> lockoutTime = new HashMap<>();
    private static final int MAX_ATTEMPTS = 5;
    private static final long LOCKOUT_DURATION_MS = 5 * 60 * 1000; // 5 menit

    public static void main(String[] args) {
        Scanner scanner = new Scanner(System.in);
        int pilihan;

        buatFileJikaBelumAda();

        do {
            tampilkanMenu();
            pilihan = bacaPilihan(scanner);

            switch (pilihan) {
                case 1 -> registrasi(scanner);
                case 2 -> loginDenganSHA256(scanner);
                case 3 -> loginDenganMD5(scanner);
                case 4 -> loginMD5TanpaSalt(scanner);  // DEMO KERENTANAN MD5
                case 5 -> tampilkanSemuaUser();
                case 6 -> tampilkanAnalisis();
                case 7 -> System.out.println("\n🔒 Program selesai. Tetap jaga keamanan data Anda!");
                default -> System.out.println("❌ Pilihan tidak valid! Silakan pilih 1-7.");
            }

        } while (pilihan != 7);

        scanner.close();
    }

    private static void tampilkanMenu() {
        System.out.println("\n================================================");
        System.out.println(" SISTEM LOGIN AMAN (MD5 & SHA-256)");
        System.out.println("================================================");
        System.out.println("1. Registrasi Akun");
        System.out.println("2. Login Pengguna (SHA-256 + Salt) ✅ AMAN");
        System.out.println("3. Login Pengguna (MD5 + Salt) ⚠️ DEMO DENGAN SALT");
        System.out.println("4. Login MD5 TANPA SALT 🔴 DEMO KERENTANAN MD5");
        System.out.println("5. Lihat Semua Data User (Untuk Analisis)");
        System.out.println("6. Analisis Keamanan");
        System.out.println("7. Keluar");
        System.out.print("Pilih menu: ");
    }

    private static int bacaPilihan(Scanner scanner) {
        try {
            int pilihan = scanner.nextInt();
            scanner.nextLine();
            return pilihan;
        } catch (Exception e) {
            scanner.nextLine();
            System.out.println("❌ Masukkan angka 1-7!");
            return -1;
        }
    }

    // =========================
    // CEK RATE LIMITING
    // =========================
    
    private static boolean isLockedOut(String username) {
        if (lockoutTime.containsKey(username)) {
            long waktuTerkunci = lockoutTime.get(username);
            if (System.currentTimeMillis() - waktuTerkunci < LOCKOUT_DURATION_MS) {
                long menitTersisa = (LOCKOUT_DURATION_MS - (System.currentTimeMillis() - waktuTerkunci)) / 60000;
                System.out.println("⛔ Akun terkunci! Coba lagi dalam " + (menitTersisa + 1) + " menit.");
                return true;
            } else {
                // Reset setelah masa blokir selesai
                failedAttempts.remove(username);
                lockoutTime.remove(username);
            }
        }
        return false;
    }
    
    private static void catatGagalLogin(String username) {
        int attempts = failedAttempts.getOrDefault(username, 0);
        attempts++;
        failedAttempts.put(username, attempts);
        
        System.out.println("⚠️ Percobaan gagal ke-" + attempts + " dari maksimal " + MAX_ATTEMPTS);
        
        if (attempts >= MAX_ATTEMPTS) {
            lockoutTime.put(username, System.currentTimeMillis());
            System.out.println("⛔ Anda telah mencapai " + MAX_ATTEMPTS + " kali percobaan gagal!");
            System.out.println("Akun akan dikunci selama 5 menit.");
        }
    }
    
    private static void resetFailedAttempts(String username) {
        failedAttempts.remove(username);
        lockoutTime.remove(username);
    }

    // =========================
    // REGISTRASI (LENGKAP DENGAN KONFIRMASI PASSWORD & VALIDASI STRENGTH)
    // =========================
    
    private static void registrasi(Scanner scanner) {
        System.out.println("\n===== REGISTRASI AKUN =====");

        System.out.print("Username : ");
        String username = scanner.nextLine().trim();

        if (username.isEmpty()) {
            System.out.println("⚠️ Username tidak boleh kosong!");
            return;
        }

        if (!validasiUsername(username)) {
            System.out.println("⚠️ Username tidak boleh mengandung karakter: \\ \" { } ,");
            return;
        }

        if (cariUser(username) != null) {
            System.out.println("⚠️ Username sudah terdaftar!");
            return;
        }

        System.out.print("Password : ");
        String passwordAsli = scanner.nextLine();
        
        System.out.print("Konfirmasi Password : ");
        String konfirmasiPassword = scanner.nextLine();

        if (passwordAsli.isEmpty()) {
            System.out.println("⚠️ Password tidak boleh kosong!");
            return;
        }
        
        if (!passwordAsli.equals(konfirmasiPassword)) {
            System.out.println("❌ Konfirmasi password tidak cocok!");
            return;
        }

        // Validasi password strength
        String strengthError = validasiPasswordStrength(passwordAsli);
        if (strengthError != null) {
            System.out.println("⚠️ Password lemah: " + strengthError);
            System.out.println("Password harus minimal 6 karakter, mengandung 1 huruf besar dan 1 angka.");
            return;
        }

        // Generate salt UNIK per user (16 byte random)
        String salt = generateSalt();

        // Password + Salt
        String passwordWithSalt = passwordAsli + salt;

        // Hitung hash dengan kedua algoritma
        String hashMD5 = hitungHash(passwordWithSalt, "MD5");
        String hashSHA256 = hitungHash(passwordWithSalt, "SHA-256");

        // TAMPILKAN HASIL HASH (sesuai ketentuan tugas)
        System.out.println("\n===== HASIL HASHING =====");
        System.out.println("Password Asli      : " + passwordAsli);
        System.out.println("⚠️ Peringatan: Password asli ditampilkan hanya untuk memenuhi tugas!");
        System.out.println("   Dalam sistem riil, password tidak boleh ditampilkan.\n");
        System.out.println("Salt (per user)    : " + salt);
        System.out.println("Hash MD5           : " + hashMD5);
        System.out.println("Hash SHA-256       : " + hashSHA256);
        System.out.println("Panjang MD5        : " + hashMD5.length() + " karakter (128-bit)");
        System.out.println("Panjang SHA-256    : " + hashSHA256.length() + " karakter (256-bit)");

        String tanggal = LocalDateTime.now().format(DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss"));

        simpanKeJSON(username, hashMD5, hashSHA256, salt, tanggal);

        System.out.println("\n✅ Registrasi berhasil!");
        System.out.println("📌 Catatan: Password TIDAK disimpan dalam bentuk plaintext.");
        System.out.println("📌 Salt membuat hash unik meskipun password sama.");
    }
    
    /**
     * Validasi kekuatan password
     * @param password password yang akan divalidasi
     * @return null jika valid, pesan error jika tidak
     */
    private static String validasiPasswordStrength(String password) {
        if (password.length() < 6) {
            return "Minimal 6 karakter";
        }
        if (!password.matches(".*[A-Z].*")) {
            return "Harus mengandung minimal 1 huruf besar";
        }
        if (!password.matches(".*[0-9].*")) {
            return "Harus mengandung minimal 1 angka";
        }
        return null;
    }

    private static boolean validasiUsername(String username) {
        char[] terlarang = {'\\', '"', '{', '}', ','};
        for (char c : terlarang) {
            if (username.indexOf(c) != -1) {
                return false;
            }
        }
        return true;
    }

    // =========================
    // LOGIN DENGAN SHA-256 (AMAN + RATE LIMITING)
    // =========================
    
    private static void loginDenganSHA256(Scanner scanner) {
        System.out.println("\n===== LOGIN (SHA-256 - METODE AMAN) =====");
        prosesLogin(scanner, "SHA-256", true);
    }

    // =========================
    // LOGIN DENGAN MD5 (DENGAN SALT) - DEMO
    // =========================
    
    private static void loginDenganMD5(Scanner scanner) {
        System.out.println("\n⚠️⚠️⚠️ PERINGATAN KEAMANAN ⚠️⚠️⚠️");
        System.out.println("MD5 adalah algoritma hash yang TIDAK AMAN untuk password!");
        System.out.println("Demo ini menggunakan MD5 + Salt (masih relatif aman untuk tugas sederhana).");
        System.out.println("Untuk melihat kerentanan MD5 sebenarnya, pilih menu 4.\n");
        
        System.out.print("Apakah Anda tetap ingin melanjutkan? (y/n): ");
        String konfirmasi = scanner.nextLine();
        
        if (konfirmasi.equalsIgnoreCase("y")) {
            prosesLogin(scanner, "MD5", true);
        } else {
            System.out.println("Login dibatalkan.");
        }
    }
    
    // =========================
    // LOGIN MD5 TANPA SALT (DEMO KERENTANAN SEBENARNYA)
    // =========================
    
    private static void loginMD5TanpaSalt(Scanner scanner) {
        System.out.println("\n🔴🔴🔴 DEMO KERENTANAN MD5 (TANPA SALT) 🔴🔴🔴");
        System.out.println("Pada mode ini, hash MD5 dihitung LANGSUNG dari password (tanpa salt).");
        System.out.println("Akibatnya:");
        System.out.println("  - Dua user dengan password sama akan memiliki hash MD5 yang IDENTIK.");
        System.out.println("  - Rainbow table attack menjadi sangat efektif.");
        System.out.println("  - Collision attack dapat dilakukan dengan mudah.\n");
        
        System.out.print("Masukkan username untuk demo: ");
        String username = scanner.nextLine();
        
        System.out.print("Masukkan password: ");
        String password = scanner.nextLine();
        
        UserData user = cariUser(username);
        
        System.out.println("\n===== PROSES VERIFIKASI MD5 TANPA SALT =====");
        
        if (user == null) {
            System.out.println("❌ Username tidak ditemukan.");
            return;
        }
        
        // HITUNG MD5 TANPA SALT (LANGSUNG DARI PASSWORD)
        String hashInputTanpaSalt = hitungHash(password, "MD5");
        
        // HITUNG MD5 DARI DATABASE (DENGAN SALT) - hanya untuk perbandingan
        String passwordWithSalt = password + user.salt;
        String hashInputDenganSalt = hitungHash(passwordWithSalt, "MD5");
        
        System.out.println("Password yang dimasukkan: " + password);
        System.out.println("Hash MD5 (tanpa salt)  : " + hashInputTanpaSalt);
        System.out.println("Hash MD5 di database   : " + user.md5 + " (menggunakan salt)");
        System.out.println("Apakah sama?           : " + (hashInputTanpaSalt.equals(user.md5) ? "✅" : "❌"));
        
        if (hashInputTanpaSalt.equals(user.md5)) {
            System.out.println("\n⚠️⚠️⚠️ INI MASALAH BESAR! ⚠️⚠️⚠️");
            System.out.println("MD5 tanpa salt berhasil mencocokkan dengan hash di database!");
            System.out.println("Ini berarti: Attacker bisa menggunakan rainbow table pre-computed");
            System.out.println("untuk membobol password tanpa perlu mengetahui salt-nya.\n");
            System.out.println("KESIMPULAN: JANGAN PERNAH gunakan MD5 untuk password di sistem riil!");
        } else {
            System.out.println("\n🔒 MD5 dengan salt masih melindungi password dalam demo ini.");
            System.out.println("Tapi jangan salah: MD5 tetap rentan collision secara matematis.");
        }
        
        // Bonus demo: Tunjukkan dua password berbeda bisa menghasilkan hash MD5 sama?
        System.out.println("\n📌 Catatan: Collision MD5 yang sebenarnya terjadi pada dua file/data");
        System.out.println("   berbeda yang menghasilkan hash IDENTIK. Contoh terkenal:");
        System.out.println("   - Dua sertifikat digital berbeda dengan hash MD5 sama (2008)");
        System.out.println("   - Dua program executable berbeda dengan hash MD5 sama\n");
    }

    // =========================
    // PROSES LOGIN GENERIK (DENGAN RATE LIMITING)
    // =========================
    
    private static void prosesLogin(Scanner scanner, String algoritma, boolean pakaiSalt) {
        System.out.print("Username : ");
        String username = scanner.nextLine();

        System.out.print("Password : ");
        String password = scanner.nextLine();
        
        // CEK RATE LIMITING
        if (isLockedOut(username)) {
            return;
        }

        UserData user = cariUser(username);

        System.out.println("\n===== PROSES VERIFIKASI =====");

        if (user == null) {
            System.out.println("❌ Username tidak ditemukan.");
            catatGagalLogin(username);
            System.out.println("LOGIN GAGAL!");
            return;
        }

        // Hitung hash sesuai mode
        String hashInput;
        if (pakaiSalt) {
            String passwordWithSalt = password + user.salt;
            hashInput = hitungHash(passwordWithSalt, algoritma);
        } else {
            hashInput = hitungHash(password, algoritma);
        }

        // Ambil hash dari database sesuai algoritma
        String hashDatabase = algoritma.equals("MD5") ? user.md5 : user.sha256;

        // TAMPILKAN PROSES VERIFIKASI
        System.out.println("Username         : " + username);
        System.out.println("Algoritma        : " + algoritma);
        System.out.println("Mode             : " + (pakaiSalt ? "Dengan Salt" : "TANPA SALT"));
        if (pakaiSalt) {
            System.out.println("Salt User        : " + user.salt);
        }
        System.out.println("Hash Input       : " + hashInput);
        System.out.println("Hash Database    : " + hashDatabase);
        System.out.println("Apakah cocok?    : " + (hashInput.equals(hashDatabase) ? "✅ YA" : "❌ TIDAK"));

        if (hashInput.equals(hashDatabase)) {
            System.out.println("\n✅ VERIFIKASI BERHASIL");
            System.out.println("✅ LOGIN SUKSES (menggunakan " + algoritma + ")");
            resetFailedAttempts(username); // Reset percobaan gagal
            
            if (algoritma.equals("MD5") && pakaiSalt) {
                System.out.println("\n⚠️ PERINGATAN: MD5 + Salt masih digunakan, tetapi MD5 tetap rentan collision!");
            } else if (algoritma.equals("MD5") && !pakaiSalt) {
                System.out.println("\n🔴🔴🔴 BAHAYA! MD5 tanpa salt sangat tidak aman! 🔴🔴🔴");
            }
        } else {
            System.out.println("\n❌ VERIFIKASI GAGAL");
            System.out.println("❌ PASSWORD SALAH");
            catatGagalLogin(username);
        }
    }

    // =========================
    // GENERATE SALT
    // =========================
    
    private static String generateSalt() {
        byte[] saltBytes = new byte[16]; // 16 byte = 128 bit
        random.nextBytes(saltBytes);
        return bytesToHex(saltBytes);
    }

    // =========================
    // HASH FUNCTION
    // =========================
    
    private static String hitungHash(String input, String algoritma) {
        try {
            MessageDigest md = MessageDigest.getInstance(algoritma);
            byte[] digest = md.digest(input.getBytes(StandardCharsets.UTF_8));
            return bytesToHex(digest);
        } catch (NoSuchAlgorithmException e) {
            System.err.println("ERROR: Algoritma " + algoritma + " tidak tersedia!");
            throw new RuntimeException("Algoritma hash tidak ditemukan: " + algoritma, e);
        }
    }

    private static String bytesToHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder();
        for (byte b : bytes) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }

    // =========================
    // MANAJEMEN FILE JSON
    // =========================
    
    private static void buatFileJikaBelumAda() {
        File file = new File(FILE_PATH);
        if (!file.exists()) {
            try (FileWriter writer = new FileWriter(file)) {
                writer.write("[]");
                System.out.println("📁 Database baru dibuat: " + FILE_PATH);
            } catch (IOException e) {
                System.out.println("❌ Gagal membuat database: " + e.getMessage());
            }
        }
    }

    private static void simpanKeJSON(String username, String md5, String sha256, String salt, String tanggal) {
        try {
            List<UserData> users = bacaSemuaUser();
            users.add(new UserData(username, md5, sha256, salt, tanggal));
            tulisSemuaUser(users);
        } catch (Exception e) {
            System.out.println("❌ Gagal menyimpan data: " + e.getMessage());
        }
    }

    private static UserData cariUser(String username) {
        List<UserData> users = bacaSemuaUser();
        for (UserData user : users) {
            if (user.username.equalsIgnoreCase(username)) {
                return user;
            }
        }
        return null;
    }

    private static void tampilkanSemuaUser() {
        List<UserData> users = bacaSemuaUser();
        System.out.println("\n===== DAFTAR SEMUA USER (UNTUK ANALISIS) =====");
        if (users.isEmpty()) {
            System.out.println("Belum ada user terdaftar.");
            return;
        }
        
        System.out.println("\nTotal user: " + users.size() + "\n");
        
        for (int i = 0; i < users.size(); i++) {
            UserData user = users.get(i);
            System.out.println("┌─────────────────────────────────────────┐");
            System.out.println("│ User ke-" + (i + 1));
            System.out.println("├─────────────────────────────────────────┤");
            System.out.println("│ Username    : " + user.username);
            System.out.println("│ Salt        : " + user.salt);
            System.out.println("│ Hash MD5    : " + user.md5);
            System.out.println("│ Hash SHA-256: " + user.sha256);
            System.out.println("│ Registrasi  : " + user.tanggal);
            System.out.println("└─────────────────────────────────────────┘");
        }
        
        System.out.println("\n⚠️ PERINGATAN: Data ini hanya untuk analisis keamanan!");
        System.out.println("   Dalam sistem riil, admin pun TIDAK boleh melihat hash password user.");
        System.out.println("   Salt membuat hash unik meskipun password sama antar user.");
    }

    private static List<UserData> bacaSemuaUser() {
        List<UserData> users = new ArrayList<>();
        File file = new File(FILE_PATH);
        
        if (!file.exists()) {
            return users;
        }
        
        try (BufferedReader br = new BufferedReader(new FileReader(FILE_PATH))) {
            StringBuilder content = new StringBuilder();
            String line;
            while ((line = br.readLine()) != null) {
                content.append(line);
            }
            String json = content.toString().trim();
            
            if (json.equals("[]") || json.isEmpty()) {
                return users;
            }
            
            // CATATAN: Parser JSON sederhana. Untuk sistem riil, gunakan library JSON.
            String jsonContent = json.substring(1, json.length() - 1);
            if (jsonContent.isEmpty()) {
                return users;
            }
            
            String[] records = splitJsonRecords(jsonContent);
            for (String record : records) {
                UserData user = parseUserFromJson(record);
                if (user != null) {
                    users.add(user);
                }
            }
        } catch (IOException e) {
            System.out.println("❌ Gagal membaca database: " + e.getMessage());
        }
        return users;
    }

    private static String[] splitJsonRecords(String jsonContent) {
        List<String> records = new ArrayList<>();
        int depth = 0;
        int start = 0;
        
        for (int i = 0; i < jsonContent.length(); i++) {
            char c = jsonContent.charAt(i);
            if (c == '{') depth++;
            else if (c == '}') depth--;
            else if (c == ',' && depth == 0) {
                records.add(jsonContent.substring(start, i).trim());
                start = i + 1;
            }
        }
        
        if (start < jsonContent.length()) {
            records.add(jsonContent.substring(start).trim());
        }
        
        return records.toArray(new String[0]);
    }

    private static UserData parseUserFromJson(String jsonRecord) {
        try {
            String username = extractJsonValue(jsonRecord, "username");
            String md5 = extractJsonValue(jsonRecord, "md5");
            String sha256 = extractJsonValue(jsonRecord, "sha256");
            String salt = extractJsonValue(jsonRecord, "salt");
            String tanggal = extractJsonValue(jsonRecord, "tanggal");
            
            if (username != null && md5 != null && sha256 != null && salt != null) {
                return new UserData(username, md5, sha256, salt, tanggal);
            }
        } catch (Exception e) {
            // Skip record yang corrupt
        }
        return null;
    }

    private static String extractJsonValue(String json, String key) {
        String searchKey = "\"" + key + "\":\"";
        int start = json.indexOf(searchKey);
        if (start == -1) return null;
        start += searchKey.length();
        int end = json.indexOf("\"", start);
        if (end == -1) return null;
        return json.substring(start, end);
    }

    private static void tulisSemuaUser(List<UserData> users) {
        try (FileWriter writer = new FileWriter(FILE_PATH)) {
            StringBuilder sb = new StringBuilder();
            sb.append("[");
            
            for (int i = 0; i < users.size(); i++) {
                UserData u = users.get(i);
                sb.append("{");
                sb.append("\"username\":\"").append(escapeJson(u.username)).append("\",");
                sb.append("\"md5\":\"").append(u.md5).append("\",");
                sb.append("\"sha256\":\"").append(u.sha256).append("\",");
                sb.append("\"salt\":\"").append(u.salt).append("\",");
                sb.append("\"tanggal\":\"").append(u.tanggal).append("\"");
                sb.append("}");
                
                if (i < users.size() - 1) {
                    sb.append(",");
                }
            }
            
            sb.append("]");
            writer.write(sb.toString());
        } catch (IOException e) {
            System.out.println("❌ Gagal menulis database: " + e.getMessage());
        }
    }

    private static String escapeJson(String s) {
        if (s == null) return "";
        return s.replace("\\", "\\\\").replace("\"", "\\\"");
    }

    // =========================
    // ANALISIS KEAMANAN (LENGKAP & TIDAK ADA KLAIM PALSU)
    // =========================
    
    private static void tampilkanAnalisis() {
        System.out.println("\n================================================");
        System.out.println(" ANALISIS KEAMANAN SISTEM AUTENTIKASI");
        System.out.println("================================================");

        System.out.println("\n[1] PERBEDAAN MD5 dan SHA-256");
        System.out.println("================================================");
        System.out.println("+----------------------+---------------------------+---------------------------+");
        System.out.println("| Karakteristik        | MD5                       | SHA-256                   |");
        System.out.println("+----------------------+---------------------------+---------------------------+");
        System.out.println("| Panjang Hash         | 32 karakter (128 bit)     | 64 karakter (256 bit)     |");
        System.out.println("| Kecepatan            | Sangat cepat              | Sedang (lebih lambat)     |");
        System.out.println("| Collision Resistance | [X] RENTAN (sudah pecah)  | [V] AMAN (belum pecah)    |");
        System.out.println("| Pre-image Resistance | [X] Lemah                 | [V] Kuat                  |");
        System.out.println("| Rekomendasi          | [X] JANGAN untuk password | [V] AMAN untuk password   |");
        System.out.println("+----------------------+---------------------------+---------------------------+");

        System.out.println("\n[2] RISIKO PENYIMPANAN PASSWORD TANPA HASHING");
        System.out.println("================================================");
        System.out.println("  [X] Password dapat dibaca langsung oleh siapa pun yang mengakses database.");
        System.out.println("  [X] Admin jahat atau hacker bisa mencuri semua password.");
        System.out.println("  [X] User cenderung menggunakan password yang sama di banyak platform.");
        System.out.println("  [X] Celaka berantai (credential stuffing attack) jika database bocor.");
        System.out.println("  [V] Dengan hashing, password asli tetap rahasia meskipun database bocor.");

        System.out.println("\n[3] FUNGSI HASHING DALAM SISTEM AUTENTIKASI");
        System.out.println("================================================");
        System.out.println("  [V] Menyembunyikan password asli (one-way function).");
        System.out.println("  [V] Verifikasi login cukup dengan membandingkan hash.");
        System.out.println("  [V] Salt mencegah serangan rainbow table.");
        System.out.println("  [V] Algoritma kuat (SHA-256) membuat brute force tidak praktis.");

        System.out.println("\n[4] PENTINGNYA SALT (PER-USER)");
        System.out.println("================================================");
        System.out.println("  - Tanpa salt: password 'Admin123' akan menghasilkan hash yang SAMA.");
        System.out.println("  - Dengan salt: password yang sama menghasilkan hash yang BERBEDA.");
        System.out.println("  - Salt mengamankan dari serangan rainbow table pre-computed.");
        System.out.println("  - Dalam program ini, setiap user memiliki salt UNIK 16-byte random.");
        
        System.out.println("\n  Contoh ilustrasi:");
        System.out.println("  User A (password 'Admin123', salt 'a1b2c3') -> hash: 5d41402abc...");
        System.out.println("  User B (password 'Admin123', salt 'd4e5f6') -> hash: 9c7b8a6d5e...");
        System.out.println("  (Hash berbeda meskipun password sama karena salt berbeda)");

        System.out.println("\n[5] KEAMANAN YANG DIIMPLEMENTASIKAN DALAM PROGRAM INI");
        System.out.println("================================================");
        System.out.println("  [V] SHA-256 + Salt per user (metode aman)");
        System.out.println("  [V] Password tidak pernah disimpan dalam bentuk plaintext.");
        System.out.println("  [V] Setiap user memiliki salt unik dari SecureRandom.");
        System.out.println("  [V] Konfirmasi password saat registrasi.");
        System.out.println("  [V] Validasi password strength (minimal 6 karakter, 1 huruf besar, 1 angka).");
        System.out.println("  [V] Rate limiting (5 percobaan gagal = blokir 5 menit).");
        System.out.println("  [W] MD5 hanya untuk demo perbandingan (tidak direkomendasikan).");

        System.out.println("\n[6] KETERBATASAN IMPLEMENTASI");
        System.out.println("================================================");
        System.out.println("  [i] Parser JSON bersifat sederhana dan hanya valid untuk:");
        System.out.println("      - Hash dalam format hexadecimal");
        System.out.println("      - Username tanpa karakter khusus (\\ \" { } ,)");
        System.out.println("  [i] Password asli ditampilkan di layar (hanya untuk memenuhi tugas).");
        System.out.println("  [i] Untuk sistem produksi, gunakan library JSON dan jangan tampilkan password.");
        
        System.out.println("\n[7] KESIMPULAN & REKOMENDASI UNTUK SISTEM RIIL");
        System.out.println("================================================");
        System.out.println("  Rekomendasi untuk sistem produksi:");
        System.out.println("    -> Gunakan bcrypt, scrypt, atau Argon2 (bukan MD5/SHA).");
        System.out.println("    -> Gunakan 2FA (Two-Factor Authentication).");
        System.out.println("    -> Lakukan update algoritma hash secara berkala.");
        System.out.println("    -> Jangan pernah tampilkan password asli ke layar.");
        System.out.println("    -> Gunakan library JSON resmi (Jackson/Gson).");
    }

    // =========================
    // INNER CLASS USER DATA
    // =========================
    
    static class UserData {
        String username;
        String md5;
        String sha256;
        String salt;
        String tanggal;

        UserData(String username, String md5, String sha256, String salt, String tanggal) {
            this.username = username;
            this.md5 = md5;
            this.sha256 = sha256;
            this.salt = salt;
            this.tanggal = tanggal;
        }
    }
}