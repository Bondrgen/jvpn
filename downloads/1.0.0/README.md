# JVPN (IntelliJ IDEA loyihasi)

Windows uchun o'zingiz sozlaydigan VPN: bitta dasturda server va klient.

## IntelliJ'da ochish
1. IntelliJ IDEA: **File -> Open** -> shu papkadagi `pom.xml` -> **Open as Project**.
2. **File -> Project Structure -> Project SDK**: JDK 22 yoki yuqori (JDK 25 tavsiya).
3. Yuqoridagi ishga tushirish ro'yxatidan **JVPN (GUI)** ni tanlang (Maven yuklanishini kuting).
4. Dastur virtual adapter yaratadi, shuning uchun **IntelliJ ni "Run as administrator"** bilan oching.

## Jar yig'ish
    mvn package          ->  target/JVPN.jar   (wintun.dll ichida)
    java -jar target/JVPN.jar   (administrator CMD)

## Tuzilishi
    src/main/java/Vpn.java                      dastur (UI, Noise handshake, sessiya, Windows qismi)
    src/main/java/com/southernstorm/noise/      noise-java kutubxonasi (MIT), o'zgartirilmagan manba
    src/main/resources/wintun.dll               Wintun adapteri (amd64), jar ichidan chiqariladi
    src/test/java/T6,T8,T9.java                 qo'lda ishga tushiriladigan sinovlar (main metodli)
    launcher/stub.c, app.manifest               JVPN.exe ishga tushirgichi (mingw bilan yig'iladi)
    licenses/                                   uchinchi tomon litsenziyalari

## Kriptografiya
Noise `NoisePSK_IK_25519_ChaChaPoly_SHA256`: X25519, ChaCha20-Poly1305, SHA-256 (HKDF-HMAC-SHA256).
Kutubxona: noise-java (commit 49377b6dfc6a1e75740bce2318118291a57c0d6e).
Qo'shimcha: PBKDF2-HMAC-SHA256 (parol -> PSK), HMAC-SHA256 (mac1), AES-128 (sarlavha niqobi, JDK).
