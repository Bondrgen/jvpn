JVPN — Local Offline VPN for Windows

JVPN is an open-source, serverless local VPN written in Java (JDK 22+) for Windows. Designed to operate during internet shutdowns, blackouts, or isolated local network scenarios, JVPN creates encrypted peer-to-peer tunnels over local networks (LAN / Wi-Fi) using the WinTun virtual network adapter.

Cryptographic Design

JVPN avoids custom cryptographic primitives and implements the NoisePSK_IK_25519_ChaChaPoly_SHA256 handshake and transport protocol, combined with standard Java Cryptography Architecture (JCA) primitives:

Function	Algorithm / Primitive	Implementation
Key Exchange
	X25519 (Curve25519)	noise-java (vendored)
Authenticated Encryption
	ChaCha20-Poly1305	noise-java (vendored)
Hashing & Key Derivation
	SHA-256, HKDF-HMAC-SHA256	noise-java (vendored)
Password Key Derivation
	PBKDF2-HMAC-SHA256 (600,000 iterations)	Java (JDK)
Packet Validation (mac1)
	HMAC-SHA256, SHA-256	Java (JDK)
Packet Number Obfuscation
	AES-128 (Single Block)	Java (JDK)
Random Number Generation
	CSPRNG (SecureRandom)	Java (JDK)

Note on Third-Party Code: This repository vendors the source code of noise-java by Rhys Weatherley (Southern Storm Software, MIT License, commit 49377b6dfc6a1e75740bce2318118291a57c0d6e), which provides pure-Java implementations of Curve25519 and ChaCha20-Poly1305 without relying on JCE.

Project Structure

Показать код
Скачать диаграмму в формате SVG

Prerequisites

• Operating System: Windows 10 / 11 (x64)
• Java Development Kit: JDK 22 or newer
• Build Tool: Apache Maven 3.8+ (or IntelliJ IDEA)
• Privileges: Administrator rights (required by Windows to create and configure the WinTun virtual network adapter)

Building and Running


Option 1: Using IntelliJ IDEA (Recommended for Development)

1. Run IntelliJ IDEA as Administrator (required for WinTun adapter creation).
2. Open the project via File → Open and select pom.xml.
3. Ensure Project SDK is set to JDK 22+.
4. Select the JVPN run configuration from the top toolbar and click Run.

Option 2: Building via Command Line (Maven)

To compile the source code and package the executable JAR:
bash
mvn clean package
Используйте код с осторожностью.
The compiled artifact will be generated at target/JVPN.jar. Run it from an Administrator Command Prompt / PowerShell:
bash
java -jar target/JVPN.jar
Используйте код с осторожностью.

Running Tests

The repository includes unit and integration tests (T6.java, T8.java, T9.java) verifying packet framing, cryptographic handshakes, and transport integrity. Run them via Maven:
bash
mvn test
Используйте код с осторожностью.

Security & Audit Status

• Status: Experimental / Pre-Audit.
• While underlying primitives (NoisePSK_IK_25519_ChaChaPoly_SHA256) are standard, the custom packet framing, header obfuscation, replay protection, and WinTun native bindings have not yet undergone a formal third-party security audit.
• If you discover a security vulnerability, please report it privately to the maintainers before opening a public issue.

License

• JVPN Core: Specify License MIT 
• noise-java: MIT License (see licenses/ directory)
• WinTun: Prebuilt binary (wintun.dll) by WireGuard / Jason A. Donenfeld
