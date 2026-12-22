package org.insa.pki.certificatemanagement.certificateManagmentBackend.service;

import jakarta.servlet.http.HttpServletRequest;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.*;
import org.bouncycastle.cert.jcajce.*;
import org.bouncycastle.operator.*;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

import org.insa.pki.certificatemanagement.certificateManagmentBackend.dto.AuditContext;
import org.insa.pki.certificatemanagement.certificateManagmentBackend.dto.KeyRequest;
import org.insa.pki.certificatemanagement.certificateManagmentBackend.model.AuditStatus;
import org.insa.pki.certificatemanagement.certificateManagmentBackend.model.KeyEntity;
import org.insa.pki.certificatemanagement.certificateManagmentBackend.repository.KeyRepository;
import org.springframework.stereotype.Service;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import java.math.BigInteger;
import java.security.*;
import java.security.spec.ECGenParameterSpec;
import java.time.LocalDateTime;
import java.util.*;

@Service
public class HsmServiceImpl implements HsmService {

    private final KeyRepository keyRepository;
    private final AuditService auditService;
    private final SecurityThreatService threatService;

    private static final Set<String> ALLOWED_ALGOS = Set.of("RSA", "EC");

    private static final Set<String> RSA_SIGNING_ALGOS = Set.of(
            "SHA256withRSA",
            "SHA384withRSA",
            "SHA512withRSA",
            "SHA256withRSAandMGF1",
            "SHA384withRSAandMGF1",
            "SHA512withRSAandMGF1"
    );

    private static final Set<String> EC_SIGNING_ALGOS = Set.of(
            "SHA256withECDSA",
            "SHA384withECDSA",
            "SHA512withECDSA"
    );

    public HsmServiceImpl(KeyRepository keyRepository,
                          AuditService auditService,
                          SecurityThreatService threatService) {
        this.keyRepository = keyRepository;
        this.auditService = auditService;
        this.threatService = threatService;
    }

    // ─────────────────────────────────────────────
    // Resolve the registered SunPKCS11 provider
    // ─────────────────────────────────────────────
    private Provider resolveHsmProvider() {
        // Try exact name first
        Provider p = Security.getProvider("SunPKCS11-SoftHSM");
        if (p != null) return p;

        // Fallback: find any SunPKCS11 provider
        p = Arrays.stream(Security.getProviders())
                .filter(pr -> pr.getName().startsWith("SunPKCS11-"))
                .findFirst()
                .orElse(null);

        if (p != null) {
            System.out.println("⚠️  Using provider by fallback scan: " + p.getName());
            return p;
        }

        // Print all providers to help diagnose
        System.err.println("❌ No SunPKCS11 provider found. Registered providers:");
        Arrays.stream(Security.getProviders())
                .forEach(pr -> System.err.println("   - " + pr.getName()));

        throw new IllegalStateException(
                "HSM Provider not found. Check SoftHSM installation, library path, and slot ID."
        );
    }

    private String getCurrentUsername() {
        var auth = org.springframework.security.core.context.SecurityContextHolder
                .getContext()
                .getAuthentication();
        if (auth == null || !auth.isAuthenticated()) return "SYSTEM";
        return auth.getName();
    }

    @Override
    public String generateKey(KeyRequest request) {

        AuditContext ctx = new AuditContext();

        try {
            System.out.println("🔐 Starting key generation...");

            if (request == null) throw new IllegalArgumentException("Request body is null");
            if (request.getAlgorithm() == null) throw new IllegalArgumentException("Algorithm is required");

            // ── Audit context ──────────────────────────────
            ServletRequestAttributes attrs =
                    (ServletRequestAttributes) RequestContextHolder.getRequestAttributes();

            if (attrs == null) throw new IllegalStateException("No HTTP request context available");

            HttpServletRequest http = attrs.getRequest();
            String username = (http.getUserPrincipal() != null)
                    ? http.getUserPrincipal().getName()
                    : "UNKNOWN";

            ctx.setUser(username);
            ctx.setAction("GENERATE_KEY");
            ctx.setEndpoint("/api/hsm/generate");
            ctx.setIp(http.getRemoteAddr());

            // ── Validate input ─────────────────────────────
            validate(request);

            if (keyRepository.findByAlias(request.getAlias()).isPresent()) {
                throw new RuntimeException("Alias already exists: " + request.getAlias());
            }

            // ── Resolve HSM provider ───────────────────────
            Provider provider = resolveHsmProvider();
            System.out.println("✅ Using HSM provider: " + provider.getName());

            // ── Load KeyStore ──────────────────────────────
            KeyStore ks;
            try {
                ks = KeyStore.getInstance("PKCS11", provider);
                ks.load(null, request.getPassword().toCharArray());
            } catch (Exception e) {
                throw new RuntimeException(
                        "Failed to open HSM KeyStore. Check your PIN and SoftHSM slot. Details: " + e.getMessage(), e
                );
            }

            // ── Generate KeyPair ───────────────────────────
            String algo = request.getAlgorithm().toUpperCase();
            KeyPairGenerator kpg;

            try {
                if ("RSA".equals(algo)) {
                    kpg = KeyPairGenerator.getInstance("RSA", provider);
                    kpg.initialize(request.getKeySize());
                } else {
                    kpg = KeyPairGenerator.getInstance("EC", provider);
                    kpg.initialize(new ECGenParameterSpec(request.getCurveName()));
                }
            } catch (Exception e) {
                throw new RuntimeException(
                        "Failed to initialize KeyPairGenerator for " + algo + ": " + e.getMessage(), e
                );
            }

            KeyPair kp = kpg.generateKeyPair();
            System.out.println("🔑 KeyPair generated for alias: " + request.getAlias());

            // ── Build self-signed certificate ──────────────
            String signingAlgo = resolveSigningAlgorithm(request, algo);

            ContentSigner signer = new JcaContentSignerBuilder(signingAlgo)
                    .setProvider(provider)
                    .build(kp.getPrivate());

            long now = System.currentTimeMillis();
            X500Name dn = new X500Name("CN=" + request.getAlias());

            X509CertificateHolder holder = new JcaX509v3CertificateBuilder(
                    dn,
                    BigInteger.valueOf(now),
                    new Date(now),
                    new Date(now + 365L * 24 * 60 * 60 * 1000), // 1 year validity
                    dn,
                    kp.getPublic()
            ).build(signer);

            java.security.cert.X509Certificate cert =
                    new JcaX509CertificateConverter()
                            .setProvider("BC")
                            .getCertificate(holder);

            // ── Store in HSM ───────────────────────────────
            ks.setKeyEntry(
                    request.getAlias(),
                    kp.getPrivate(),
                    null,
                    new java.security.cert.Certificate[]{cert}
            );

            // ── Persist metadata to DB ─────────────────────
            KeyEntity entity = new KeyEntity();
            entity.setAlias(request.getAlias());
            entity.setAlgorithm(algo);
            entity.setKeySize(request.getKeySize());
            entity.setCurveName(request.getCurveName());
            entity.setPublicKey(Base64.getEncoder().encodeToString(kp.getPublic().getEncoded()));
            entity.setIsHsmKey(true);
            entity.setHsmLabel(request.getAlias());
            entity.setCreatedBy(getCurrentUsername());
            entity.setCreatedAt(LocalDateTime.now());

            keyRepository.save(entity);

            ctx.setTarget(request.getAlias());
            ctx.setStatus(AuditStatus.SUCCESS);

            System.out.println("✅ Key generated successfully: " + request.getAlias());
            return "Key successfully generated: " + request.getAlias();

        } catch (Exception e) {
            ctx.setStatus(AuditStatus.FAILED);
            ctx.setDetails(e.getMessage());
            e.printStackTrace();
            throw new RuntimeException("HSM Key generation failed: " + e.getMessage(), e);

        } finally {
            auditService.log(ctx);
            threatService.analyze(ctx);
        }
    }

    private String resolveSigningAlgorithm(KeyRequest request, String algo) {
        String signingAlgo = request.getSigningAlgorithm();

        if (signingAlgo == null || signingAlgo.isBlank()) {
            return "RSA".equals(algo) ? "SHA256withRSA" : "SHA256withECDSA";
        }

        signingAlgo = signingAlgo.trim();

        if ("RSA".equals(algo) && !RSA_SIGNING_ALGOS.contains(signingAlgo)) {
            throw new IllegalArgumentException("Invalid RSA signing algorithm: " + signingAlgo);
        }
        if ("EC".equals(algo) && !EC_SIGNING_ALGOS.contains(signingAlgo)) {
            throw new IllegalArgumentException("Invalid EC signing algorithm: " + signingAlgo);
        }

        return signingAlgo;
    }

    private void validate(KeyRequest request) {
        if (request.getAlias() == null || request.getAlias().isBlank()) {
            throw new IllegalArgumentException("Alias is required");
        }
        if (request.getPassword() == null || request.getPassword().length() < 4) {
            throw new IllegalArgumentException("PIN must be at least 4 characters");
        }

        String algo = request.getAlgorithm().toUpperCase();

        if (!ALLOWED_ALGOS.contains(algo)) {
            throw new IllegalArgumentException("Only RSA and EC are supported");
        }
        if ("RSA".equals(algo) && request.getKeySize() < 2048) {
            throw new IllegalArgumentException("RSA key size must be >= 2048");
        }
        if ("EC".equals(algo)) {
            if (request.getCurveName() == null || request.getCurveName().isBlank()) {
                throw new IllegalArgumentException("Curve name is required for EC");
            }
            if (!"secp256r1".equals(request.getCurveName())) {
                throw new IllegalArgumentException("Only secp256r1 is supported");
            }
        }
    }

    @Override
    public List<KeyEntity> getMyKeys() {
        String username = getCurrentUsername();
        return keyRepository.findByCreatedBy(username);
    }
}