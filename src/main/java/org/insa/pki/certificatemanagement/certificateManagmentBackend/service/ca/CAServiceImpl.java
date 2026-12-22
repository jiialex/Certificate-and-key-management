package org.insa.pki.certificatemanagement.certificateManagmentBackend.service.ca;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.*;
import org.bouncycastle.cert.jcajce.*;
import org.bouncycastle.openssl.jcajce.JcaPEMKeyConverter;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;

import org.insa.pki.certificatemanagement.certificateManagmentBackend.dto.*;
import org.insa.pki.certificatemanagement.certificateManagmentBackend.model.*;
import org.insa.pki.certificatemanagement.certificateManagmentBackend.repository.*;

import org.insa.pki.certificatemanagement.certificateManagmentBackend.service.AuditService;
import org.springframework.stereotype.Service;

import java.io.StringWriter;
import java.math.BigInteger;
import java.security.*;
import java.security.cert.X509Certificate;
import java.time.LocalDateTime;
import java.util.*;

@Service
public class CAServiceImpl implements CAService {

    private final KeyRepository keyRepository;
    private final CertificateRepository certificateRepository;
    private final CsrRepository csrRepository;
    private final AuditService auditService;

    public CAServiceImpl(KeyRepository keyRepository,
                         CertificateRepository certificateRepository,
                         CsrRepository csrRepository,
                         AuditService auditService) {
        this.keyRepository = keyRepository;
        this.certificateRepository = certificateRepository;
        this.csrRepository = csrRepository;
        this.auditService = auditService;
    }

    // =========================================================
    // ROOT CA (SELF SIGNED)
    // =========================================================
    @Override
    public String generateRootCA(RootCARequest request) throws Exception {

        // =========================================================
        // LOAD HSM
        // =========================================================

        KeyStore ks = loadHsm(request.getPin());
        // =========================================================
        // VALIDATE KEY EXISTS
        // =========================================================

        KeyEntity key = keyRepository.findByAlias(request.getKeyAlias())
                .orElseThrow(() ->
                        new RuntimeException("Key not found: " + request.getKeyAlias())
                );

        // =========================================================
        // LOAD PRIVATE KEY
        // =========================================================

        PrivateKey privateKey =
                (PrivateKey) ks.getKey(
                        request.getKeyAlias(),
                        request.getPin().toCharArray()
                );

        if (privateKey == null) {
            throw new RuntimeException(
                    "Unable to access private key from HSM"
            );
        }

        // =========================================================
        // LOAD PUBLIC KEY
        // =========================================================

        X509Certificate keyCert =
                (X509Certificate) ks.getCertificate(
                        request.getKeyAlias()
                );

        if (keyCert == null) {
            throw new RuntimeException(
                    "No certificate attached to HSM key alias"
            );
        }

        PublicKey publicKey = keyCert.getPublicKey();

        // =========================================================
        // SUBJECT
        // =========================================================

        X500Name subject = buildSubject(
                request.getCommonName(),
                request.getOrganization(),
                request.getOrganizationalUnit(),
                request.getCountry()
        );

        // =========================================================
        // BUILD SELF-SIGNED ROOT CERTIFICATE
        // =========================================================

        X509Certificate cert = buildCertificate(
                subject,
                subject,
                publicKey,
                privateKey,
                request.getValidityDays(),
                true,
                request.getPathLength() == null
                        ? 0
                        : request.getPathLength(),
                request.getKeyUsages(),
                request.getExtendedKeyUsages()
        );

        // =========================================================
        // PEM
        // =========================================================

        String pem = toPem(cert);

        // =========================================================
        // HASHES / FINGERPRINTS
        // =========================================================

        String fingerprint = sha256(cert.getEncoded());

        String publicKeyHash =
                sha256(publicKey.getEncoded());

        // =========================================================
        // SAVE CERTIFICATE ENTITY
        // =========================================================

        CertificateEntity entity = new CertificateEntity();

        // BASIC
        entity.setAlias(request.getAlias());

        entity.setKeyAlias(request.getKeyAlias());

        entity.setCertificate(pem);

        entity.setType("ROOT_CA");

        entity.setStatus("ACTIVE");

        // SUBJECT
        entity.setSubject(
                cert.getSubjectX500Principal().getName()
        );
        entity.setIssuer(
                cert.getIssuerX500Principal().getName()
        );

        entity.setCommonName(request.getCommonName());

        entity.setOrganization(request.getOrganization());

        entity.setOrganizationalUnit(
                request.getOrganizationalUnit()
        );

        entity.setCountry(request.getCountry());

        entity.setState(request.getState());

        entity.setLocality(request.getLocality());

        entity.setEmail(request.getEmail());

        // CERT INFO
        entity.setSerialNumber(
                cert.getSerialNumber().toString()
        );

        entity.setIssuerAlias(request.getAlias());

        entity.setSignatureAlgorithm(
                cert.getSigAlgName()
        );

        entity.setCa(true);

        entity.setPathLength(
                request.getPathLength()
        );

        // VALIDITY
        entity.setCreatedAt(LocalDateTime.now());

        entity.setExpiryDate(
                cert.getNotAfter()
                        .toInstant()
                        .atZone(java.time.ZoneId.systemDefault())
                        .toLocalDateTime()
        );

        // SECURITY
        entity.setFingerprint(fingerprint);

        entity.setPublicKeyHash(publicKeyHash);

        entity.setCsrHash(request.getCsrHash());

        // AUDIT
        entity.setCorrelationId(
                request.getCorrelationId()
        );

        entity.setCreatedBy(getUser());

        // EXTENSIONS
        entity.setKeyUsages(
                request.getKeyUsages()
        );

        entity.setExtendedKeyUsages(
                request.getExtendedKeyUsages()
        );

        entity.setDnsNames(
                request.getDnsNames()
        );

        entity.setIpAddresses(
                request.getIpAddresses()
        );

        entity.setCrlUrls(
                request.getCrlUrls()
        );

        // SAVE
        certificateRepository.save(entity);

        // =========================================================
        // AUDIT
        // =========================================================

        audit(
                "ROOT_CA_CREATED",
                request.getAlias()
        );

        return pem;
    }
    private String sha256(byte[] data) throws Exception {

        MessageDigest md =
                MessageDigest.getInstance("SHA-256");

        byte[] digest = md.digest(data);

        StringBuilder sb = new StringBuilder();

        for (byte b : digest) {
            sb.append(String.format("%02x", b));
        }

        return sb.toString();
    }

    @Override
    public String signIntermediateCsr(Long csrId,
                                      String caAlias,
                                      String pin,
                                      int validityDays) throws Exception {

        CsrEntity csrEntity = csrRepository.findById(csrId)
                .orElseThrow(() -> new RuntimeException("CSR not found"));

        PKCS10CertificationRequest csr =
                new PKCS10CertificationRequest(
                        csrEntity.getCsrPem().getBytes()
                );

        KeyStore ks = loadHsm(pin);
        PrivateKey caPrivateKey =
                (PrivateKey) ks.getKey(caAlias, pin.toCharArray());

        X509Certificate caCert =
                (X509Certificate) ks.getCertificate(caAlias);

        X500Name issuer = new X500Name(
                caCert.getSubjectX500Principal().getName()
        );

        PublicKey subjectPublicKey =
                new JcaPEMKeyConverter()
                        .setProvider("BC")
                        .getPublicKey(csr.getSubjectPublicKeyInfo());

        X509Certificate cert = buildCertificate(
                issuer,
                csr.getSubject(),
                subjectPublicKey,
                caPrivateKey,
                validityDays,
                false,
                0,
                List.of("digitalSignature"),
                List.of("serverAuth", "clientAuth")
        );

        String pem = toPem(cert);

        CertificateEntity entity = new CertificateEntity();
        entity.setAlias(csrEntity.getCsrAlias());
        entity.setKeyAlias(csrEntity.getKeyAlias());
        entity.setCertificate(pem);
        entity.setType("INTERMEDIATE_CA");
        entity.setIssuerAlias(caAlias);
        entity.setSubject(cert.getSubjectX500Principal().getName());
        entity.setIssuer(
                cert.getIssuerX500Principal().getName()
        );
        entity.setSerialNumber(cert.getSerialNumber().toString());
        entity.setSignatureAlgorithm(cert.getSigAlgName());
        entity.setCa(true);
        entity.setPathLength(0);
        entity.setCreatedAt(LocalDateTime.now());
        entity.setExpiryDate(LocalDateTime.now().plusDays(validityDays));
        entity.setCreatedBy(getUser());

        certificateRepository.save(entity);

        csrEntity.setIssued(true);
        csrEntity.setStatus("SIGNED");
        csrRepository.save(csrEntity);

        audit("INTERMEDIATE_CA_SIGNED", csrEntity.getCsrAlias());

        return pem;
    }


    private X509Certificate buildCertificate(
            X500Name subject,
            X500Name issuer,
            PublicKey pub,
            PrivateKey priv,
            int days,
            boolean isCA,
            int pathLen,
            List<String> keyUsages,
            List<String> ekuList
    ) throws Exception {

        BigInteger serial = BigInteger.valueOf(System.currentTimeMillis());

        Date notBefore = new Date();
        Date notAfter = new Date(System.currentTimeMillis() + days * 86400000L);

        JcaX509v3CertificateBuilder builder =
                new JcaX509v3CertificateBuilder(
                        issuer,
                        serial,
                        notBefore,
                        notAfter,
                        subject,
                        pub
                );

        if (isCA) {
            builder.addExtension(
                    Extension.basicConstraints,
                    true,
                    new BasicConstraints(pathLen)
            );
        } else {
            builder.addExtension(
                    Extension.basicConstraints,
                    true,
                    new BasicConstraints(false)
            );
        }

        builder.addExtension(
                Extension.subjectKeyIdentifier,
                false,
                new JcaX509ExtensionUtils().createSubjectKeyIdentifier(pub)
        );

        builder.addExtension(
                Extension.authorityKeyIdentifier,
                false,
                new JcaX509ExtensionUtils()
                        .createAuthorityKeyIdentifier(
                                SubjectPublicKeyInfo.getInstance(
                                        pub.getEncoded()
                                )
                        )
        );

        if (keyUsages != null) {
            int usage = 0;
            for (String u : keyUsages) {
                switch (u) {
                    case "digitalSignature" -> usage |= KeyUsage.digitalSignature;
                    case "keyEncipherment" -> usage |= KeyUsage.keyEncipherment;
                    case "keyCertSign" -> usage |= KeyUsage.keyCertSign;
                    case "cRLSign" -> usage |= KeyUsage.cRLSign;
                }
            }
            builder.addExtension(Extension.keyUsage, true, new KeyUsage(usage));
        }

        if (ekuList != null && !ekuList.isEmpty()) {
            List<KeyPurposeId> eku = new ArrayList<>();
            for (String e : ekuList) {
                switch (e) {
                    case "serverAuth" -> eku.add(KeyPurposeId.id_kp_serverAuth);
                    case "clientAuth" -> eku.add(KeyPurposeId.id_kp_clientAuth);
                }
            }
            builder.addExtension(
                    Extension.extendedKeyUsage,
                    false,
                    new ExtendedKeyUsage(eku.toArray(new KeyPurposeId[0]))
            );
        }

        ContentSigner signer;

        Provider pkcs11Provider =
                Security.getProvider("SunPKCS11-SoftHSM");

        if (pkcs11Provider == null) {
            throw new RuntimeException(
                    "PKCS11 provider not loaded"
            );
        }

        signer =
                new JcaContentSignerBuilder("SHA256withRSA")
                        .setProvider(pkcs11Provider)
                        .build(priv);



        return new JcaX509CertificateConverter()
                .setProvider("BC")
                .getCertificate(builder.build(signer));
    }

    // =========================================================
    // SAVE CERT ENTITY
    // =========================================================
    private void saveCertificate(X509Certificate cert,
                                 RootCARequest request,
                                 String pem,
                                 String type,
                                 String issuerAlias) {

        CertificateEntity entity =
                certificateRepository.findByAlias(request.getAlias())
                        .orElse(new CertificateEntity());

        entity.setAlias(request.getAlias());
        entity.setKeyAlias(request.getKeyAlias());
        entity.setCertificate(pem);
        entity.setType(type);
        entity.setIssuerAlias(issuerAlias);

        entity.setCommonName(request.getCommonName());
        entity.setOrganization(request.getOrganization());
        entity.setOrganizationalUnit(request.getOrganizationalUnit());
        entity.setCountry(request.getCountry());

        entity.setSubject(cert.getSubjectX500Principal().getName());
        entity.setSerialNumber(cert.getSerialNumber().toString());
        entity.setSignatureAlgorithm(cert.getSigAlgName());

        entity.setCa(true);
        entity.setPathLength(request.getPathLength());

        entity.setCreatedAt(LocalDateTime.now());
        entity.setExpiryDate(LocalDateTime.now().plusDays(request.getValidityDays()));
        entity.setCreatedBy(getUser());

        certificateRepository.save(entity);
    }

    private KeyStore loadHsm(String pin) throws Exception {

        try {

            Provider provider =
                    Security.getProvider("SunPKCS11-SoftHSM");

            if (provider == null) {
                throw new RuntimeException(
                        "PKCS11 provider not found"
                );
            }

            System.out.println(
                    "PKCS11 Provider Loaded: "
                            + provider.getName()
            );

            KeyStore ks =
                    KeyStore.getInstance("PKCS11", provider);

            // IMPORTANT
            ks.load(null, pin.toCharArray());

            return ks;

        } catch (Exception e) {

            e.printStackTrace();

            throw new RuntimeException(
                    "Failed to load PKCS11 keystore: "
                            + e.getMessage()
            );
        }
    }
    private X500Name buildSubject(String cn, String o, String ou, String c) {
        return new X500Name("CN=" + cn + ", O=" + o + ", OU=" + ou + ", C=" + c);
    }

    private String toPem(X509Certificate cert) throws Exception {
        StringWriter sw = new StringWriter();
        try (org.bouncycastle.openssl.jcajce.JcaPEMWriter w =
                     new org.bouncycastle.openssl.jcajce.JcaPEMWriter(sw)) {
            w.writeObject(cert);
        }
        return sw.toString();
    }

    private void audit(String action, String alias) {
        AuditContext ctx = new AuditContext();
        ctx.setUser(getUser());
        ctx.setAction(action);
        ctx.setTarget(alias);
        ctx.setStatus(AuditStatus.SUCCESS);
        auditService.log(ctx);
    }

    private String getUser() {
        return org.springframework.security.core.context.SecurityContextHolder
                .getContext()
                .getAuthentication()
                .getName();
    }

    // STUBS (implement later)
    @Override public List<CertificateTreeNode> getCAHierarchy() { return List.of(); }
    @Override public List<?> getAllCACertificates() { return List.of(); }
    @Override public void revokeCertificate(String alias) {}
    @Override public void deleteCertificate(String alias) {}
}