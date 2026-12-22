package org.insa.pki.certificatemanagement.certificateManagmentBackend.service;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;

import org.insa.pki.certificatemanagement.certificateManagmentBackend.dto.AuditContext;
import org.insa.pki.certificatemanagement.certificateManagmentBackend.dto.CertificateDTO;
import org.insa.pki.certificatemanagement.certificateManagmentBackend.dto.SignCsrRequest;
import org.insa.pki.certificatemanagement.certificateManagmentBackend.model.*;
import org.insa.pki.certificatemanagement.certificateManagmentBackend.repository.*;

import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Service;

import java.io.StringReader;
import java.io.StringWriter;
import java.math.BigInteger;
import java.security.*;
import java.security.cert.X509Certificate;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.util.*;

@Service
public class CertificateServiceImpl implements CertificateService {

    private final CertificateRepository         certificateRepository;
    private final RevokedCertificateRepository  revokedCertificateRepository;
    private final CsrRepository                 csrRepository;
    private final AuditService                  auditService;

    public CertificateServiceImpl(CertificateRepository certificateRepository,
                                  RevokedCertificateRepository revokedCertificateRepository,
                                  CsrRepository csrRepository,
                                  AuditService auditService) {
        this.certificateRepository        = certificateRepository;
        this.revokedCertificateRepository = revokedCertificateRepository;
        this.csrRepository                = csrRepository;
        this.auditService                 = auditService;
    }

    // ─────────────────────────────────────────────────────────
    // SIGN CSR  ← THIS WAS THE MISSING PIECE
    // ─────────────────────────────────────────────────────────
    @Override
    public CertificateEntity signCsr(@org.jetbrains.annotations.UnknownNullability SignCsrRequest request) throws Exception {

        // 1. Load the CSR entity from DB
        CsrEntity csr = csrRepository.findById(request.getCsrId())
                .orElseThrow(() -> new RuntimeException("CSR not found: " + request.getCsrId()));

        if ("SIGNED".equals(csr.getStatus())) {
            throw new RuntimeException("CSR is already signed");
        }

        // 2. Parse the PEM CSR
        PKCS10CertificationRequest pkcs10;
        try (PEMParser parser = new PEMParser(new StringReader(csr.getCsrPem()))) {
            Object obj = parser.readObject();
            if (!(obj instanceof PKCS10CertificationRequest)) {
                throw new RuntimeException("Invalid CSR PEM content");
            }
            pkcs10 = (PKCS10CertificationRequest) obj;
        }

        // 3. Load CA private key from HSM
        Provider provider = resolveHsmProvider();
        KeyStore ks;
        try {
            ks = KeyStore.getInstance("PKCS11", provider);
            ks.load(null, request.getPin().toCharArray());
        } catch (Exception e) {
            throw new RuntimeException(
                    "Failed to open HSM KeyStore with CA PIN. Details: " + e.getMessage(), e);
        }

        PrivateKey caPrivateKey = (PrivateKey) ks.getKey(request.getCaAlias(), null);
        if (caPrivateKey == null) {
            throw new RuntimeException(
                    "CA private key not found in HSM for alias: " + request.getCaAlias());
        }

        java.security.cert.Certificate caCertRaw = ks.getCertificate(request.getCaAlias());
        if (caCertRaw == null) {
            throw new RuntimeException(
                    "CA certificate not found in HSM for alias: " + request.getCaAlias());
        }

        X509Certificate caCert = (X509Certificate) caCertRaw;

        // 4. Build and sign the certificate
        int validityDays = request.getValidityDays() > 0 ? request.getValidityDays() : 365;

        Date notBefore = new Date();
        Date notAfter  = new Date(System.currentTimeMillis() + (long) validityDays * 86400000L);

        BigInteger serialNumber = new BigInteger(64, new SecureRandom());

        X500Name issuerDN  = new X500Name(caCert.getSubjectX500Principal().getName());
        X500Name subjectDN = pkcs10.getSubject();

        X509v3CertificateBuilder certBuilder = new JcaX509v3CertificateBuilder(
                issuerDN,
                serialNumber,
                notBefore,
                notAfter,
                subjectDN,
                pkcs10.getSubjectPublicKeyInfo()
        );

        // Copy extensions from the CSR if present
        org.bouncycastle.asn1.pkcs.CertificationRequestInfo info = pkcs10.toASN1Structure().getCertificationRequestInfo();
        org.bouncycastle.asn1.ASN1Set attrs = info.getAttributes();
        if (attrs != null) {
            for (int i = 0; i < attrs.size(); i++) {
                org.bouncycastle.asn1.pkcs.Attribute attr =
                        org.bouncycastle.asn1.pkcs.Attribute.getInstance(attrs.getObjectAt(i));
                if (attr.getAttrType().equals(
                        org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers.pkcs_9_at_extensionRequest)) {
                    org.bouncycastle.asn1.x509.Extensions extensions =
                            org.bouncycastle.asn1.x509.Extensions.getInstance(
                                    attr.getAttrValues().getObjectAt(0));
                    Enumeration<?> oids = extensions.oids();
                    while (oids.hasMoreElements()) {
                        org.bouncycastle.asn1.ASN1ObjectIdentifier oid =
                                (org.bouncycastle.asn1.ASN1ObjectIdentifier) oids.nextElement();
                        Extension ext = extensions.getExtension(oid);
                        certBuilder.addExtension(oid, ext.isCritical(),
                                ext.getParsedValue());
                    }
                }
            }
        }

        // 5. Sign with CA key
        String sigAlgo = csr.getSignatureAlgorithm() != null
                ? csr.getSignatureAlgorithm() : "SHA256withRSA";

        ContentSigner signer = new JcaContentSignerBuilder(sigAlgo)
                .setProvider(provider)
                .build(caPrivateKey);

        X509CertificateHolder holder = certBuilder.build(signer);
        X509Certificate signedCert = new JcaX509CertificateConverter()
                .setProvider("BC")
                .getCertificate(holder);

        // 6. Convert to PEM
        String certPem = toPem(signedCert);

        // 7. Compute fingerprint
        String fingerprint = computeFingerprint(signedCert);

        // 8. Save CertificateEntity
        CertificateEntity certEntity = new CertificateEntity();
        certEntity.setAlias(csr.getCsrAlias());
        certEntity.setKeyAlias(csr.getKeyAlias());
        certEntity.setCertificate(certPem);
        certEntity.setCommonName(csr.getCommonName());
        certEntity.setOrganization(csr.getOrganization());
        certEntity.setOrganizationalUnit(csr.getOrganizationalUnit());
        certEntity.setCountry(csr.getCountry());
        certEntity.setState(csr.getState());
        certEntity.setLocality(csr.getLocality());
        certEntity.setEmail(csr.getEmail());
        certEntity.setSubject(subjectDN.toString());
        certEntity.setIssuer(issuerDN.toString());
        certEntity.setIssuerAlias(request.getCaAlias());
        certEntity.setSerialNumber(serialNumber.toString(16).toUpperCase());
        certEntity.setSignatureAlgorithm(sigAlgo);
        certEntity.setCa(Boolean.TRUE.equals(csr.getCa()));
        certEntity.setPathLength(csr.getPathLength());
        certEntity.setType(Boolean.TRUE.equals(csr.getCa()) ? "CA" : "END_ENTITY");
        certEntity.setStatus("ACTIVE");
        certEntity.setFingerprint(fingerprint);
        certEntity.setCreatedAt(LocalDateTime.now());
        certEntity.setExpiryDate(notAfter.toInstant()
                .atZone(ZoneId.systemDefault()).toLocalDateTime());
        certEntity.setCreatedBy(csr.getCreatedBy()); // owned by the end-user who requested it
        certEntity.setKeyUsages(csr.getKeyUsages());
        certEntity.setExtendedKeyUsages(csr.getExtendedKeyUsages());
        certEntity.setDnsNames(csr.getDnsNames());
        certEntity.setIpAddresses(csr.getIpAddresses());
        certEntity.setCrlUrls(csr.getCrlUrls());

        certificateRepository.save(certEntity);

        // 9. ← THE MISSING UPDATE: mark CSR as SIGNED
        csr.setStatus("SIGNED");
        csr.setIssued(true);
        csrRepository.save(csr);

        // 10. Audit
        auditService.log(audit("CSR_SIGNED", csr.getCsrAlias(), AuditStatus.SUCCESS));

        return certEntity;
    }

    // ─────────────────────────────────────────────────────────
    // CA LIST
    // ─────────────────────────────────────────────────────────
    @Override
    public List<CertificateEntity> getCaCertificates() {
        return certificateRepository.findByTypeIn(List.of("ROOT_CA", "INTERMEDIATE_CA", "CA"));
    }

    // ─────────────────────────────────────────────────────────
    // MY CERTIFICATES
    // ─────────────────────────────────────────────────────────
    @Override
    public List<CertificateEntity> getMyCertificates() {
        String currentUser = SecurityContextHolder.getContext()
                .getAuthentication().getName();
        return certificateRepository.findByCreatedBy(currentUser);
    }

    // ─────────────────────────────────────────────────────────
    // IMPORT
    // ─────────────────────────────────────────────────────────
    @Override
    public CertificateEntity importCertificate(String alias, String pem) throws Exception {
        CertificateEntity entity = new CertificateEntity();
        entity.setAlias(alias);
        entity.setCertificate(pem);
        entity.setCreatedAt(LocalDateTime.now());
        entity.setStatus("ACTIVE");
        entity.setCreatedBy(getCurrentUsername());
        return certificateRepository.save(entity);
    }

    // ─────────────────────────────────────────────────────────
    // GET BY ID
    // ─────────────────────────────────────────────────────────
    @Override
    public CertificateDTO getCertificateById(Long id) {
        CertificateEntity cert = certificateRepository.findById(id)
                .orElseThrow(() -> new RuntimeException("Certificate not found: " + id));
        return toDTO(cert);
    }

    // ─────────────────────────────────────────────────────────
    // DOWNLOAD PEM
    // ─────────────────────────────────────────────────────────
    @Override
    public String downloadPem(Long id) {
        return certificateRepository.findById(id)
                .orElseThrow(() -> new RuntimeException("Certificate not found: " + id))
                .getCertificate();
    }

    // ─────────────────────────────────────────────────────────
    // VERIFY
    // ─────────────────────────────────────────────────────────
    @Override
    public Boolean verifyCertificate(Long id) {
        CertificateEntity cert = certificateRepository.findById(id)
                .orElseThrow(() -> new RuntimeException("Certificate not found: " + id));

        if ("REVOKED".equals(cert.getStatus())) return false;
        if (cert.getExpiryDate() != null && cert.getExpiryDate().isBefore(LocalDateTime.now())) {
            cert.setStatus("EXPIRED");
            certificateRepository.save(cert);
            return false;
        }
        return true;
    }

    // ─────────────────────────────────────────────────────────
    // REVOKE
    // ─────────────────────────────────────────────────────────
    @Override
    public void revokeCertificate(Long id, String reason) {
        CertificateEntity cert = certificateRepository.findById(id)
                .orElseThrow(() -> new RuntimeException("Certificate not found: " + id));

        if ("REVOKED".equals(cert.getStatus())) {
            throw new RuntimeException("Certificate is already revoked");
        }

        String currentUser = getCurrentUsername();

        cert.setStatus("REVOKED");
        cert.setRevokedAt(LocalDateTime.now());
        cert.setRevocationReason(reason);
        cert.setRevokedBy(currentUser);
        certificateRepository.save(cert);

        RevokedCertificate revoked = new RevokedCertificate();
        revoked.setSerialNumber(cert.getSerialNumber());
        revoked.setCertificateAlias(cert.getAlias());
        revoked.setCommonName(cert.getCommonName());
        revoked.setReason(RevocationReason.valueOf(reason));
        revoked.setRevokedAt(LocalDateTime.now());
        revoked.setRevokedBy(currentUser);
        revokedCertificateRepository.save(revoked);

        auditService.log(audit("CERT_REVOKED", cert.getAlias(), AuditStatus.SUCCESS));
    }

    // ─────────────────────────────────────────────────────────
    // HELPERS
    // ─────────────────────────────────────────────────────────

    private Provider resolveHsmProvider() {
        Provider p = Security.getProvider("SunPKCS11-SoftHSM");
        if (p != null) return p;
        p = Arrays.stream(Security.getProviders())
                .filter(pr -> pr.getName().startsWith("SunPKCS11-"))
                .findFirst().orElse(null);
        if (p != null) return p;
        throw new IllegalStateException(
                "HSM Provider not found. Check SoftHSM installation and slot configuration.");
    }

    private String toPem(Object obj) throws Exception {
        StringWriter sw = new StringWriter();
        try (JcaPEMWriter pw = new JcaPEMWriter(sw)) { pw.writeObject(obj); }
        return sw.toString();
    }

    private String computeFingerprint(X509Certificate cert) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(cert.getEncoded());
            StringBuilder sb = new StringBuilder();
            for (byte b : digest) sb.append(String.format("%02X:", b));
            return sb.substring(0, sb.length() - 1);
        } catch (Exception e) {
            return "UNKNOWN";
        }
    }

    private String getCurrentUsername() {
        return SecurityContextHolder.getContext().getAuthentication().getName();
    }

    private AuditContext audit(String action, String target, AuditStatus status) {
        AuditContext ctx = new AuditContext();
        ctx.setUser(getCurrentUsername());
        ctx.setAction(action);
        ctx.setTarget(target);
        ctx.setStatus(status);
        return ctx;
    }

    private CertificateDTO toDTO(CertificateEntity cert) {
        CertificateDTO dto = new CertificateDTO();
        dto.setId(cert.getId());
        dto.setAlias(cert.getAlias());
        dto.setSubject(cert.getSubject());
        dto.setIssuerAlias(cert.getIssuerAlias());
        dto.setSerialNumber(cert.getSerialNumber());
        dto.setSignatureAlgorithm(cert.getSignatureAlgorithm());
        dto.setType(cert.getType());
        dto.setStatus(cert.getStatus());
        dto.setCreatedAt(cert.getCreatedAt());
        dto.setExpiryDate(cert.getExpiryDate());
        dto.setCertificatePem(cert.getCertificate());
        return dto;
    }
}