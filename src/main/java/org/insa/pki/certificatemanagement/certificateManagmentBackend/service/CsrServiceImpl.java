package org.insa.pki.certificatemanagement.certificateManagmentBackend.service;

import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.*;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder;

import org.insa.pki.certificatemanagement.certificateManagmentBackend.dto.AuditContext;
import org.insa.pki.certificatemanagement.certificateManagmentBackend.dto.CsrRequest;
import org.insa.pki.certificatemanagement.certificateManagmentBackend.dto.CsrResponse;
import org.insa.pki.certificatemanagement.certificateManagmentBackend.model.AuditStatus;
import org.insa.pki.certificatemanagement.certificateManagmentBackend.model.CsrEntity;
import org.insa.pki.certificatemanagement.certificateManagmentBackend.model.KeyEntity;
import org.insa.pki.certificatemanagement.certificateManagmentBackend.repository.CsrRepository;
import org.insa.pki.certificatemanagement.certificateManagmentBackend.repository.KeyRepository;

import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Service;

import java.io.StringWriter;
import java.security.*;
import java.time.LocalDateTime;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;

@Service
class CsrServiceImpl implements CsrService {

    private final KeyRepository keyRepository;
    private final CsrRepository csrRepository;
    private final AuditService  auditService;

    public CsrServiceImpl(KeyRepository keyRepository,
                          CsrRepository csrRepository,
                          AuditService auditService) {
        this.keyRepository = keyRepository;
        this.csrRepository = csrRepository;
        this.auditService  = auditService;
    }

    // ─────────────────────────────────────────────────────────
    // GENERATE CSR
    // ─────────────────────────────────────────────────────────
    @Override
    public CsrResponse generateCsr(CsrRequest request) throws Exception {

        // 1. Load key metadata from DB
        KeyEntity key = keyRepository.findByAlias(request.getAlias())
                .orElseThrow(() -> new RuntimeException(
                        "Key not found: " + request.getAlias()));

        if (!Boolean.TRUE.equals(key.getIsHsmKey())) {
            throw new RuntimeException("CSR generation is only allowed for HSM-backed keys");
        }

        // 2. Resolve HSM provider dynamically (no hardcoded name)
        Provider provider = resolveHsmProvider();

        // 3. Open the HSM KeyStore with the user-supplied PIN
        KeyStore ks;
        try {
            ks = KeyStore.getInstance("PKCS11", provider);
            ks.load(null, request.getPin().toCharArray());
        } catch (Exception e) {
            throw new RuntimeException(
                    "Failed to open HSM KeyStore. Check your PIN. Details: " + e.getMessage(), e);
        }

        // 4. Pull the private + public key from the HSM slot
        PrivateKey privateKey = (PrivateKey) ks.getKey(request.getAlias(), null);
        if (privateKey == null) {
            throw new RuntimeException(
                    "Private key not found in HSM for alias: " + request.getAlias());
        }

        PublicKey publicKey = ks.getCertificate(request.getAlias()).getPublicKey();

        // 5. Build Subject DN
        X500Name subject = buildSubjectDn(request);

        // 6. Build CSR with full extensions
        JcaPKCS10CertificationRequestBuilder builder =
                new JcaPKCS10CertificationRequestBuilder(subject, publicKey);
        addExtensions(builder, request);

        // 7. Sign
        ContentSigner signer = new JcaContentSignerBuilder(request.getSignatureAlgorithm())
                .setProvider(provider)
                .build(privateKey);

        PKCS10CertificationRequest csr = builder.build(signer);
        String pem = convertToPem(csr);

        // 8. Persist with status PENDING (waiting for CA operator)
        CsrEntity entity = mapToEntity(request, pem);
        csrRepository.save(entity);

        auditService.log(audit("CSR_GENERATED", request.getCsrAlias(), AuditStatus.SUCCESS));

        return new CsrResponse(entity.getId(), pem, "PENDING");
    }

    // ─────────────────────────────────────────────────────────
    // SUBMIT TO CA — sets status to SUBMITTED
    // CA operators see it in getAllCsrs() and can then sign it
    // ─────────────────────────────────────────────────────────
    @Override
    public CsrEntity submitToCA(Long id) {
        CsrEntity csr = csrRepository.findById(id)
                .orElseThrow(() -> new RuntimeException("CSR not found: " + id));

        String currentUser = getCurrentUsername();
        if (!csr.getCreatedBy().equals(currentUser)) {
            throw new RuntimeException("You can only submit your own CSRs");
        }

        if (!"PENDING".equals(csr.getStatus())) {
            throw new RuntimeException(
                    "Only PENDING CSRs can be submitted. Current status: " + csr.getStatus());
        }

        csr.setStatus("SUBMITTED");
        csrRepository.save(csr);

        auditService.log(audit("CSR_SUBMITTED", csr.getCsrAlias(), AuditStatus.SUCCESS));

        return csr;
    }

    // ─────────────────────────────────────────────────────────
    // GET MY CSRs — returns only the current user's CSRs
    // ─────────────────────────────────────────────────────────
    @Override
    public List<CsrEntity> getMyCsrs() {
        String username = getCurrentUsername();
        return csrRepository.findByCreatedBy(username);
    }

    @Override
    public List<CsrEntity> getPendingEndEntityCsrs() {
        return List.of();
    }

    @Override
    public List<CsrEntity> getPendingIntermediateCaCsrs() {
        return List.of();
    }

    // ─────────────────────────────────────────────────────────
    // GET ALL CSRs — for CA operators / admins
    // ─────────────────────────────────────────────────────────
    @Override
    public List<CsrEntity> getAllCsrs() {
        return csrRepository.findAll();
    }

    // ─────────────────────────────────────────────────────────
    // GET BY ID
    // ─────────────────────────────────────────────────────────
    @Override
    public CsrEntity getCsrById(Long id) {
        return csrRepository.findById(id)
                .orElseThrow(() -> new RuntimeException("CSR not found: " + id));
    }

    @Override
    public byte[] exportCsr(Long id) {
        return new byte[0];
    }

    // ─────────────────────────────────────────────────────────
    // DELETE
    // ─────────────────────────────────────────────────────────
    @Override
    public void deleteCsr(Long id) {
        CsrEntity csr = csrRepository.findById(id)
                .orElseThrow(() -> new RuntimeException("CSR not found: " + id));

        if ("SIGNED".equals(csr.getStatus())) {
            throw new RuntimeException("Cannot delete a signed CSR");
        }

        csrRepository.deleteById(id);
        auditService.log(audit("CSR_DELETED", csr.getCsrAlias(), AuditStatus.SUCCESS));
    }

    @Override
    public List<CsrEntity> getApprovedCsrs() {
        return List.of();
    }

    @Override
    public List<CsrEntity> getRejectedCsrs() {
        return List.of();
    }

    // ─────────────────────────────────────────────────────────
    // IMPORT
    // ─────────────────────────────────────────────────────────
    @Override
    public CsrEntity importCsr(String alias, String pem) {
        if (alias == null || alias.isBlank()) {
            throw new IllegalArgumentException("Alias is required");
        }
        if (pem == null || !pem.contains("BEGIN CERTIFICATE REQUEST")) {
            throw new IllegalArgumentException("Invalid PEM content");
        }

        CsrEntity entity = new CsrEntity();
        entity.setCsrAlias(alias);
        entity.setCsrPem(pem.trim());
        entity.setStatus("PENDING");
        entity.setCreatedBy(getCurrentUsername());
        entity.setCreatedAt(LocalDateTime.now());

        csrRepository.save(entity);
        auditService.log(audit("CSR_IMPORTED", alias, AuditStatus.SUCCESS));

        return entity;
    }

    @Override
    public List<CsrEntity> getPendingCsrs() {
        return List.of();
    }

    @Override
    public void approveCsr(Long id, String caAlias, String caPin) throws Exception {

    }

    @Override
    public void rejectCsr(Long id, String reason) {

    }

    @Override
    public boolean validateCsr(Long id) {
        return false;
    }

    @Override
    public void withdrawCsr(Long id) {

    }

    // ─────────────────────────────────────────────────────────
    // EXPORT
    // ─────────────────────────────────────────────────────────
    @Override
    public byte[] exportCsr(Long id, String format) {
        CsrEntity csr = csrRepository.findById(id)
                .orElseThrow(() -> new RuntimeException("CSR not found: " + id));

        String pem = csr.getCsrPem();
        if (pem == null || pem.isBlank()) {
            throw new RuntimeException("No PEM data found for CSR: " + id);
        }

        return switch (format.toUpperCase()) {
            case "DER" -> {
                // Strip PEM headers and decode Base64 to raw DER bytes
                String base64 = pem
                        .replace("-----BEGIN CERTIFICATE REQUEST-----", "")
                        .replace("-----END CERTIFICATE REQUEST-----", "")
                        .replaceAll("\\s", "");
                yield Base64.getDecoder().decode(base64);
            }
            case "CRT" -> pem.getBytes();   // CRT is just PEM with a different extension
            default    -> pem.getBytes();   // PEM
        };
    }

    // ─────────────────────────────────────────────────────────
    // HELPERS
    // ─────────────────────────────────────────────────────────

    private Provider resolveHsmProvider() {
        Provider p = Security.getProvider("SunPKCS11-SoftHSM");
        if (p != null) return p;

        p = Arrays.stream(Security.getProviders())
                .filter(pr -> pr.getName().startsWith("SunPKCS11-"))
                .findFirst()
                .orElse(null);

        if (p != null) return p;

        System.err.println("❌ Registered providers:");
        Arrays.stream(Security.getProviders())
                .forEach(pr -> System.err.println("   - " + pr.getName()));

        throw new IllegalStateException(
                "HSM Provider not found. Check SoftHSM installation and slot configuration.");
    }

    private X500Name buildSubjectDn(CsrRequest request) {
        StringBuilder dn = new StringBuilder();
        append(dn, "CN", request.getCommonName());
        append(dn, "O",  request.getOrganization());
        append(dn, "OU", request.getOrganizationalUnit());
        append(dn, "C",  request.getCountry());
        append(dn, "ST", request.getState());
        append(dn, "L",  request.getLocality());
        append(dn, "EMAILADDRESS", request.getEmail());
        String dnStr = dn.toString();
        if (dnStr.endsWith(",")) dnStr = dnStr.substring(0, dnStr.length() - 1);
        return new X500Name(dnStr);
    }

    private void append(StringBuilder sb, String key, String value) {
        if (value != null && !value.isBlank()) {
            sb.append(key).append("=").append(value).append(",");
        }
    }

    private void addExtensions(JcaPKCS10CertificationRequestBuilder builder,
                               CsrRequest request) throws Exception {
        ExtensionsGenerator extGen = new ExtensionsGenerator();

        // Basic Constraints
        extGen.addExtension(
                Extension.basicConstraints, true,
                new BasicConstraints(request.isCa()));

        // Key Usage
        if (request.getKeyUsages() != null && !request.getKeyUsages().isEmpty()) {
            int usage = 0;
            for (String ku : request.getKeyUsages()) {
                usage |= switch (ku) {
                    case "Digital Signature"  -> KeyUsage.digitalSignature;
                    case "Non Repudiation"    -> KeyUsage.nonRepudiation;
                    case "Key Encipherment"   -> KeyUsage.keyEncipherment;
                    case "Data Encipherment"  -> KeyUsage.dataEncipherment;
                    case "Key Agreement"      -> KeyUsage.keyAgreement;
                    case "Key Cert Sign"      -> KeyUsage.keyCertSign;
                    case "CRL Sign"           -> KeyUsage.cRLSign;
                    case "Encipher Only"      -> KeyUsage.encipherOnly;
                    case "Decipher Only"      -> KeyUsage.decipherOnly;
                    default                   -> 0;
                };
            }
            extGen.addExtension(Extension.keyUsage, true, new KeyUsage(usage));
        }

        // Extended Key Usage
        if (request.getExtendedKeyUsages() != null && !request.getExtendedKeyUsages().isEmpty()) {
            KeyPurposeId[] ekus = request.getExtendedKeyUsages().stream()
                    .map(eku -> switch (eku) {
                        case "Server Authentication" -> KeyPurposeId.id_kp_serverAuth;
                        case "Client Authentication" -> KeyPurposeId.id_kp_clientAuth;
                        case "Code Signing"          -> KeyPurposeId.id_kp_codeSigning;
                        case "Email Protection"      -> KeyPurposeId.id_kp_emailProtection;
                        case "OCSP Signing"          -> KeyPurposeId.id_kp_OCSPSigning;
                        case "Time Stamping"         -> KeyPurposeId.id_kp_timeStamping;
                        default                      -> KeyPurposeId.id_kp_serverAuth;
                    })
                    .toArray(KeyPurposeId[]::new);
            extGen.addExtension(Extension.extendedKeyUsage, false, new ExtendedKeyUsage(ekus));
        }

        // Subject Alternative Names
        boolean hasDns = request.getDnsNames()    != null && !request.getDnsNames().isEmpty();
        boolean hasIp  = request.getIpAddresses() != null && !request.getIpAddresses().isEmpty();
        if (hasDns || hasIp) {
            GeneralName[] names = buildSanNames(request);
            extGen.addExtension(
                    Extension.subjectAlternativeName, false,
                    new GeneralNames(names));
        }

        builder.addAttribute(
                PKCSObjectIdentifiers.pkcs_9_at_extensionRequest,
                extGen.generate());
    }

    private GeneralName[] buildSanNames(CsrRequest request) {
        java.util.List<GeneralName> names = new java.util.ArrayList<>();
        if (request.getDnsNames() != null) {
            request.getDnsNames().stream()
                    .filter(d -> d != null && !d.isBlank())
                    .forEach(d -> names.add(new GeneralName(GeneralName.dNSName, d)));
        }
        if (request.getIpAddresses() != null) {
            request.getIpAddresses().stream()
                    .filter(ip -> ip != null && !ip.isBlank())
                    .forEach(ip -> names.add(new GeneralName(GeneralName.iPAddress, ip)));
        }
        return names.toArray(new GeneralName[0]);
    }

    private String convertToPem(Object obj) throws Exception {
        StringWriter sw = new StringWriter();
        try (JcaPEMWriter pw = new JcaPEMWriter(sw)) {
            pw.writeObject(obj);
        }
        return sw.toString();
    }

    private CsrEntity mapToEntity(CsrRequest request, String pem) {
        CsrEntity entity = new CsrEntity();
        entity.setCsrAlias(request.getCsrAlias());
        entity.setKeyAlias(request.getAlias());
        entity.setCsrPem(pem);
        entity.setCommonName(request.getCommonName());
        entity.setOrganization(request.getOrganization());
        entity.setOrganizationalUnit(request.getOrganizationalUnit());
        entity.setCountry(request.getCountry());
        entity.setState(request.getState());
        entity.setLocality(request.getLocality());
        entity.setEmail(request.getEmail());
        entity.setCreatedAt(LocalDateTime.now());
        entity.setCreatedBy(getCurrentUsername());
        entity.setStatus("PENDING");
        return entity;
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
}