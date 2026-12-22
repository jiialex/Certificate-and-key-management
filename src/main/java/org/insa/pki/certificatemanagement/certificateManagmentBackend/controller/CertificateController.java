package org.insa.pki.certificatemanagement.certificateManagmentBackend.controller;

import org.insa.pki.certificatemanagement.certificateManagmentBackend.config.annotation.Auditable;
import org.insa.pki.certificatemanagement.certificateManagmentBackend.dto.CertificateDTO;
import org.insa.pki.certificatemanagement.certificateManagmentBackend.dto.SignCsrRequest;
import org.insa.pki.certificatemanagement.certificateManagmentBackend.model.CertificateEntity;
import org.insa.pki.certificatemanagement.certificateManagmentBackend.service.CertificateService;

import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.lang.classfile.Signature;
import java.util.List;

@RestController
@RequestMapping("/api/certificates")
public class CertificateController {

    private final CertificateService certificateService;

    public CertificateController(CertificateService certificateService) {
        this.certificateService = certificateService;
    }

    // =========================================
    // SIGN CSR
    // =========================================
    @PreAuthorize("hasAnyRole('CA_OPERATOR','ADMIN')")
    @PostMapping("/sign")
    @Auditable(action = "CSR_SIGN")
    public ResponseEntity<CertificateEntity> signCsr(
            @RequestBody SignCsrRequest request) throws Exception {
        return ResponseEntity.ok(certificateService.signCsr(request));
    }
    // =========================================
    // CA LIST
    // =========================================
    @PreAuthorize("hasAnyRole('ADMIN','CA_OPERATOR','USER','AUDITOR')")
    @GetMapping("/ca-list")
    public List<CertificateEntity> getCaCertificates() {
        return certificateService.getCaCertificates();
    }

    // =========================================
    // MY CERTIFICATES
    // =========================================
    @PreAuthorize("hasAnyRole('ADMIN','CA_OPERATOR','USER','AUDITOR')")
    @GetMapping("/my-certificates")
    public List<CertificateEntity> getMyCertificates() {
        return certificateService.getMyCertificates();
    }

    // =========================================
    // IMPORT CERTIFICATE (PEM)
    // =========================================
    @PreAuthorize("hasAnyRole('ADMIN','CA_OPERATOR','USER')")
    @PostMapping("/import")
    @Auditable(action = "CERT_IMPORT")
    public ResponseEntity<CertificateEntity> importCertificate(
            @RequestParam String alias,
            @RequestBody String pem
    ) throws Exception {
        return ResponseEntity.ok(certificateService.importCertificate(alias, pem));
    }

    // =========================================
    // GET CERTIFICATE DETAILS
    // =========================================
    @GetMapping("/{id}")
    public ResponseEntity<CertificateDTO> getCertificate(@PathVariable Long id) {
        return ResponseEntity.ok(certificateService.getCertificateById(id));
    }

    // =========================================
    // DOWNLOAD PEM
    // =========================================
    @GetMapping("/{id}/pem")
    public ResponseEntity<String> downloadPem(@PathVariable Long id) {
        return ResponseEntity.ok(certificateService.downloadPem(id));
    }

    // =========================================
    // VERIFY CERTIFICATE
    // =========================================
    @GetMapping("/{id}/verify")
    public ResponseEntity<Boolean> verify(@PathVariable Long id) {
        return ResponseEntity.ok(certificateService.verifyCertificate(id));
    }

    // =========================================
    // REVOKE CERTIFICATE
    // =========================================
    @PostMapping("/{id}/revoke")
    public ResponseEntity<String> revoke(
            @PathVariable Long id,
            @RequestParam String reason
    ) {
        certificateService.revokeCertificate(id, reason);
        return ResponseEntity.ok("Certificate revoked");
    }
}