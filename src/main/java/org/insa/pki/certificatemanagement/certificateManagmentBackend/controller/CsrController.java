package org.insa.pki.certificatemanagement.certificateManagmentBackend.controller;

import org.insa.pki.certificatemanagement.certificateManagmentBackend.config.annotation.Auditable;
import org.insa.pki.certificatemanagement.certificateManagmentBackend.dto.CsrRequest;
import org.insa.pki.certificatemanagement.certificateManagmentBackend.dto.CsrResponse;
import org.insa.pki.certificatemanagement.certificateManagmentBackend.model.CsrEntity;
import org.insa.pki.certificatemanagement.certificateManagmentBackend.service.CsrService;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.util.List;

@RestController
@RequestMapping("/api/csr")
public class CsrController {

    private final CsrService csrService;

    public CsrController(CsrService csrService) {
        this.csrService = csrService;
    }

    // User generates the CSR
    @PreAuthorize("hasRole('USER')")
    @PostMapping("/generate")
    @Auditable(action = "CSR_GENERATE")
    public CsrResponse generateCsr(@RequestBody CsrRequest request) throws Exception {
        return csrService.generateCsr(request);
    }

    // User submits their CSR to the CA operator queue
    @PreAuthorize("hasRole('USER')")
    @PostMapping("/{id}/submit")
    @Auditable(action = "CSR_SUBMIT")
    public CsrEntity submitToCA(@PathVariable Long id) {
        return csrService.submitToCA(id);
    }

    // CA operators + admins see all CSRs (including SUBMITTED ones)
    @PreAuthorize("hasAnyRole('CA_OPERATOR','ADMIN','USER','AUDITOR')")
    @GetMapping("/list")
    public List<CsrEntity> getAllCsrs() {
        return csrService.getAllCsrs();
    }

    // End-users see only their own CSRs
    @PreAuthorize("hasAnyRole('USER','AUDITOR')")
    @GetMapping("/my")
    public List<CsrEntity> getMyCsr() {
        return csrService.getMyCsrs();
    }

    @PreAuthorize("hasAnyRole('USER','AUDITOR','CA_OPERATOR','ADMIN')")
    @GetMapping("/{id}")
    public CsrEntity getCsrById(@PathVariable Long id) {
        return csrService.getCsrById(id);
    }

    @PreAuthorize("hasAnyRole('USER','AUDITOR')")
    @GetMapping("/export/{id}")
    @Auditable(action = "CSR_EXPORT")
    public ResponseEntity<byte[]> exportCsr(
            @PathVariable Long id,
            @RequestParam(defaultValue = "PEM") String format
    ) {
        byte[] data = csrService.exportCsr(id, format.toUpperCase());

        String filename;
        String contentType;

        switch (format.toUpperCase()) {
            case "DER" -> { filename = "certificate-request.der"; contentType = "application/octet-stream"; }
            case "CRT" -> { filename = "certificate-request.crt"; contentType = "application/x-x509-ca-cert"; }
            default    -> { filename = "certificate-request.pem"; contentType = "application/x-pem-file"; }
        }

        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"" + filename + "\"")
                .contentType(MediaType.parseMediaType(contentType))
                .body(data);
    }

    @PreAuthorize("hasRole('USER')")
    @DeleteMapping("/{id}")
    @Auditable(action = "CSR_DELETE")
    public String deleteCsr(@PathVariable Long id) {
        csrService.deleteCsr(id);
        return "CSR deleted successfully";
    }

    @PreAuthorize("hasRole('USER')")
    @PostMapping("/import")
    @Auditable(action = "CSR_IMPORT")
    public CsrEntity importCsr(
            @RequestParam String alias,
            @RequestBody String pem
    ) {
        return csrService.importCsr(alias, pem);
    }
}