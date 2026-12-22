package org.insa.pki.certificatemanagement.certificateManagmentBackend.service;

import org.insa.pki.certificatemanagement.certificateManagmentBackend.dto.CertificateDTO;
import org.insa.pki.certificatemanagement.certificateManagmentBackend.dto.SignCsrRequest;
import org.insa.pki.certificatemanagement.certificateManagmentBackend.model.CertificateEntity;

import java.util.List;

public interface CertificateService {
    CertificateEntity signCsr(SignCsrRequest request) throws Exception;
    List<CertificateEntity> getCaCertificates();
    List<CertificateEntity> getMyCertificates();
    CertificateEntity importCertificate(String alias, String pem) throws Exception;
    CertificateDTO getCertificateById(Long id);
    String downloadPem(Long id);
    Boolean verifyCertificate(Long id);
    void revokeCertificate(Long id, String reason);
}