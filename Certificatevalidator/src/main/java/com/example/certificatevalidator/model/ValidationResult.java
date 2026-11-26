
package com.example.certificatevalidator.model;

import java.util.ArrayList;
import java.util.List;

public class ValidationResult {

    private boolean signatureValid;
    private boolean documentIntegrityValid;
    private boolean certificateDateValid;
    private boolean certificateChainTrusted;

    // Signer information
    private String signerName = "UNKNOWN";
    private String signerSubject = "NOT AVAILABLE";
    private String signerIssuer = "NOT AVAILABLE";
    private String signerCommonName = "UNKNOWN";
    private String signerOrganization = "NOT AVAILABLE";
    private String signerOrganizationalUnit = "NOT AVAILABLE";

    // Issuer information
    private String issuerCommonName = "NOT AVAILABLE";
    private String issuerOrganization = "NOT AVAILABLE";
    private String issuerOrganizationalUnit = "NOT AVAILABLE";
    private String rootCertificateSubject = "NOT IDENTIFIED";

    // Certificate validity
    private String certificateValidityPeriod = "NOT AVAILABLE";
    private String certificateDateDetails = "NOT CHECKED";
    private String certificateNotBefore = "NOT AVAILABLE";
    private String certificateNotAfter = "NOT AVAILABLE";

    // Certificate fingerprints and metadata
    private String certificateSha256Fingerprint = "NOT AVAILABLE";
    private String publicKeySha256Fingerprint = "NOT AVAILABLE";
    private String publicKeyAlgorithm = "NOT AVAILABLE";
    private String certificateSerialNumber = "NOT AVAILABLE";

    // Certificate chain
    private String certificateChainStatus = "NOT CHECKED";
    private List<String> certificateChain = new ArrayList<>();

    // Key Usage
    private String keyUsageStatus = "NOT CHECKED";
    private String keyUsageDetails = "Key usage not checked.";

    // Extended Key Usage
    private String ekuStatus = "NOT CHECKED";
    private String ekuDetails = "Extended key usage not checked.";

    // Revocation
    private String revocationStatus = "NOT CHECKED";

    // Signature
    private String signatureDetails = "Signature not checked.";

    // Document integrity
    private String integrityDetails = "Document integrity not checked.";

    // ByteRange
    private String byteRangeStatus = "NOT CHECKED";
    private String beforeSignatureOffset = "NOT AVAILABLE";
    private String beforeSignatureLength = "NOT AVAILABLE";
    private String afterSignatureOffset = "NOT AVAILABLE";
    private String afterSignatureLength = "NOT AVAILABLE";

    // General message
    private String message = "Validation not completed.";

    // Overall trust
    private String overallTrustStatus = "NOT_EVALUATED";
    private String overallTrustDetails = "Overall trust has not been evaluated.";

    // =========================================================
    // SIGNATURE
    // =========================================================

    public boolean isSignatureValid() {
        return signatureValid;
    }

    public void setSignatureValid(boolean signatureValid) {
        this.signatureValid = signatureValid;
    }

    public String getSignatureDetails() {
        return signatureDetails;
    }

    public void setSignatureDetails(String signatureDetails) {
        this.signatureDetails = signatureDetails;
    }

    // =========================================================
    // DOCUMENT INTEGRITY
    // =========================================================

    public boolean isDocumentIntegrityValid() {
        return documentIntegrityValid;
    }

    public void setDocumentIntegrityValid(boolean documentIntegrityValid) {
        this.documentIntegrityValid = documentIntegrityValid;
    }

    public String getIntegrityDetails() {
        return integrityDetails;
    }

    public void setIntegrityDetails(String integrityDetails) {
        this.integrityDetails = integrityDetails;
    }

    // =========================================================
    // CERTIFICATE VALIDITY
    // =========================================================

    public boolean isCertificateDateValid() {
        return certificateDateValid;
    }

    public void setCertificateDateValid(boolean certificateDateValid) {
        this.certificateDateValid = certificateDateValid;
    }

    public String getCertificateValidityPeriod() {
        return certificateValidityPeriod;
    }

    public void setCertificateValidityPeriod(String certificateValidityPeriod) {
        this.certificateValidityPeriod = certificateValidityPeriod;
    }

    public String getCertificateDateDetails() {
        return certificateDateDetails;
    }

    public void setCertificateDateDetails(String certificateDateDetails) {
        this.certificateDateDetails = certificateDateDetails;
    }

    public String getCertificateNotBefore() {
        return certificateNotBefore;
    }

    public void setCertificateNotBefore(String certificateNotBefore) {
        this.certificateNotBefore = certificateNotBefore;
    }

    public String getCertificateNotAfter() {
        return certificateNotAfter;
    }

    public void setCertificateNotAfter(String certificateNotAfter) {
        this.certificateNotAfter = certificateNotAfter;
    }

    // =========================================================
    // SIGNER INFORMATION
    // =========================================================

    public String getSignerName() {
        return signerName;
    }

    public void setSignerName(String signerName) {
        this.signerName = signerName;
    }

    public String getSignerSubject() {
        return signerSubject;
    }

    public void setSignerSubject(String signerSubject) {
        this.signerSubject = signerSubject;
    }

    public String getSignerIssuer() {
        return signerIssuer;
    }

    public void setSignerIssuer(String signerIssuer) {
        this.signerIssuer = signerIssuer;
    }

    public String getSignerCommonName() {
        return signerCommonName;
    }

    public void setSignerCommonName(String signerCommonName) {
        this.signerCommonName = signerCommonName;
    }

    public String getSignerOrganization() {
        return signerOrganization;
    }

    public void setSignerOrganization(String signerOrganization) {
        this.signerOrganization = signerOrganization;
    }

    public String getSignerOrganizationalUnit() {
        return signerOrganizationalUnit;
    }

    public void setSignerOrganizationalUnit(String signerOrganizationalUnit) {
        this.signerOrganizationalUnit = signerOrganizationalUnit;
    }

    // =========================================================
    // ISSUER INFORMATION
    // =========================================================

    public String getIssuerCommonName() {
        return issuerCommonName;
    }

    public void setIssuerCommonName(String issuerCommonName) {
        this.issuerCommonName = issuerCommonName;
    }

    public String getIssuerOrganization() {
        return issuerOrganization;
    }

    public void setIssuerOrganization(String issuerOrganization) {
        this.issuerOrganization = issuerOrganization;
    }

    public String getIssuerOrganizationalUnit() {
        return issuerOrganizationalUnit;
    }

    public void setIssuerOrganizationalUnit(String issuerOrganizationalUnit) {
        this.issuerOrganizationalUnit = issuerOrganizationalUnit;
    }

    public String getRootCertificateSubject() {
        return rootCertificateSubject;
    }

    public void setRootCertificateSubject(String rootCertificateSubject) {
        this.rootCertificateSubject = rootCertificateSubject;
    }

    // =========================================================
    // CERTIFICATE FINGERPRINTS AND METADATA
    // =========================================================

    public String getCertificateSha256Fingerprint() {
        return certificateSha256Fingerprint;
    }

    public void setCertificateSha256Fingerprint(String certificateSha256Fingerprint) {
        this.certificateSha256Fingerprint = certificateSha256Fingerprint;
    }

    public String getPublicKeySha256Fingerprint() {
        return publicKeySha256Fingerprint;
    }

    public void setPublicKeySha256Fingerprint(String publicKeySha256Fingerprint) {
        this.publicKeySha256Fingerprint = publicKeySha256Fingerprint;
    }

    public String getPublicKeyAlgorithm() {
        return publicKeyAlgorithm;
    }

    public void setPublicKeyAlgorithm(String publicKeyAlgorithm) {
        this.publicKeyAlgorithm = publicKeyAlgorithm;
    }

    public String getCertificateSerialNumber() {
        return certificateSerialNumber;
    }

    public void setCertificateSerialNumber(String certificateSerialNumber) {
        this.certificateSerialNumber = certificateSerialNumber;
    }

    // =========================================================
    // CERTIFICATE CHAIN
    // =========================================================

    public boolean isCertificateChainTrusted() {
        return certificateChainTrusted;
    }

    public void setCertificateChainTrusted(boolean certificateChainTrusted) {
        this.certificateChainTrusted = certificateChainTrusted;
    }

    public String getCertificateChainStatus() {
        return certificateChainStatus;
    }

    public void setCertificateChainStatus(String certificateChainStatus) {
        this.certificateChainStatus = certificateChainStatus;
    }

    public List<String> getCertificateChain() {
        return certificateChain;
    }

    public void setCertificateChain(List<String> certificateChain) {
        this.certificateChain = certificateChain == null
                ? new ArrayList<>()
                : new ArrayList<>(certificateChain);
    }

    // =========================================================
    // KEY USAGE
    // =========================================================

    public String getKeyUsageStatus() {
        return keyUsageStatus;
    }

    public void setKeyUsageStatus(String keyUsageStatus) {
        this.keyUsageStatus = keyUsageStatus;
    }

    public String getKeyUsageDetails() {
        return keyUsageDetails;
    }

    public void setKeyUsageDetails(String keyUsageDetails) {
        this.keyUsageDetails = keyUsageDetails;
    }

    // =========================================================
    // EXTENDED KEY USAGE
    // =========================================================

    public String getEkuStatus() {
        return ekuStatus;
    }

    public void setEkuStatus(String ekuStatus) {
        this.ekuStatus = ekuStatus;
    }

    public String getEkuDetails() {
        return ekuDetails;
    }

    public void setEkuDetails(String ekuDetails) {
        this.ekuDetails = ekuDetails;
    }

    // =========================================================
    // REVOCATION
    // =========================================================

    public String getRevocationStatus() {
        return revocationStatus;
    }

    public void setRevocationStatus(String revocationStatus) {
        this.revocationStatus = revocationStatus;
    }

    // =========================================================
    // BYTE RANGE
    // =========================================================

    public String getByteRangeStatus() {
        return byteRangeStatus;
    }

    public void setByteRangeStatus(String byteRangeStatus) {
        this.byteRangeStatus = byteRangeStatus;
    }

    public String getBeforeSignatureOffset() {
        return beforeSignatureOffset;
    }

    public void setBeforeSignatureOffset(String beforeSignatureOffset) {
        this.beforeSignatureOffset = beforeSignatureOffset;
    }

    public String getBeforeSignatureLength() {
        return beforeSignatureLength;
    }

    public void setBeforeSignatureLength(String beforeSignatureLength) {
        this.beforeSignatureLength = beforeSignatureLength;
    }

    public String getAfterSignatureOffset() {
        return afterSignatureOffset;
    }

    public void setAfterSignatureOffset(String afterSignatureOffset) {
        this.afterSignatureOffset = afterSignatureOffset;
    }

    public String getAfterSignatureLength() {
        return afterSignatureLength;
    }

    public void setAfterSignatureLength(String afterSignatureLength) {
        this.afterSignatureLength = afterSignatureLength;
    }

    // =========================================================
    // GENERAL MESSAGE
    // =========================================================

    public String getMessage() {
        return message;
    }

    public void setMessage(String message) {
        this.message = message;
    }

    // =========================================================
    // OVERALL TRUST DECISION
    // =========================================================

    public String getOverallTrustStatus() {
        return overallTrustStatus;
    }

    public void setOverallTrustStatus(String overallTrustStatus) {
        this.overallTrustStatus = overallTrustStatus;
    }

    public String getOverallTrustDetails() {
        return overallTrustDetails;
    }

    public void setOverallTrustDetails(String overallTrustDetails) {
        this.overallTrustDetails = overallTrustDetails;
    }
}
