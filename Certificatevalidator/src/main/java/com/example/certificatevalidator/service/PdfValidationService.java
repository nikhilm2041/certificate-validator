
package com.example.certificatevalidator.service;

import com.example.certificatevalidator.model.ValidationResult;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.Security;
import java.security.cert.CertPathBuilder;
import java.security.cert.CertPathValidator;
import java.security.cert.CertPathValidatorException;
import java.security.cert.CertStore;
import java.security.cert.CollectionCertStoreParameters;
import java.security.cert.CertificateFactory;
import java.security.cert.PKIXBuilderParameters;
import java.security.cert.PKIXCertPathBuilderResult;
import java.security.cert.PKIXParameters;
import java.security.cert.PKIXRevocationChecker;
import java.security.cert.TrustAnchor;
import java.security.cert.X509CertSelector;
import java.security.cert.X509Certificate;
import java.security.cert.CertificateException;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Date;
import java.util.EnumSet;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Set;


import javax.naming.ldap.LdapName;
import javax.naming.ldap.Rdn;

import org.apache.pdfbox.Loader;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.interactive.digitalsignature.PDSignature;

import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;

import org.bouncycastle.cms.CMSProcessableByteArray;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.cms.SignerInformation;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.util.Store;

import org.springframework.stereotype.Service;
import org.springframework.web.multipart.MultipartFile;

@Service
public class PdfValidationService {

    private static final String ROOT_DIRECTORY = "trust/cca-roots";
    private static final String INTERMEDIATE_DIRECTORY = "trust/intermediates";

    private static final String ROOT_LIST =
            ROOT_DIRECTORY + "/trust-roots.list";

    private static final String INTERMEDIATE_LIST =
            INTERMEDIATE_DIRECTORY + "/intermediates.list";

    private static final String STANDARD_DOCUMENT_SIGNING_EKU =
            "1.3.6.1.5.5.7.3.36";

    private static final String ADOBE_DOCUMENT_SIGNING_EKU =
            "1.2.840.113583.1.1.5";

    private static final String ANY_EKU = "2.5.29.37.0";

    private static final long MAX_FILE_SIZE = 25L * 1024 * 1024;

    private static final DateTimeFormatter CERTIFICATE_DATE_FORMAT =
            DateTimeFormatter.ofPattern(
                    "dd MMM yyyy, hh:mm:ss a z",
                    Locale.ENGLISH
            ).withZone(ZoneId.systemDefault());

    public PdfValidationService() {

        if (Security.getProvider("BC") == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    // =========================================================
    // MAIN PDF VALIDATION
    // =========================================================

    public ValidationResult validatePdf(MultipartFile file)
            throws Exception {

        ValidationResult result = new ValidationResult();

        initializeResult(result);

        if (file == null || file.isEmpty()) {

            result.setMessage("No PDF file was provided.");

            return result;
        }

        if (file.getSize() > MAX_FILE_SIZE) {

            result.setMessage(
                    "PDF exceeds the maximum allowed size of 25 MB."
            );

            return result;
        }

        byte[] pdfBytes = file.getBytes();

        try (PDDocument document = Loader.loadPDF(pdfBytes)) {

            List<PDSignature> signatures =
                    document.getSignatureDictionaries();

            if (signatures == null || signatures.isEmpty()) {

                result.setSignerName("NO SIGNER FOUND");
                result.setSignerCommonName("NO SIGNER FOUND");

                result.setSignatureDetails(
                        "No digital signature was found."
                );

                result.setIntegrityDetails(
                        "No signature byte range is available."
                );

                result.setByteRangeStatus("NOT AVAILABLE");

                result.setMessage(
                        "NOT SIGNED — No PDF digital signature found."
                );

                evaluateOverallTrust(result);

                return result;
            }

            // Validate the latest signature dictionary.
            PDSignature signature =
                    signatures.get(signatures.size() - 1);

            int[] byteRange = signature.getByteRange();

            boolean byteRangeValid =
                    isValidByteRange(byteRange, pdfBytes.length);

            if (byteRange != null && byteRange.length == 4) {

                result.setBeforeSignatureOffset(
                        String.valueOf(byteRange[0])
                );

                result.setBeforeSignatureLength(
                        String.valueOf(byteRange[1])
                );

                result.setAfterSignatureOffset(
                        String.valueOf(byteRange[2])
                );

                result.setAfterSignatureLength(
                        String.valueOf(byteRange[3])
                );
            }

            if (!byteRangeValid) {

                result.setByteRangeStatus(
                        "INVALID — MALFORMED BYTE RANGE"
                );

                result.setDocumentIntegrityValid(false);

                result.setIntegrityDetails(
                        "The PDF signature byte range is invalid."
                );

                result.setSignatureValid(false);

                result.setSignatureDetails(
                        "Signature verification could not continue "
                        + "because the byte range is malformed."
                );

                result.setMessage(
                        "INVALID — Malformed PDF signature byte range."
                );

                evaluateOverallTrust(result);

                return result;
            }

            long afterRangeEnd =
                    (long) byteRange[2] + byteRange[3];

            boolean coversCurrentFile =
                    afterRangeEnd == pdfBytes.length;

            result.setDocumentIntegrityValid(coversCurrentFile);

            result.setByteRangeStatus(
                    coversCurrentFile
                    ? "VALID — COVERS CURRENT FILE END"
                    : "VALID STRUCTURE — DOES NOT COVER CURRENT FILE END"
            );

            result.setIntegrityDetails(
                    "Before signature: offset " + byteRange[0]
                    + ", length " + byteRange[1]
                    + ". After signature: offset " + byteRange[2]
                    + ", length " + byteRange[3]
                    + ". File size: " + pdfBytes.length
                    + " bytes. End of signed range: " + afterRangeEnd
                    + " bytes."
            );

            byte[] signedContent =
                    signature.getSignedContent(pdfBytes);

            byte[] signatureContents =
                    signature.getContents(pdfBytes);

            /*
             * IMPORTANT:
             *
             * This method now extracts the signer certificate
             * AND verifies the CMS signature.
             *
             * Certificate extraction is no longer dependent on
             * successful signature verification.
             */
            X509Certificate signerCertificate =
                    extractAndVerifySignerCertificate(
                            signedContent,
                            signatureContents,
                            result
                    );

            /*
             * If the certificate was found, populate its details
             * even if CMS verification returned INVALID.
             */
            if (signerCertificate == null) {

                evaluateOverallTrust(result);

                return result;
            }

            setSignerInformation(signerCertificate, result);

            checkCertificateValidity(signerCertificate, result);

            checkKeyUsage(signerCertificate, result);

            checkExtendedKeyUsage(signerCertificate, result);

            /*
             * Continue certificate-chain checks even when the
             * CMS signature is invalid. These are separate checks.
             */
            List<X509Certificate> candidateCertificates =
                    getCandidateCertificates(
                            signedContent,
                            signatureContents
                    );

            candidateCertificates.addAll(
                    loadConfiguredIntermediates()
            );

            candidateCertificates =
                    removeDuplicateCertificates(candidateCertificates);

            validateCertificateChain(
                    signerCertificate,
                    candidateCertificates,
                    result
            );

            evaluateOverallTrust(result);

            return result;
        }
    }

    // =========================================================
    // INITIAL RESULT
    // =========================================================

    private void initializeResult(ValidationResult result) {

        result.setSignatureValid(false);
        result.setDocumentIntegrityValid(false);
        result.setCertificateDateValid(false);
        result.setCertificateChainTrusted(false);

        result.setSignerName("UNKNOWN");
        result.setSignerCommonName("UNKNOWN");
        result.setSignerOrganization("NOT AVAILABLE");
        result.setSignerOrganizationalUnit("NOT AVAILABLE");

        result.setSignerSubject("NOT AVAILABLE");
        result.setSignerIssuer("NOT AVAILABLE");

        result.setIssuerCommonName("NOT AVAILABLE");
        result.setIssuerOrganization("NOT AVAILABLE");
        result.setIssuerOrganizationalUnit("NOT AVAILABLE");

        result.setRootCertificateSubject("NOT IDENTIFIED");

        result.setCertificateValidityPeriod("NOT AVAILABLE");
        result.setCertificateDateDetails("NOT CHECKED");
        result.setCertificateNotBefore("NOT AVAILABLE");
        result.setCertificateNotAfter("NOT AVAILABLE");

        result.setCertificateSha256Fingerprint("NOT AVAILABLE");
        result.setPublicKeySha256Fingerprint("NOT AVAILABLE");
        result.setPublicKeyAlgorithm("NOT AVAILABLE");
        result.setCertificateSerialNumber("NOT AVAILABLE");

        result.setCertificateChainStatus("NOT CHECKED");

        result.setCertificateChain(new ArrayList<>());

        result.setKeyUsageStatus("NOT CHECKED");
        result.setKeyUsageDetails("NOT CHECKED");

        result.setEkuStatus("NOT CHECKED");
        result.setEkuDetails("NOT CHECKED");

        result.setRevocationStatus("CHECK UNAVAILABLE");

        result.setSignatureDetails("NOT CHECKED");
        result.setIntegrityDetails("NOT CHECKED");

        result.setByteRangeStatus("NOT CHECKED");

        result.setBeforeSignatureOffset("NOT AVAILABLE");
        result.setBeforeSignatureLength("NOT AVAILABLE");
        result.setAfterSignatureOffset("NOT AVAILABLE");
        result.setAfterSignatureLength("NOT AVAILABLE");

        result.setOverallTrustStatus("NOT_EVALUATED");

        result.setOverallTrustDetails(
                "Validation has not been completed."
        );
    }

    // =========================================================
    // BYTE RANGE VALIDATION
    // =========================================================

    private boolean isValidByteRange(int[] range, long fileLength) {

        if (range == null || range.length != 4) {
            return false;
        }

        long start1 = range[0];
        long length1 = range[1];
        long start2 = range[2];
        long length2 = range[3];

        if (start1 != 0 || length1 <= 0
                || start2 < 0 || length2 <= 0) {

            return false;
        }

        long end1 = start1 + length1;
        long end2 = start2 + length2;

        if (end1 < start1 || end2 < start2) {
            return false;
        }

        return end1 <= fileLength
                && start2 >= end1
                && end2 <= fileLength;
    }

    // =========================================================
    // CMS SIGNATURE VERIFICATION AND CERTIFICATE EXTRACTION
    // =========================================================

    private X509Certificate extractAndVerifySignerCertificate(
            byte[] signedContent,
            byte[] signatureContents,
            ValidationResult result) {

        try {

            CMSSignedData cms = new CMSSignedData(
                    new CMSProcessableByteArray(signedContent),
                    signatureContents
            );

            Collection<SignerInformation> signers =
                    cms.getSignerInfos().getSigners();

            if (signers == null || signers.size() != 1) {

                result.setSignatureValid(false);

                result.setSignatureDetails(
                        "A single CMS signer could not be established. "
                        + "Found signers: "
                        + (signers == null ? 0 : signers.size())
                );

                result.setCertificateChainStatus(
                        "SIGNER CERTIFICATE COULD NOT BE IDENTIFIED."
                );

                return null;
            }

            SignerInformation signer =
                    signers.iterator().next();

            Collection<X509CertificateHolder> matches =
                    cms.getCertificates().getMatches(signer.getSID());

            if (matches == null || matches.isEmpty()) {

                result.setSignatureValid(false);

                result.setSignatureDetails(
                        "The CMS signer certificate was not included "
                        + "or could not be located."
                );

                result.setCertificateChainStatus(
                        "SIGNER CERTIFICATE NOT FOUND IN CMS DATA."
                );

                return null;
            }

            JcaX509CertificateConverter converter =
                    new JcaX509CertificateConverter()
                            .setProvider("BC");

            X509Certificate firstMatchingCertificate = null;
            X509Certificate verifiedCertificate = null;

            List<String> verificationErrors = new ArrayList<>();

            /*
             * More than one matching certificate can exist.
             * Try each matching certificate instead of immediately
             * rejecting the PDF as ambiguous.
             */
            for (X509CertificateHolder holder : matches) {

                try {

                    X509Certificate candidate =
                            converter.getCertificate(holder);

                    if (firstMatchingCertificate == null) {
                        firstMatchingCertificate = candidate;
                    }

                    boolean verified = signer.verify(
                            new JcaSimpleSignerInfoVerifierBuilder()
                                    .setProvider("BC")
                                    .build(candidate)
                    );

                    if (verified) {

                        verifiedCertificate = candidate;

                        break;
                    }

                } catch (Exception e) {

                    verificationErrors.add(safeMessage(e));
                }
            }

            /*
             * Prefer the certificate that successfully verifies
             * the CMS signature.
             *
             * If none verifies, retain the first matching certificate
             * for displaying its identity and diagnostic information.
             */
            X509Certificate selectedCertificate =
                    verifiedCertificate != null
                    ? verifiedCertificate
                    : firstMatchingCertificate;

            if (selectedCertificate == null) {

                result.setSignatureValid(false);

                result.setSignatureDetails(
                        "A signer certificate was not successfully converted."
                );

                return null;
            }

            if (verifiedCertificate != null) {

                result.setSignatureValid(true);

                result.setSignatureDetails(
                        "VERIFIED — CMS cryptographic signature "
                        + "verification succeeded."
                );

            } else {

                result.setSignatureValid(false);

                String errorDetails = verificationErrors.isEmpty()
                        ? "The CMS signature did not verify against "
                          + "the matching signer certificate."
                        : String.join(" | ", verificationErrors);

                result.setSignatureDetails(
                        "INVALID — " + errorDetails
                );
            }

            return selectedCertificate;

        } catch (Exception e) {

            result.setSignatureValid(false);

            result.setSignatureDetails(
                    "VERIFICATION FAILED: " + safeMessage(e)
            );

            result.setCertificateChainStatus(
                    "CMS CERTIFICATE EXTRACTION FAILED: "
                    + safeMessage(e)
            );

            return null;
        }
    }

    // =========================================================
    // SIGNER INFORMATION AND CERTIFICATE METADATA
    // =========================================================


private void setSignerInformation(
        X509Certificate certificate,
        ValidationResult result) {

    String subject =
            certificate.getSubjectX500Principal().getName();

    String issuer =
            certificate.getIssuerX500Principal().getName();

    // Display only the Common Names in the result page.
    result.setSignerName(extractCommonName(subject));
    result.setSignerCommonName(extractCommonName(subject));
    result.setIssuerCommonName(extractCommonName(issuer));

    // Populate certificate validity dates.
    Date notBefore = certificate.getNotBefore();
    Date notAfter = certificate.getNotAfter();

    result.setCertificateNotBefore(
            formatCertificateDate(notBefore)
    );

    result.setCertificateNotAfter(
            formatCertificateDate(notAfter)
    );

    result.setCertificateValidityPeriod(
            formatCertificateDate(notBefore)
            + " to "
            + formatCertificateDate(notAfter)
    );
}


    // =========================================================
    // DISTINGUISHED NAME ATTRIBUTE EXTRACTION
    // =========================================================

    private String extractAttribute(
            String distinguishedName,
            String attribute) {

        if (distinguishedName == null
                || distinguishedName.isBlank()) {

            return "NOT AVAILABLE";
        }

        try {

            LdapName ldapName =
                    new LdapName(distinguishedName);

            /*
             * Search from the end because LdapName stores RDNs
             * in reverse order relative to the displayed DN.
             */
            for (int i = ldapName.getRdns().size() - 1; i >= 0; i--) {

                Rdn rdn = ldapName.getRdns().get(i);

                if (attribute.equalsIgnoreCase(rdn.getType())) {

                    return String.valueOf(rdn.getValue());
                }
            }

        } catch (Exception ignored) {
            // Return a safe fallback if the DN cannot be parsed.
        }

        return "NOT AVAILABLE";
    }

    private String extractCommonName(String distinguishedName) {

        if (distinguishedName == null || distinguishedName.isBlank()) {
            return "UNKNOWN";
        }

        try {
            LdapName ldapName = new LdapName(distinguishedName);

            for (Rdn rdn : ldapName.getRdns()) {
                if ("CN".equalsIgnoreCase(rdn.getType())) {
                    return String.valueOf(rdn.getValue());
                }
            }

        } catch (Exception e) {
            return "UNKNOWN";
        }

        return "UNKNOWN";
    }

    // =========================================================
    // DATE FORMATTING
    // =========================================================

    private String formatCertificateDate(Date date) {

        if (date == null) {
            return "NOT AVAILABLE";
        }

        return CERTIFICATE_DATE_FORMAT.format(date.toInstant());
    }

    // =========================================================
    // SHA-256 FINGERPRINT
    // =========================================================

    private String calculateSha256(byte[] data) throws Exception {

        MessageDigest digest =
                MessageDigest.getInstance("SHA-256");

        byte[] hash = digest.digest(data);

        return HexFormat.of().formatHex(hash);
    }

    // =========================================================
    // CERTIFICATE VALIDITY
    // =========================================================


private void checkCertificateValidity(
        X509Certificate certificate,
        ValidationResult result) {

    Date now = new Date();

    Date notBefore = certificate.getNotBefore();
    Date notAfter = certificate.getNotAfter();

    // Certificate has not reached its starting validity date.
    if (now.before(notBefore)) {

        result.setCertificateDateValid(false);

        result.setCertificateDateDetails(
                "NOT YET VALID — This certificate becomes valid on "
                + formatCertificateDate(notBefore)
                + "."
        );

        return;
    }

    // Certificate has passed its expiry date.
    if (now.after(notAfter)) {

        result.setCertificateDateValid(false);

        result.setCertificateDateDetails(
                "EXPIRED — This certificate expired on "
                + formatCertificateDate(notAfter)
                + "."
        );

        return;
    }

    // Certificate is currently within its validity period.
    result.setCertificateDateValid(true);

    result.setCertificateDateDetails(
            "VALID — The certificate is currently within its validity period."
    );
}


    // =========================================================
    // KEY USAGE
    // =========================================================

    private void checkKeyUsage(
            X509Certificate certificate,
            ValidationResult result) {

        boolean[] usage = certificate.getKeyUsage();

        if (usage == null) {

            result.setKeyUsageStatus("UNKNOWN");

            result.setKeyUsageDetails(
                    "KEY USAGE EXTENSION ABSENT."
            );

            return;
        }

        boolean digitalSignature = hasUsageBit(usage, 0);
        boolean contentCommitment = hasUsageBit(usage, 1);

        List<String> uses = new ArrayList<>();

        if (digitalSignature) {
            uses.add("Digital Signature");
        }

        if (contentCommitment) {
            uses.add("Content Commitment");
        }

        if (hasUsageBit(usage, 2)) {
            uses.add("Key Encipherment");
        }

        if (hasUsageBit(usage, 3)) {
            uses.add("Data Encipherment");
        }

        if (hasUsageBit(usage, 4)) {
            uses.add("Key Agreement");
        }

        if (hasUsageBit(usage, 5)) {
            uses.add("Certificate Signing");
        }

        if (hasUsageBit(usage, 6)) {
            uses.add("CRL Signing");
        }

        result.setKeyUsageDetails(
                uses.isEmpty()
                ? "No permitted uses found."
                : String.join(", ", uses)
        );

        if (digitalSignature || contentCommitment) {

            result.setKeyUsageStatus("PASS");

        } else {

            result.setKeyUsageStatus("FAIL");
        }
    }

    private boolean hasUsageBit(boolean[] usage, int index) {

        return usage != null
                && index >= 0
                && index < usage.length
                && usage[index];
    }

    // =========================================================
    // EXTENDED KEY USAGE
    // =========================================================

    private void checkExtendedKeyUsage(
            X509Certificate certificate,
            ValidationResult result) {

        try {

            List<String> eku =
                    certificate.getExtendedKeyUsage();

            if (eku == null) {

                result.setEkuStatus("UNKNOWN");

                result.setEkuDetails(
                        "EXTENDED KEY USAGE ABSENT."
                );

                return;
            }

            List<String> descriptions = new ArrayList<>();

            for (String oid : eku) {
                descriptions.add(describeEku(oid));
            }

            result.setEkuDetails(
                    String.join(", ", descriptions)
            );

            if (eku.contains(STANDARD_DOCUMENT_SIGNING_EKU)
                    || eku.contains(ADOBE_DOCUMENT_SIGNING_EKU)) {

                result.setEkuStatus("PASS");

            } else if (eku.contains(ANY_EKU)) {

                result.setEkuStatus("REVIEW REQUIRED");

            } else {

                result.setEkuStatus("FAIL");
            }

        } catch (Exception e) {

            result.setEkuStatus("UNKNOWN");

            result.setEkuDetails(
                    "COULD NOT READ EKU: " + safeMessage(e)
            );
        }
    }

    private String describeEku(String oid) {

        return switch (oid) {

            case "1.3.6.1.5.5.7.3.1" ->
                    "TLS Web Server Authentication";

            case "1.3.6.1.5.5.7.3.2" ->
                    "TLS Web Client Authentication";

            case "1.3.6.1.5.5.7.3.3" ->
                    "Code Signing";

            case "1.3.6.1.5.5.7.3.4" ->
                    "Email Protection";

            case "1.3.6.1.5.5.7.3.8" ->
                    "Time Stamping";

            case "1.3.6.1.5.5.7.3.36" ->
                    "Document Signing";

            case "1.2.840.113583.1.1.5" ->
                    "Adobe Document Signing";

            case "1.3.6.1.4.1.311.10.3.12" ->
                    "Document Signing";

            case "2.5.29.37.0" ->
                    "Any Extended Key Usage";

            default ->
                    "Other Certificate Usage (" + oid + ")";
        };
    }

    // =========================================================
    // CERTIFICATE COLLECTION
    // =========================================================

    private List<X509Certificate> getCandidateCertificates(
            byte[] signedContent,
            byte[] signatureContents) throws Exception {

        CMSSignedData cms = new CMSSignedData(
                new CMSProcessableByteArray(signedContent),
                signatureContents
        );

        Store<X509CertificateHolder> store =
                cms.getCertificates();

        JcaX509CertificateConverter converter =
                new JcaX509CertificateConverter()
                        .setProvider("BC");

        List<X509Certificate> certificates =
                new ArrayList<>();

        Collection<X509CertificateHolder> holders =
                store.getMatches(null);

        for (X509CertificateHolder holder : holders) {

            certificates.add(
                    converter.getCertificate(holder)
            );
        }

        return certificates;
    }

    private List<X509Certificate> removeDuplicateCertificates(
            List<X509Certificate> certificates) {

        List<X509Certificate> unique = new ArrayList<>();

        for (X509Certificate candidate : certificates) {

            boolean found = false;

            for (X509Certificate existing : unique) {

                if (existing.equals(candidate)) {

                    found = true;

                    break;
                }
            }

            if (!found) {
                unique.add(candidate);
            }
        }

        return unique;
    }

    // =========================================================
    // CONFIGURED INTERMEDIATE CERTIFICATES
    // =========================================================

    private List<X509Certificate> loadConfiguredIntermediates()
            throws Exception {

        return loadCertificatesFromList(
                INTERMEDIATE_LIST,
                INTERMEDIATE_DIRECTORY,
                false
        );
    }

    // =========================================================
    // CONFIGURED ROOT TRUST ANCHORS
    // =========================================================

    private Set<TrustAnchor> loadTrustAnchors() throws Exception {

        List<X509Certificate> roots =
                loadCertificatesFromList(
                        ROOT_LIST,
                        ROOT_DIRECTORY,
                        true
                );

        Set<TrustAnchor> anchors = new HashSet<>();

        for (X509Certificate root : roots) {

            if (root.getBasicConstraints() < 0) {

                throw new CertificateException(
                        "Configured trust certificate is not a CA."
                );
            }

            boolean[] keyUsage = root.getKeyUsage();

            if (keyUsage != null && !hasUsageBit(keyUsage, 5)) {

                throw new CertificateException(
                        "Configured root does not permit certificate signing."
                );
            }

            root.verify(root.getPublicKey());

            anchors.add(new TrustAnchor(root, null));
        }

        if (anchors.isEmpty()) {

            throw new IOException(
                    "No configured root certificates loaded."
            );
        }

        return anchors;
    }

    // =========================================================
    // CERTIFICATE RESOURCE LOADING
    // =========================================================

    private List<X509Certificate> loadCertificatesFromList(
            String listResource,
            String directory,
            boolean required) throws Exception {

        List<X509Certificate> certificates =
                new ArrayList<>();

        ClassLoader classLoader =
                getClass().getClassLoader();

        InputStream listStream =
                classLoader.getResourceAsStream(listResource);

        if (listStream == null) {

            if (required) {

                throw new IOException(
                        "Missing resource: " + listResource
                );
            }

            return certificates;
        }

        List<String> filenames;

        try (InputStream input = listStream) {

            filenames = new String(
                    input.readAllBytes(),
                    StandardCharsets.UTF_8
            ).lines()
             .map(String::trim)
             .filter(line -> !line.isEmpty())
             .filter(line -> !line.startsWith("#"))
             .toList();
        }

        CertificateFactory factory =
                CertificateFactory.getInstance("X.509");

        for (String filename : filenames) {

            if (filename.contains("/")
                    || filename.contains("\\")
                    || filename.contains("..")) {

                throw new IOException(
                        "Invalid certificate filename: " + filename
                );
            }

            String resource =
                    directory + "/" + filename;

            try (InputStream certificateStream =
                    classLoader.getResourceAsStream(resource)) {

                if (certificateStream == null) {

                    throw new IOException(
                            "Certificate file not found: " + resource
                    );
                }

                Collection<? extends java.security.cert.Certificate>
                        loaded = factory.generateCertificates(
                                certificateStream
                        );

                for (java.security.cert.Certificate item : loaded) {

                    if (item instanceof X509Certificate x509) {
                        certificates.add(x509);
                    }
                }
            }
        }

        if (required && certificates.isEmpty()) {

            throw new IOException(
                    "No root certificates were loaded from "
                    + listResource
            );
        }

        return certificates;
    }

    // =========================================================
    // CERTIFICATE CHAIN AND REVOCATION VALIDATION
    // =========================================================

    private void validateCertificateChain(
            X509Certificate signerCertificate,
            List<X509Certificate> candidateCertificates,
            ValidationResult result) {

        try {

            Set<TrustAnchor> anchors =
                    loadTrustAnchors();

            X509CertSelector selector =
                    new X509CertSelector();

            selector.setCertificate(signerCertificate);

            PKIXBuilderParameters parameters =
                    new PKIXBuilderParameters(
                            anchors,
                            selector
                    );

            parameters.setRevocationEnabled(false);

            // Chain trust is evaluated against the current date.
            parameters.setDate(new Date());

            parameters.addCertStore(
                    CertStore.getInstance(
                            "Collection",
                            new CollectionCertStoreParameters(
                                    candidateCertificates
                            )
                    )
            );

            PKIXCertPathBuilderResult pathResult =
                    (PKIXCertPathBuilderResult)
                    CertPathBuilder.getInstance("PKIX")
                            .build(parameters);

            List<String> chain =
                    new ArrayList<>();

            for (java.security.cert.Certificate certificate :
                    pathResult.getCertPath().getCertificates()) {

                X509Certificate x509 =
                        (X509Certificate) certificate;

                chain.add(
                        extractCommonName(
                                x509.getSubjectX500Principal().getName()
                        )
                );
            }

            X509Certificate root =
                    pathResult.getTrustAnchor().getTrustedCert();

            if (root != null) {

                chain.add(
                        extractCommonName(
                                root.getSubjectX500Principal().getName()
                        )
                );

                result.setRootCertificateSubject(
                        extractCommonName(
                                root.getSubjectX500Principal().getName()
                        )
                );
            }

            result.setCertificateChain(chain);

            result.setCertificateChainTrusted(true);

            result.setCertificateChainStatus(
                    "TRUSTED CHAIN ESTABLISHED"
            );

            checkCertificateRevocation(
                    pathResult,
                    anchors,
                    result
            );

        } catch (Exception e) {

            result.setCertificateChainTrusted(false);

            result.setCertificateChainStatus(
                    "TRUSTED CHAIN NOT ESTABLISHED: "
                    + safeMessage(e)
            );

            result.setRootCertificateSubject(
                    "NOT IDENTIFIED"
            );

            result.setRevocationStatus(
                    "CHECK UNAVAILABLE"
            );
        }
    }

    // =========================================================
    // ONLINE CERTIFICATE REVOCATION CHECK
    // =========================================================

    private void checkCertificateRevocation(
            PKIXCertPathBuilderResult pathResult,
            Set<TrustAnchor> anchors,
            ValidationResult result) {

        try {

            CertPathValidator validator =
                    CertPathValidator.getInstance("PKIX");

            PKIXRevocationChecker revocationChecker =
                    (PKIXRevocationChecker)
                    validator.getRevocationChecker();

            revocationChecker.setOptions(
                    EnumSet.of(
                            PKIXRevocationChecker.Option.SOFT_FAIL
                    )
            );

            PKIXParameters revocationParameters =
                    new PKIXParameters(anchors);

            revocationParameters.setDate(new Date());

            revocationParameters.setRevocationEnabled(false);

            revocationParameters.addCertPathChecker(
                    revocationChecker
            );

            validator.validate(
                    pathResult.getCertPath(),
                    revocationParameters
            );

            if (!revocationChecker
                    .getSoftFailExceptions().isEmpty()) {

                result.setRevocationStatus(
                        "CHECK UNAVAILABLE"
                );

            } else {

                result.setRevocationStatus(
                        "NOT REVOKED"
                );
            }

        } catch (CertPathValidatorException e) {

            if (e.getReason()
                    == CertPathValidatorException.BasicReason.REVOKED) {

                result.setRevocationStatus("REVOKED");

            } else {

                result.setRevocationStatus(
                        "CHECK UNAVAILABLE"
                );
            }

        } catch (Exception e) {

            result.setRevocationStatus(
                    "CHECK UNAVAILABLE"
            );
        }
    }

    // =========================================================
    // OVERALL TRUST DECISION
    // =========================================================

    private void evaluateOverallTrust(ValidationResult result) {

        List<String> reasons =
                new ArrayList<>();

        boolean signature =
                result.isSignatureValid();

        boolean integrity =
                result.isDocumentIntegrityValid();

        boolean certificateDate =
                result.isCertificateDateValid();

        boolean chain =
                result.isCertificateChainTrusted();

        boolean keyUsage =
                result.getKeyUsageStatus() != null
                && result.getKeyUsageStatus().startsWith("PASS");

        boolean eku =
                result.getEkuStatus() != null
                && result.getEkuStatus().startsWith("PASS");

        boolean revoked =
                result.getRevocationStatus() != null
                && result.getRevocationStatus().startsWith("REVOKED");

        if (!signature) {

            reasons.add(
                    "Digital signature cryptographic verification failed."
            );
        }

        if (!integrity) {

            reasons.add(
                    "The signature byte range does not cover the current "
                    + "PDF file end. This does not by itself establish "
                    + "whether the PDF was modified."
            );
        }

        if (!certificateDate) {

            reasons.add(
                    "Signer certificate is not currently within "
                    + "its validity period."
            );
        }

        if (!chain) {

            reasons.add(
                    "A trusted certificate chain was not established."
            );
        }

        if (!keyUsage) {

            reasons.add(
                    "Required signing Key Usage did not pass."
            );
        }

        if (!eku) {

            reasons.add(
                    "Document-signing EKU did not pass."
            );
        }

        if (revoked) {

            reasons.add(
                    "The signer certificate or a certificate in its "
                    + "chain has been confirmed REVOKED."
            );
        }

        /*
         * CHECK UNAVAILABLE is treated as a limitation of the
         * revocation check, not as proof of revocation.
         */
        boolean trusted =
                signature
                && integrity
                && certificateDate
                && chain
                && keyUsage
                && eku
                && !revoked;

        if (trusted) {

            result.setOverallTrustStatus("TRUSTED");

            result.setMessage(
                    "TRUSTED — All required validation checks passed."
            );

            if ("CHECK UNAVAILABLE".equals(
                    result.getRevocationStatus())) {

                result.setOverallTrustDetails(
                        "The signature, document integrity, certificate "
                        + "validity, chain, Key Usage and EKU checks passed. "
                        + "However, online revocation status could not "
                        + "be established."
                );

            } else {

                result.setOverallTrustDetails(
                        "The signature, document integrity, certificate "
                        + "validity, certificate chain, Key Usage, EKU "
                        + "and revocation checks passed."
                );
            }

            return;
        }

        boolean explicitlyInvalid =
                !signature
                || !integrity
                || !certificateDate
                || !chain
                || (result.getKeyUsageStatus() != null
                    && result.getKeyUsageStatus().startsWith("FAIL"))
                || (result.getEkuStatus() != null
                    && result.getEkuStatus().startsWith("FAIL"))
                || revoked;

        result.setOverallTrustStatus(
                explicitlyInvalid
                ? "UNTRUSTED"
                : "INCOMPLETE"
        );

        result.setMessage(
                explicitlyInvalid
                ? "UNTRUSTED — One or more validation checks failed."
                : "INCOMPLETE — Full certificate trust has not been established."
        );

        result.setOverallTrustDetails(
                reasons.isEmpty()
                ? "One or more validation checks could not be completed."
                : String.join(" ", reasons)
        );
    }

    // =========================================================
    // ERROR MESSAGE UTILITY
    // =========================================================

    private String safeMessage(Exception e) {

        if (e == null) {
            return "Unknown error";
        }

        String message = e.getMessage();

        if (message == null || message.isBlank()) {

            return e.getClass().getSimpleName();
        }

        return e.getClass().getSimpleName()
                + ": "
                + message;
    }
}
