// Copyright Red Hat, Inc.
// SPDX-License-Identifier: GPL-2.0-or-later

package org.dogtagpki.acme.issuer;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeoutException;

import org.dogtagpki.acme.caa.CAAGateClosedException;
import org.junit.jupiter.api.Test;
import org.mozilla.jss.netscape.security.pkcs.PKCS10;
import org.mozilla.jss.netscape.security.x509.X500Name;

import com.netscape.certsrv.ca.AuthorityID;
import com.netscape.certsrv.ca.CACertClient;
import com.netscape.certsrv.cert.CertEnrollmentRequest;
import com.netscape.certsrv.cert.CertRequestInfo;
import com.netscape.certsrv.cert.CertRequestInfos;
import com.netscape.certsrv.cert.CertReviewResponse;
import com.netscape.certsrv.client.PKIClient;
import com.netscape.certsrv.dbs.certdb.CertId;
import com.netscape.certsrv.request.RequestId;
import com.netscape.certsrv.request.RequestStatus;

class CAAPKIIssuerTest {

    /** A gate closure propagates unchanged before either enrollment or approval can sign. */
    @Test
    void closedGatePreventsEnrollmentAndApproval() throws Exception {
        for (String closedAfter : List.of("login", "template", "review")) {
            RecordingIssuer issuer = issuer();
            CAAGateClosedException closed = new CAAGateClosedException();
            CAAGateClosedException error = assertThrows(CAAGateClosedException.class,
                    () -> issuer.issueCertificate(null, () -> {
                        if (issuer.events.contains(closedAfter)) {
                            throw closed;
                        }
                    }), closedAfter);
            assertSame(closed, error);
            List<String> expected = closedAfter.equals("review")
                    ? List.of("login", "template", "enroll", "review") : List.of("login", "template");
            assertEquals(expected, issuer.events, closedAfter);
        }
    }

    /** Preparation can exhaust approval before enrollment, or before approving a pending request. */
    @Test
    void publicIssuancePreservesTheGuardThroughBlockingPreparation() throws Exception {
        for (String expiredAfter : List.of("login", "template", "review")) {
            RecordingIssuer issuer = issuer();
            assertThrows(TimeoutException.class, () -> issuer.issueCertificate(null, () -> {
                if (issuer.events.contains(expiredAfter)) {
                    throw new TimeoutException("Expired after " + expiredAfter);
                }
            }), expiredAfter);

            // Rejection must precede the operation capable of triggering signing.
            List<String> expected = expiredAfter.equals("review")
                    ? List.of("login", "template", "enroll", "review") : List.of("login", "template");
            assertEquals(expected, issuer.events, expiredAfter);
        }
    }

    /** Immediate issuance and reviewed issuance each keep the check next to the signing operation. */
    @Test
    void successfulPublicIssuanceChecksBeforeEnrollmentAndApproval() throws Exception {
        for (RequestStatus status : List.of(RequestStatus.COMPLETE, RequestStatus.PENDING)) {
            RecordingIssuer issuer = issuer();
            issuer.status = status;
            assertEquals("AQ", issuer.issueCertificate(null, () -> issuer.events.add("check")));
            List<String> expected = status == RequestStatus.COMPLETE
                    ? List.of("login", "template", "check", "enroll")
                    : List.of("login", "template", "check", "enroll", "review", "check", "approve", "get");
            assertEquals(expected, issuer.events, status.toString());
        }
    }

    /** A legacy override keeps its original entry point; guarded issuance requires explicit support. */
    @Test
    void legacyOverrideCannotSilentlyReplaceGuardedIssuance() throws Exception {
        List<String> events = new ArrayList<String>();
        PKIIssuer issuer = new PKIIssuer() {
            @Override
            public String issueCertificate(PKCS10 request) {
                events.add("legacy");
                return "custom certificate";
            }
        };
        assertThrows(UnsupportedOperationException.class,
                () -> issuer.issueCertificate(null, () -> events.add("check")));
        assertEquals(List.of(), events);
        assertEquals("custom certificate", issuer.issueCertificate(null));
        assertEquals(List.of("legacy"), events);
    }

    /** A custom issuer can explicitly implement the guarded contract and retain its own policy. */
    @Test
    void customGuardedOverrideCanUseItsLegacyImplementation() throws Exception {
        List<String> events = new ArrayList<String>();
        PKIIssuer issuer = new PKIIssuer() {
            @Override
            public String issueCertificate(PKCS10 request) {
                events.add("custom");
                return "custom certificate";
            }

            @Override
            public String issueCertificate(PKCS10 request, SubmissionCheck submission) throws Exception {
                submission.check();
                return issueCertificate(request);
            }
        };
        assertEquals("custom certificate", issuer.issueCertificate(null, () -> events.add("check")));
        assertEquals(List.of("check", "custom"), events);
    }

    private static RecordingIssuer issuer() throws Exception {
        ACMEIssuerConfig config = new ACMEIssuerConfig();
        config.setParameter("url", "http://127.0.0.1");
        RecordingIssuer issuer = new RecordingIssuer();
        issuer.setConfig(config);
        issuer.init();
        return issuer;
    }

    /** Replace CA network I/O while inheriting the production public issuance methods. */
    private static final class RecordingIssuer extends PKIIssuer {
        final List<String> events = new ArrayList<>();
        RequestStatus status = RequestStatus.PENDING;

        @Override
        protected CACertClient createCertClient(PKIClient connection) throws Exception {
            events.add("login");
            return new CACertClient(connection, "ca") {
                @Override
                public CertEnrollmentRequest getEnrollmentTemplate(String profile) {
                    events.add("template");
                    return new CertEnrollmentRequest();
                }

                @Override
                public CertRequestInfos enrollRequest(
                        CertEnrollmentRequest request, AuthorityID authority, X500Name dn) {
                    events.add("enroll");
                    CertRequestInfos result = new CertRequestInfos();
                    result.addEntry(response());
                    return result;
                }

                @Override
                public CertReviewResponse reviewRequest(RequestId id) {
                    events.add("review");
                    return new CertReviewResponse();
                }

                @Override
                public void approveRequest(RequestId id, CertReviewResponse review) {
                    events.add("approve");
                    status = RequestStatus.COMPLETE;
                }

                @Override
                public CertRequestInfo getRequest(RequestId id) {
                    events.add("get");
                    return response();
                }
            };
        }

        private CertRequestInfo response() {
            CertRequestInfo result = new CertRequestInfo();
            result.setRequestID(new RequestId(1));
            result.setRequestStatus(status);
            result.setCertId(new CertId(1));
            return result;
        }
    }
}
