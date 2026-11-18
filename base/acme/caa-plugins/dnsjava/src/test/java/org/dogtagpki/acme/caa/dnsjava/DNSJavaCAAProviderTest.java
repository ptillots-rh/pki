// Copyright Red Hat, Inc.
// SPDX-License-Identifier: GPL-2.0-or-later

package org.dogtagpki.acme.caa.dnsjava;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.lang.reflect.Field;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketException;
import java.time.Duration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Function;
import java.util.function.UnaryOperator;

import org.dogtagpki.acme.caa.CAADNSClient;
import org.dogtagpki.acme.caa.CAADNSClientProvider;
import org.dogtagpki.acme.caa.CAAPolicy;
import org.dogtagpki.acme.caa.DNSDomainName;
import org.dogtagpki.acme.caa.DNSLookupException;
import org.dogtagpki.acme.caa.TestCAALookupBudget;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.xbill.DNS.CAARecord;
import org.xbill.DNS.CNAMERecord;
import org.xbill.DNS.DNAMERecord;
import org.xbill.DNS.DClass;
import org.xbill.DNS.ExtendedErrorCodeOption;
import org.xbill.DNS.Flags;
import org.xbill.DNS.Message;
import org.xbill.DNS.NSRecord;
import org.xbill.DNS.Name;
import org.xbill.DNS.OPTRecord;
import org.xbill.DNS.Rcode;
import org.xbill.DNS.Record;
import org.xbill.DNS.SOARecord;
import org.xbill.DNS.Section;
import org.xbill.DNS.Type;

/**
 * Tests the dnsjava CAA adapter against a loopback TCP DNS fixture. The fixture
 * returns controlled packets; dnsjava performs alias following, message
 * normalization and response correlation. The adapter adds the shared query
 * budget, trusted-resolver trust capture, incomplete-answer rejection and
 * status mapping.
 *
 * The fixture models a trusted resolver; it does not validate DNSSEC signatures.
 * CAADNSSECIntegrationTest exercises actual validation through BIND and Unbound.
 */
@Timeout(10)
public class DNSJavaCAAProviderTest {

    private static final DNSDomainName NAME = new DNSDomainName("www.customer.test.");

    @Test
    void preservesConfigurationCauseWithoutExposingSettingsInFailureMessage() {
        CAADNSClientProvider.Config config = new CAADNSClientProvider.Config(
                Map.of("server", "127.0.0.1", "port", "private value"));
        DNSLookupException error = assertThrows(DNSLookupException.class,
                () -> new DNSJavaCAAProvider().open(config));

        assertEquals(DNSLookupException.Reason.CONFIGURATION, error.failure().reason());
        assertTrue(error.getCause() instanceof NumberFormatException);
        assertFalse(error.getMessage().contains("private value"));
    }

    @Test
    void rejectsUnsupportedSettingsAndInvalidEndpoints() {
        DNSJavaCAAProvider provider = new DNSJavaCAAProvider();
        for (Map<String, String> settings : List.of(
                Map.of("server", "127.0.0.1", "validationMode", "DELEGATED_ENFORCING"),
                Map.of("server", "resolver.example", "port", "53"),
                Map.of("server", "127.0.0.1.", "port", "53"),
                Map.of("server", "1.2.3.4.5", "port", "53"),
                Map.of("server", "192.0.2.1", "port", "53"),
                Map.of("server", "127.0.0.1", "port", "0"),
                Map.of("server", "127.0.0.1", "port", "65536"),
                Map.of("server", "127.0.0.1", "maxPendingQueries", "0"),
                Map.of("server", "127.0.0.1", "maxPendingQueries", "1025"))) {
            DNSLookupException error = assertThrows(DNSLookupException.class,
                    () -> provider.open(new CAADNSClientProvider.Config(settings)));
            assertEquals(DNSLookupException.Reason.CONFIGURATION, error.failure().reason(), settings.toString());
        }

        assertThrows(DNSLookupException.class,
                () -> provider.open(new CAADNSClientProvider.Config(Map.of("port", "53"))));
    }

    @Test
    void preservesBinaryCaaAndTrustedResolverEvidence() throws Exception {
        try (Fixture dns = new Fixture(query -> {
            Message response = reply(query, Rcode.NOERROR, caa(NAME.asciiAbsoluteName(), new byte[] { 0, (byte) 255 }));
            response.getHeader().setFlag(Flags.AD);
            return response;
        }); CAADNSClient client = open(dns)) {
            CAADNSClient.LookupResult answer = client.resolveCaa(NAME, budget());

            assertEquals(CAADNSClient.LookupKind.RRSET, answer.kind());
            assertEquals(NAME, answer.records().get(0).owner());
            assertEquals(60, answer.records().get(0).ttlSeconds());
            assertArrayEquals(new byte[] { 0, (byte) 255 }, answer.records().get(0).value());
            assertTrue(answer.observations().get(0).authenticatedData());
            assertEquals(CAADNSClient.ValidationStatus.SECURE, answer.assurance());
        }
    }

    /** Unrelated CAA records must never be merged into the candidate's RRset. */
    @Test
    void rejectsMixedOwnerCaaAnswersInEitherOrder() throws Exception {
        for (boolean unrelatedFirst : List.of(false, true)) {
            try (Fixture dns = new Fixture(query -> {
                CAARecord relevant = caa(NAME.asciiAbsoluteName(), new byte[] { ';' });
                CAARecord unrelated = caa("unrelated.test.", "issuer.test".getBytes());
                return unrelatedFirst
                        ? reply(query, Rcode.NOERROR, unrelated, relevant)
                        : reply(query, Rcode.NOERROR, relevant, unrelated);
            }); CAADNSClient client = open(dns)) {
                assertReason(DNSLookupException.Reason.MALFORMED_RESPONSE,
                        () -> client.resolveCaa(NAME, budget()));
            }
        }
    }

    /** A CAA answer for another owner is not the candidate's Relevant RRset. */
    @Test
    void rejectsUnrelatedCaaOwnerEvenWhenAlone() throws Exception {
        try (Fixture dns = new Fixture(query -> reply(query, Rcode.NOERROR,
                caa("unrelated.test.", "issuer.test".getBytes())));
                CAADNSClient client = open(dns)) {
            assertReason(DNSLookupException.Reason.MALFORMED_RESPONSE,
                    () -> client.resolveCaa(NAME, budget()));
        }
    }

    /** RFC 6672: a DNAME at the queried owner does not redirect that owner. */
    @Test
    void ignoresDnameAtQueriedOwner() throws Exception {
        try (Fixture dns = new Fixture(query -> {
            Message response = reply(query, Rcode.NOERROR,
                    caa(NAME.asciiAbsoluteName(), "issuer.test".getBytes()));
            response.addRecord(new DNAMERecord(name(NAME.asciiAbsoluteName()), DClass.IN, 45,
                    name("target.test.")), Section.ANSWER);
            return response;
        }); CAADNSClient client = open(dns)) {
            CAADNSClient.LookupResult answer = client.resolveCaa(NAME, budget());

            assertEquals(CAADNSClient.LookupKind.RRSET, answer.kind());
            assertEquals(NAME, answer.records().get(0).owner());
        }
    }

    @Test
    void followsCnameToTerminalRrset() throws Exception {
        DNSDomainName target = new DNSDomainName("edge.provider.test.");
        try (Fixture dns = new Fixture(query -> {
            String name = query.getQuestion().getName().toString();
            if (name.equals(NAME.asciiAbsoluteName())) {
                return reply(query, Rcode.NOERROR, cname(NAME.asciiAbsoluteName(), target.asciiAbsoluteName()));
            }
            if (name.equals(target.asciiAbsoluteName())) {
                return reply(query, Rcode.NOERROR, caa(target.asciiAbsoluteName(), "issuer.test".getBytes()));
            }
            return reply(query, Rcode.NXDOMAIN);
        }); CAADNSClient client = open(dns)) {
            CAADNSClient.LookupResult answer = client.resolveCaa(NAME, budget());

            assertEquals(CAADNSClient.LookupKind.RRSET, answer.kind());
            assertEquals(NAME, answer.candidate());
            assertEquals(target, answer.records().get(0).owner());
            assertEquals(List.of(NAME.asciiAbsoluteName(), target.asciiAbsoluteName()), dns.names());
        }
    }

    @Test
    void followsDnameToTerminalRrset() throws Exception {
        try (Fixture dns = new Fixture(query -> {
            String name = query.getQuestion().getName().toString();
            if (name.equals(NAME.asciiAbsoluteName())) {
                Message response = reply(query, Rcode.NOERROR);
                response.addRecord(new org.xbill.DNS.DNAMERecord(name("customer.test."), DClass.IN, 45,
                        name("provider.test.")), Section.ANSWER);
                return response;
            }
            if (name.equals("www.provider.test.")) {
                return reply(query, Rcode.NOERROR, caa("www.provider.test.", "issuer.test".getBytes()));
            }
            return reply(query, Rcode.NXDOMAIN);
        }); CAADNSClient client = open(dns)) {
            CAADNSClient.LookupResult answer = client.resolveCaa(NAME, budget());

            assertEquals(CAADNSClient.LookupKind.RRSET, answer.kind());
            assertEquals(new DNSDomainName("www.provider.test."), answer.records().get(0).owner());
            assertEquals(List.of(NAME.asciiAbsoluteName(), "www.provider.test."), dns.names());
        }
    }

    @Test
    void doesNotRequeryWhenAliasAndTerminalCaaShareResponse() throws Exception {
        DNSDomainName target = new DNSDomainName("edge.provider.test.");
        try (Fixture dns = new Fixture(query -> reply(query, Rcode.NOERROR,
                cname(NAME.asciiAbsoluteName(), target.asciiAbsoluteName()),
                caa(target.asciiAbsoluteName(), "issuer.test".getBytes())));
                CAADNSClient client = open(dns)) {
            CAADNSClient.LookupResult answer = client.resolveCaa(NAME, budget());

            assertEquals(CAADNSClient.LookupKind.RRSET, answer.kind());
            assertEquals(target, answer.records().get(0).owner());
            assertEquals(List.of(NAME.asciiAbsoluteName()), dns.names());
        }
    }

    @Test
    void followsTwoCnameHopsAcrossResponses() throws Exception {
        DNSDomainName middle = new DNSDomainName("middle.provider.test.");
        DNSDomainName target = new DNSDomainName("edge.provider.test.");
        try (Fixture dns = new Fixture(query -> {
            String name = query.getQuestion().getName().toString();
            if (name.equals(NAME.asciiAbsoluteName())) {
                return reply(query, Rcode.NOERROR,
                        cname(NAME.asciiAbsoluteName(), middle.asciiAbsoluteName()));
            }
            if (name.equals(middle.asciiAbsoluteName())) {
                return reply(query, Rcode.NOERROR,
                        cname(middle.asciiAbsoluteName(), target.asciiAbsoluteName()));
            }
            return reply(query, Rcode.NOERROR, caa(target.asciiAbsoluteName(), "issuer.test".getBytes()));
        }); CAADNSClient client = open(dns)) {
            CAADNSClient.LookupResult answer = client.resolveCaa(NAME, budget());

            assertEquals(CAADNSClient.LookupKind.RRSET, answer.kind());
            assertEquals(target, answer.records().get(0).owner());
            assertEquals(List.of(NAME.asciiAbsoluteName(), middle.asciiAbsoluteName(),
                    target.asciiAbsoluteName()), dns.names());
        }
    }

    @Test
    void rejectsAliasLoopAsBoundedFailure() throws Exception {
        try (Fixture dns = new Fixture(query -> {
            String name = query.getQuestion().getName().toString();
            return reply(query, Rcode.NOERROR,
                    name.equals(NAME.asciiAbsoluteName())
                            ? cname(NAME.asciiAbsoluteName(), "loop.test.")
                            : cname("loop.test.", NAME.asciiAbsoluteName()));
        }); CAADNSClient client = open(dns)) {
            assertReason(DNSLookupException.Reason.LIMIT_EXCEEDED,
                    () -> client.resolveCaa(NAME, aliasBudget()));
        }
    }

    @Test
    void rejectsRedirectOverflow() throws Exception {
        AtomicInteger hop = new AtomicInteger();
        try (Fixture dns = new Fixture(query -> reply(query, Rcode.NOERROR,
                cname(query.getQuestion().getName().toString(),
                        "hop" + hop.incrementAndGet() + ".test.")));
                CAADNSClient client = open(dns)) {
            assertReason(DNSLookupException.Reason.LIMIT_EXCEEDED,
                    () -> client.resolveCaa(NAME, aliasBudget()));
        }
    }

    @Test
    void mapsNodataAndNxdomainToAbsent() throws Exception {
        try (Fixture dns = new Fixture(query -> {
            Message response = reply(query, Rcode.NOERROR);
            response.addRecord(soa("test."), Section.AUTHORITY);
            return response;
        }); CAADNSClient client = open(dns)) {
            CAADNSClient.LookupResult result = client.resolveCaa(NAME, budget());
            assertEquals(CAADNSClient.LookupKind.ABSENT, result.kind());
            assertTrue(result.records().isEmpty());
            assertEquals(1, result.observations().size());
        }

        try (Fixture dns = new Fixture(query -> {
            Message response = reply(query, Rcode.NXDOMAIN);
            response.addRecord(soa("test."), Section.AUTHORITY);
            return response;
        }); CAADNSClient client = open(dns)) {
            CAADNSClient.LookupResult result = client.resolveCaa(NAME, budget());
            assertEquals(CAADNSClient.LookupKind.ABSENT, result.kind());
            assertEquals(Rcode.NXDOMAIN, result.observations().get(0).rcode());
        }
    }

    @Test
    void rejectsReferralInsteadOfAbsence() throws Exception {
        try (Fixture dns = new Fixture(query -> {
            Message response = reply(query, Rcode.NOERROR);
            response.addRecord(new NSRecord(name("test."), DClass.IN, 30, name("ns.test.")), Section.AUTHORITY);
            return response;
        }); CAADNSClient client = open(dns)) {
            assertReason(DNSLookupException.Reason.INCOMPLETE_ANSWER, () -> client.resolveCaa(NAME, budget()));
        }
    }

    @Test
    void rejectsUnrelatedSoaAsNegativeEvidence() throws Exception {
        try (Fixture dns = new Fixture(query -> {
            Message response = reply(query, Rcode.NOERROR);
            response.addRecord(new NSRecord(name("test."), DClass.IN, 30, name("ns.test.")), Section.AUTHORITY);
            response.addRecord(soa("other.test."), Section.AUTHORITY);
            return response;
        }); CAADNSClient client = open(dns)) {
            assertReason(DNSLookupException.Reason.MALFORMED_RESPONSE,
                    () -> client.resolveCaa(NAME, budget()));
        }
    }

    @Test
    void rejectsNonrecursiveTruncatedAndCdResponses() throws Exception {
        for (String scenario : List.of("no-ra", "tc", "cd")) {
            try (Fixture dns = new Fixture(query -> {
                Message response = reply(query, Rcode.NOERROR, caa(NAME.asciiAbsoluteName(), "issuer.test".getBytes()));
                switch (scenario) {
                    case "no-ra" -> response.getHeader().unsetFlag(Flags.RA);
                    case "tc" -> response.getHeader().setFlag(Flags.TC);
                    case "cd" -> response.getHeader().setFlag(Flags.CD);
                    default -> throw new IllegalStateException();
                }
                return response;
            }); CAADNSClient client = open(dns)) {
                assertReason(DNSLookupException.Reason.INCOMPLETE_ANSWER,
                        () -> client.resolveCaa(NAME, budget()));
            }
        }
    }

    @Test
    void mapsServfailAndDnssecEdeToFailure() throws Exception {
        for (int code : List.of(5, 6, 7, 8, 9, 10, 11, 12, 22)) {
            try (Fixture dns = new Fixture(query -> {
                Message response = reply(query, Rcode.SERVFAIL);
                response.addRecord(new OPTRecord(1232, 0, 0, 0,
                        new ExtendedErrorCodeOption(code, "fixture diagnostic")), Section.ADDITIONAL);
                return response;
            }); CAADNSClient client = open(dns)) {
                DNSLookupException error = assertThrows(DNSLookupException.class,
                        () -> client.resolveCaa(NAME, budget()));
                assertEquals(code == 22 ? DNSLookupException.Reason.RCODE_FAILURE
                        : DNSLookupException.Reason.VALIDATION_FAILURE, error.failure().reason());
                assertEquals(code, error.failure().partialObservations().get(0).diagnostic().orElseThrow().code());
            }
        }

        try (Fixture dns = new Fixture(query -> reply(query, Rcode.SERVFAIL)); CAADNSClient client = open(dns)) {
            assertReason(DNSLookupException.Reason.RCODE_FAILURE, () -> client.resolveCaa(NAME, budget()));
        }
    }

    @Test
    void recordsAdAndNonAdEvidenceAcrossAliasQueries() throws Exception {
        DNSDomainName target = new DNSDomainName("edge.provider.test.");
        try (Fixture dns = new Fixture(query -> {
            String name = query.getQuestion().getName().toString();
            if (name.equals(NAME.asciiAbsoluteName())) {
                Message response = reply(query, Rcode.NOERROR,
                        cname(NAME.asciiAbsoluteName(), target.asciiAbsoluteName()));
                response.getHeader().setFlag(Flags.AD);
                return response;
            }
            return reply(query, Rcode.NOERROR, caa(target.asciiAbsoluteName(), "issuer.test".getBytes()));
        }); CAADNSClient client = open(dns)) {
            CAADNSClient.LookupResult answer = client.resolveCaa(NAME, budget());

            assertEquals(CAADNSClient.LookupKind.RRSET, answer.kind());
            assertEquals(2, answer.observations().size());
            assertTrue(answer.observations().get(0).authenticatedData());
            assertFalse(answer.observations().get(1).authenticatedData());
            assertEquals(CAADNSClient.ValidationStatus.UNCLASSIFIED, answer.assurance());
        }
    }

    @Test
    void rejectsOversizedRecordSections() throws Exception {
        try (Fixture dns = new Fixture(query -> {
            Message response = reply(query, Rcode.NOERROR);
            addCaaRecords(response, Section.ANSWER, 1025);
            return response;
        }); CAADNSClient client = open(dns)) {
            assertReason(DNSLookupException.Reason.LIMIT_EXCEEDED, () -> client.resolveCaa(NAME, budget()));
        }
    }

    @Test
    void rejectsMismatchedQuestions() throws Exception {
        try (Fixture dns = new Fixture(query -> {
            Message response = new Message(query.getHeader().getID());
            response.getHeader().setFlag(Flags.QR);
            response.getHeader().setFlag(Flags.RA);
            response.addRecord(Record.newRecord(name("other.test."), Type.CAA, DClass.IN), Section.QUESTION);
            response.addRecord(caa("other.test.", "issuer.test".getBytes()), Section.ANSWER);
            return response;
        }); CAADNSClient client = open(dns)) {
            assertReason(DNSLookupException.Reason.MALFORMED_RESPONSE, () -> client.resolveCaa(NAME, budget()));
        }
    }

    @Test
    void sharesQueryBudgetAcrossAliasQueries() throws Exception {
        DNSDomainName target = new DNSDomainName("edge.provider.test.");
        try (Fixture dns = new Fixture(query -> {
            String name = query.getQuestion().getName().toString();
            if (name.equals(NAME.asciiAbsoluteName())) {
                return reply(query, Rcode.NOERROR, cname(NAME.asciiAbsoluteName(), target.asciiAbsoluteName()));
            }
            return reply(query, Rcode.NOERROR, caa(target.asciiAbsoluteName(), "issuer.test".getBytes()));
        }); CAADNSClient client = open(dns)) {
            TestCAALookupBudget limited = new TestCAALookupBudget(
                    new CAAPolicy.Limits(Duration.ofSeconds(2), Duration.ofSeconds(1), 1, 1));
            DNSLookupException error = assertThrows(DNSLookupException.class,
                    () -> client.resolveCaa(NAME, limited));

            assertEquals(DNSLookupException.Reason.LIMIT_EXCEEDED, error.failure().reason());
            assertEquals(1, error.failure().partialObservations().size());
            assertEquals(NAME, error.failure().partialObservations().get(0).question());
        }
    }

    @Test
    @Timeout(15)
    void capacityOneAllowsCnameAlias() throws Exception {
        DNSDomainName target = new DNSDomainName("edge.provider.test.");
        try (Fixture dns = new Fixture(query -> {
            String name = query.getQuestion().getName().toString();
            if (name.equals(NAME.asciiAbsoluteName())) {
                return reply(query, Rcode.NOERROR,
                        cname(NAME.asciiAbsoluteName(), target.asciiAbsoluteName()));
            }
            return reply(query, Rcode.NOERROR, caa(target.asciiAbsoluteName(), "issuer.test".getBytes()));
        }); CAADNSClient client = openCapacityOne(dns)) {
            CAADNSClient.LookupResult answer = client.resolveCaa(NAME, capacityBudget());

            assertEquals(CAADNSClient.LookupKind.RRSET, answer.kind());
            assertEquals(target, answer.records().get(0).owner());
        }
    }

    @Test
    @Timeout(15)
    void capacityOneAllowsDnameAlias() throws Exception {
        try (Fixture dns = new Fixture(query -> {
            String name = query.getQuestion().getName().toString();
            if (name.equals(NAME.asciiAbsoluteName())) {
                Message response = reply(query, Rcode.NOERROR);
                response.addRecord(new DNAMERecord(name("customer.test."), DClass.IN, 45,
                        name("provider.test.")), Section.ANSWER);
                return response;
            }
            return reply(query, Rcode.NOERROR, caa(name, "issuer.test".getBytes()));
        }); CAADNSClient client = openCapacityOne(dns)) {
            CAADNSClient.LookupResult answer = client.resolveCaa(NAME, capacityBudget());

            assertEquals(CAADNSClient.LookupKind.RRSET, answer.kind());
            assertEquals(new DNSDomainName("www.provider.test."), answer.records().get(0).owner());
        }
    }

    @Test
    @Timeout(15)
    void configuredTransportCapacityRejectsThenRecovers() throws Exception {
        CountDownLatch entered = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        try (Fixture dns = new Fixture(query -> {
            entered.countDown();
            try {
                assertTrue(release.await(5, TimeUnit.SECONDS));
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new RuntimeException(e);
            }
            return reply(query, Rcode.NOERROR,
                    caa(NAME.asciiAbsoluteName(), "issuer.test".getBytes()));
        })) {
            Map<String, String> settings = new HashMap<>(dns.config().settings());
            settings.put("maxPendingQueries", "1");
            try (CAADNSClient client = new DNSJavaCAAProvider().open(
                    new CAADNSClientProvider.Config(settings))) {
                ExecutorService worker = Executors.newSingleThreadExecutor();
                try {
                    Future<CAADNSClient.LookupResult> first =
                            worker.submit(() -> client.resolveCaa(NAME, capacityBudget()));
                    assertTrue(entered.await(3, TimeUnit.SECONDS));
                    assertReason(DNSLookupException.Reason.LIMIT_EXCEEDED,
                            () -> client.resolveCaa(NAME, capacityBudget()));

                    release.countDown();
                    assertEquals(CAADNSClient.LookupKind.RRSET, first.get(3, TimeUnit.SECONDS).kind());
                    assertEquals(CAADNSClient.LookupKind.RRSET, client.resolveCaa(NAME, capacityBudget()).kind());
                } finally {
                    release.countDown();
                    worker.shutdownNow();
                    assertTrue(worker.awaitTermination(3, TimeUnit.SECONDS));
                }
            }
        }
    }

    @Test
    void timesOutOnSilentResolver() throws Exception {
        try (Fixture dns = new Fixture(query -> null); CAADNSClient client = open(dns)) {
            TestCAALookupBudget limited = new TestCAALookupBudget(
                    new CAAPolicy.Limits(Duration.ofMillis(300), Duration.ofMillis(150), 2, 1));
            assertReason(DNSLookupException.Reason.TIMEOUT, () -> client.resolveCaa(NAME, limited));
        }
    }

    @Test
    void closeCancelsActiveQuery() throws Exception {
        CountDownLatch received = new CountDownLatch(1);
        try (Fixture dns = new Fixture(query -> {
            received.countDown();
            return null;
        })) {
            CAADNSClient client = open(dns);
            ExecutorService worker = Executors.newSingleThreadExecutor();
            try {
                Future<DNSLookupException> result = worker.submit(() -> {
                    CAADNSClient.LookupResult ignored = client.resolveCaa(NAME, budget());
                    return null;
                });
                assertTrue(received.await(3, TimeUnit.SECONDS));
                client.close();

                Exception error = assertThrows(Exception.class, () -> result.get(3, TimeUnit.SECONDS));
                assertTrue(error.getCause() instanceof DNSLookupException);
                assertEquals(DNSLookupException.Reason.CANCELLED,
                        ((DNSLookupException) error.getCause()).failure().reason());
            } finally {
                worker.shutdownNow();
            }
        }
    }

    @Test
    void concurrentCallsIsolateResults() throws Exception {
        ExecutorService workers = Executors.newFixedThreadPool(4);
        try (Fixture dns = new Fixture(query -> reply(query, Rcode.NOERROR,
                caa(query.getQuestion().getName().toString(), "issuer.test".getBytes())));
                CAADNSClient client = open(dns)) {
            List<Future<CAADNSClient.LookupResult>> pending = new java.util.ArrayList<>();
            for (int i = 0; i < 4; i++) {
                DNSDomainName candidate = new DNSDomainName("n" + i + ".customer.test.");
                pending.add(workers.submit(() -> client.resolveCaa(candidate, budget())));
            }

            for (int i = 0; i < pending.size(); i++) {
                DNSDomainName expected = new DNSDomainName("n" + i + ".customer.test.");
                CAADNSClient.LookupResult result = pending.get(i).get(3, TimeUnit.SECONDS);
                assertEquals(expected, result.candidate());
                assertEquals(expected, result.records().get(0).owner());
                assertEquals(expected, result.observations().get(0).question());
            }
        } finally {
            workers.shutdownNow();
        }
    }

    @Test
    void rejectsUnexpectedRcodesEvenWithCaaRecords() throws Exception {
        for (int rcode : List.of(Rcode.SERVFAIL, Rcode.REFUSED, Rcode.NXDOMAIN)) {
            try (Fixture dns = new Fixture(query -> reply(query, rcode,
                    caa(NAME.asciiAbsoluteName(), "issuer.test".getBytes())));
                    CAADNSClient client = open(dns)) {
                assertThrows(DNSLookupException.class, () -> client.resolveCaa(NAME, budget()),
                        "RCODE " + rcode + " must not return usable CAA");
            }
        }
    }

    @Test
    void rejectsCaaRecordsFromWrongClass() throws Exception {
        try (Fixture dns = new Fixture(query -> {
            CAARecord caa = caa(NAME.asciiAbsoluteName(), "issuer.test".getBytes());
            Record wrongClass = Record.newRecord(caa.getName(), Type.CAA, DClass.CH, 60,
                    caa.rdataToWireCanonical());
            return reply(query, Rcode.NOERROR, wrongClass);
        }); CAADNSClient client = open(dns)) {
            assertReason(DNSLookupException.Reason.MALFORMED_RESPONSE,
                    () -> client.resolveCaa(NAME, budget()));
        }
    }

    @Test
    void rejectsCaaAndCnameAtSameOwner() throws Exception {
        try (Fixture dns = new Fixture(query -> reply(query, Rcode.NOERROR,
                caa(NAME.asciiAbsoluteName(), "issuer.test".getBytes()),
                cname(NAME.asciiAbsoluteName(), "edge.provider.test.")));
                CAADNSClient client = open(dns)) {
            assertReason(DNSLookupException.Reason.MALFORMED_RESPONSE,
                    () -> client.resolveCaa(NAME, budget()));
        }
    }

    @Test
    void rejectsNxrrsetRcode() throws Exception {
        try (Fixture dns = new Fixture(query -> reply(query, Rcode.NXRRSET));
                CAADNSClient client = open(dns)) {
            assertReason(DNSLookupException.Reason.RCODE_FAILURE,
                    () -> client.resolveCaa(NAME, budget()));
        }
    }

    @Test
    void rejectsServfailAliasEvenWhenRequeryWouldSucceed() throws Exception {
        String target = "edge.provider.test.";
        try (Fixture dns = new Fixture(query -> query.getQuestion().getName().toString()
                .equals(NAME.asciiAbsoluteName())
                        ? reply(query, Rcode.SERVFAIL, cname(NAME.asciiAbsoluteName(), target))
                        : reply(query, Rcode.NOERROR, caa(target, "issuer.test".getBytes())));
                CAADNSClient client = open(dns)) {
            assertReason(DNSLookupException.Reason.RCODE_FAILURE,
                    () -> client.resolveCaa(NAME, budget()));
        }
    }

    @Test
    @Timeout(60)
    void cancelledCallersCannotAccumulateTransportWork() throws Exception {
        try (Fixture dns = new Fixture(query -> null); CAADNSClient client = open(dns)) {
            for (int i = 0; i < 8; i++) {
                final int expected = i + 1;
                AtomicReference<Throwable> failure = new AtomicReference<>();
                Thread caller = new Thread(() -> {
                    try {
                        client.resolveCaa(NAME, budget());
                        failure.set(new AssertionError("Interrupted lookup succeeded"));
                    } catch (DNSLookupException e) {
                        if (e.failure().reason() != DNSLookupException.Reason.CANCELLED) {
                            failure.set(e);
                        }
                    } catch (Throwable e) {
                        failure.set(e);
                    }
                });
                caller.start();
                long waitUntil = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(500);
                while (dns.names().size() < expected && System.nanoTime() < waitUntil) {
                    Thread.sleep(1);
                }
                caller.interrupt();
                caller.join(500);
                assertFalse(caller.isAlive());
                assertNull(failure.get());
            }

            Field field = client.getClass().getDeclaredField("pending");
            field.setAccessible(true);
            int pending = ((Set<?>) field.get(client)).size();
            assertTrue(pending <= 16,
                    "Transport work exceeded eight operations after callers returned: " + pending);
        }
    }

    private static CAADNSClient open(Fixture fixture) throws DNSLookupException {
        return new DNSJavaCAAProvider().open(fixture.config());
    }

    private static CAADNSClient openCapacityOne(Fixture fixture) throws DNSLookupException {
        Map<String, String> settings = new HashMap<>(fixture.config().settings());
        settings.put("maxPendingQueries", "1");
        return new DNSJavaCAAProvider().open(new CAADNSClientProvider.Config(settings));
    }

    private static TestCAALookupBudget budget() {
        return new TestCAALookupBudget(
                new CAAPolicy.Limits(Duration.ofSeconds(3), Duration.ofSeconds(1), 10, 2));
    }

    private static TestCAALookupBudget aliasBudget() {
        return new TestCAALookupBudget(
                new CAAPolicy.Limits(Duration.ofSeconds(5), Duration.ofSeconds(1), 64, 2));
    }

    private static TestCAALookupBudget capacityBudget() {
        return new TestCAALookupBudget(
                new CAAPolicy.Limits(Duration.ofSeconds(10), Duration.ofSeconds(10), 10, 2));
    }

    private static void assertReason(DNSLookupException.Reason expected, Action action) {
        DNSLookupException error = assertThrows(DNSLookupException.class, action::run);
        assertEquals(expected, error.failure().reason());
    }

    private interface Action {
        void run() throws Exception;
    }

    private static Name name(String value) {
        return Name.fromConstantString(value);
    }

    private static CAARecord caa(String owner, byte[] value) {
        byte[] rdata = new byte[7 + value.length];
        rdata[1] = 5;
        System.arraycopy(new byte[] { 'i', 's', 's', 'u', 'e' }, 0, rdata, 2, 5);
        System.arraycopy(value, 0, rdata, 7, value.length);
        return (CAARecord) Record.newRecord(name(owner), Type.CAA, DClass.IN, 60, rdata);
    }

    private static void addCaaRecords(Message response, int section, int count) {
        for (int index = 0; index < count; index++) {
            String owner = "r" + section + "-" + index + ".test.";
            response.addRecord(caa(owner, new byte[] { 'x' }), section);
        }
    }

    private static CNAMERecord cname(String source, String target) {
        return new CNAMERecord(name(source), DClass.IN, 30, name(target));
    }

    private static SOARecord soa(String owner) {
        return new SOARecord(name(owner), DClass.IN, 30, name("ns.test."), name("admin.test."),
                1, 60, 60, 60, 15);
    }

    private static Message reply(Message query, int rcode, Record... records) {
        Message response = new Message(query.getHeader().getID());
        response.getHeader().setFlag(Flags.QR);
        response.getHeader().setFlag(Flags.RA);
        response.getHeader().setRcode(rcode);
        response.addRecord(query.getQuestion(), Section.QUESTION);
        for (Record record : records) {
            response.addRecord(record, Section.ANSWER);
        }
        return response;
    }

    private static final class Fixture implements AutoCloseable {
        private final ServerSocket listener;
        private final Future<?> acceptor;
        private final ExecutorService workers = Executors.newCachedThreadPool(response -> {
            Thread thread = new Thread(response, "caa-dnsjava-fixture");
            thread.setDaemon(true);
            return thread;
        });
        private final Set<Socket> sockets = ConcurrentHashMap.newKeySet();
        private final AtomicReference<Throwable> failure = new AtomicReference<>();
        private final List<String> queries = new CopyOnWriteArrayList<>();

        Fixture(Function<Message, Message> handler) throws IOException {
            this(handler, UnaryOperator.identity());
        }

        Fixture(Function<Message, Message> handler, UnaryOperator<byte[]> wireTransform) throws IOException {
            listener = new ServerSocket(0, 16, InetAddress.getLoopbackAddress());
            acceptor = workers.submit(() -> {
                while (!listener.isClosed()) {
                    try {
                        Socket socket = listener.accept();
                        sockets.add(socket);
                        workers.submit(() -> serve(socket, handler, wireTransform));
                    } catch (SocketException e) {
                        if (!listener.isClosed()) {
                            failure.compareAndSet(null, e);
                        }
                    } catch (IOException e) {
                        failure.compareAndSet(null, e);
                    }
                }
            });
        }

        private void serve(Socket socket, Function<Message, Message> handler, UnaryOperator<byte[]> wireTransform) {
            try (socket) {
                DataInputStream input = new DataInputStream(socket.getInputStream());
                DataOutputStream output = new DataOutputStream(socket.getOutputStream());
                while (!listener.isClosed()) {
                    int length = input.readUnsignedShort();
                    byte[] bytes = input.readNBytes(length);
                    Message query = new Message(bytes);
                    queries.add(query.getQuestion().getName().toString());
                    assertEquals(Type.CAA, query.getQuestion().getType());
                    Message response = handler.apply(query);
                    if (response != null) {
                        byte[] wire = wireTransform.apply(response.toWire());
                        output.writeShort(wire.length);
                        output.write(wire);
                        output.flush();
                    }
                }
            } catch (EOFException | SocketException e) {
                // Closing the client or fixture terminates the connection.
            } catch (Throwable e) {
                failure.compareAndSet(null, e);
            } finally {
                sockets.remove(socket);
            }
        }

        List<String> names() {
            return List.copyOf(queries);
        }

        CAADNSClientProvider.Config config() {
            return new CAADNSClientProvider.Config(Map.of(
                    "server", listener.getInetAddress().getHostAddress(),
                    "port", Integer.toString(listener.getLocalPort())));
        }

        @Override
        public void close() throws Exception {
            listener.close();
            try {
                acceptor.get(2, TimeUnit.SECONDS);
            } finally {
                for (Socket socket : sockets) {
                    socket.close();
                }
                workers.shutdownNow();
                assertTrue(workers.awaitTermination(2, TimeUnit.SECONDS));
            }
            if (failure.get() != null) {
                throw new AssertionError("DNS fixture failed", failure.get());
            }
        }
    }
}
