// Copyright Red Hat, Inc.
// SPDX-License-Identifier: GPL-2.0-or-later

package org.dogtagpki.acme.caa.dnsjava;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.SocketTimeoutException;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Executor;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;

import org.dogtagpki.acme.caa.CAADNSClient;
import org.dogtagpki.acme.caa.CAADNSClientProvider;
import org.dogtagpki.acme.caa.DNSDomainName;
import org.dogtagpki.acme.caa.DNSLookupException;
import org.xbill.DNS.Address;
import org.xbill.DNS.DClass;
import org.xbill.DNS.ExtendedErrorCodeOption;
import org.xbill.DNS.ExtendedFlags;
import org.xbill.DNS.Flags;
import org.xbill.DNS.Message;
import org.xbill.DNS.Name;
import org.xbill.DNS.Opcode;
import org.xbill.DNS.Rcode;
import org.xbill.DNS.Record;
import org.xbill.DNS.SimpleResolver;
import org.xbill.DNS.Section;
import org.xbill.DNS.Type;
import org.xbill.DNS.WireParseException;
import org.xbill.DNS.lookup.InvalidZoneDataException;
import org.xbill.DNS.lookup.LookupFailedException;
import org.xbill.DNS.lookup.LookupSession;
import org.xbill.DNS.lookup.NoSuchDomainException;
import org.xbill.DNS.lookup.NoSuchRRSetException;
import org.xbill.DNS.lookup.RedirectLoopException;
import org.xbill.DNS.lookup.RedirectOverflowException;
import org.xbill.DNS.lookup.ServerFailedException;

/**
 * Provides DNS resolution for the shared CAA validator using dnsjava and a
 * trusted DNSSEC-validating resolver. This optional adapter keeps dnsjava types
 * and transport details out of the CAA policy engine and its public interfaces.
 *
 * Responsibilities:
 * - Resolve one CAA candidate through dnsjava's LookupSession, which follows
 *   CNAME and DNAME aliases and bounds redirect chains.
 * - Reject incomplete, nonrecursive, truncated or malformed responses instead
 *   of treating them as absence.
 * - Preserve response observations for audit, diagnostics and the engine's
 *   trust check.
 * - Leave parent discovery, issuer matching, wildcard rules and account/method
 *   binding to DefaultCAAValidator. This adapter does not authorize issuance.
 *
 * Resolver configuration:
 * - server is required and must be a numeric loopback address. Numeric addresses
 *   avoid a bootstrap lookup through the host's system DNS configuration.
 * - port is optional and defaults to 53. maxPendingQueries is optional and
 *   defaults to 8. All queries use TCP to avoid UDP truncation and fallback
 *   handling in this adapter.
 * - Settings are fixed for each returned client. The operator supplies and
 *   configures the resolver separately; opening a client validates endpoint
 *   settings but does not prove that the resolver is enforcing DNSSEC correctly.
 *
 * Resolver trust contract:
 * - CAADNSClient defines the shared trust requirement. This adapter implements
 *   it by requiring a numeric loopback endpoint and relying on the configured
 *   resolver for validation. AD-set replies are SECURE; AD-clear success is
 *   UNCLASSIFIED and does not prove that the domain is unsigned.
 * - Resolver errors remain failures. Extended DNS Error information refines a
 *   failure but does not establish assurance. Loopback TCP does not authenticate
 *   the listening process; the host and resolver configuration remain part of
 *   the trust boundary.
 *
 * Resource ownership and lifecycle:
 * - Each client supports concurrent lookups with separate per-query resolver
 *   settings. All queries consume the caller's shared lookup budget; following
 *   an alias does not reset its allowance or deadline.
 * - dnsjava bounds message size and redirect chains. The adapter caps parsed
 *   records and rejects excess resource use rather than queuing it.
 * - Closing a client cancels waiting callers. Underlying TCP operations remain
 *   bounded by their per-query timeout and by a configurable transport cap.
 *   dnsjava's shared transport stays open for other clients.
 */
public final class DNSJavaCAAProvider implements CAADNSClientProvider {
    private static final Set<String> CONFIGURATION_KEYS = Set.of("server", "port", "maxPendingQueries");
    private static final int MAX_RESPONSE_RECORDS = 1024;
    private static final int MAX_REDIRECTS = 16;
    private static final int MAX_DIAGNOSTIC_LENGTH = 1024;
    private static final int DEFAULT_MAX_PENDING_QUERIES = 8;
    private static final int MAX_MAX_PENDING_QUERIES = 1024;

    /**
     * Creates a concurrently usable client for one trusted resolver endpoint.
     *
     * - Requires server as a numeric loopback address; port defaults to 53 and
     *   maxPendingQueries defaults to 8. Unknown settings, invalid addresses and
     *   invalid numeric settings fail with CONFIGURATION.
     * - Fixes the settings for the returned client's lifetime. The consuming
     *   subsystem owns that client and closes it during shutdown or replacement.
     * - Sends no DNS queries during initialization. A successful open confirms
     *   valid endpoint settings, not resolver availability or correct DNSSEC policy.
     *   The operator must establish and maintain the enforcing-resolver contract.
     */
    @Override
    public CAADNSClient open(Config config) throws DNSLookupException {
        if (!CONFIGURATION_KEYS.containsAll(config.settings().keySet()) || config.settings().get("server") == null) {
            throw failure(DNSLookupException.Reason.CONFIGURATION, "Unknown or missing DNS setting", List.of());
        }

        try {
            String server = config.settings().get("server");
            // Parse only numeric literals so configuration cannot trigger a
            // bootstrap lookup through the machine's system DNS configuration.
            InetAddress address = Address.getByAddress(server);
            int port = Integer.parseInt(config.settings().getOrDefault("port", "53"));
            if (port < 1 || port > 65535) {
                throw new IllegalArgumentException("Invalid port");
            }

            int maxPendingQueries = Integer.parseInt(config.settings().getOrDefault(
                    "maxPendingQueries", Integer.toString(DEFAULT_MAX_PENDING_QUERIES)));
            if (maxPendingQueries < 1 || maxPendingQueries > MAX_MAX_PENDING_QUERIES) {
                throw new IllegalArgumentException("Invalid maxPendingQueries");
            }

            if (!address.isLoopbackAddress()) {
                throw failure(DNSLookupException.Reason.CONFIGURATION,
                        "Delegated DNSSEC requires a loopback resolver address", List.of());
            }

            return new Client(new InetSocketAddress(address, port), maxPendingQueries);
        } catch (IOException | IllegalArgumentException e) {
            throw failure(DNSLookupException.Reason.CONFIGURATION, "Invalid DNS adapter configuration", List.of(), e);
        }
    }

    /**
     * One immutable client configuration, with per-call resolver/deadline state.
     */
    private static final class Client implements CAADNSClient {
        private final InetSocketAddress server;
        private final AtomicBoolean closed = new AtomicBoolean();
        private final Set<CompletableFuture<?>> pending = ConcurrentHashMap.newKeySet();
        // Hold each slot until its TCP operation completes, even if the caller
        // cancels. Otherwise interrupted requests could accumulate network work.
        private final Semaphore transportSlots;

        private Client(InetSocketAddress server, int maxPendingQueries) {
            this.server = server;
            transportSlots = new Semaphore(maxPendingQueries);
        }

        /**
         * Resolves one candidate through aliases; parent search stays in the engine.
         *
         * - candidate is the original absolute DNS name. dnsjava follows CNAME
         *   and DNAME aliases and returns the terminal CAA RRset or absence.
         * - Every query consumes the caller's shared budget and uses the smaller
         *   of the per-query timeout and the attempt's remaining time.
         * - Lookup failures throw DNSLookupException with observations collected
         *   so far when available. Failed or incomplete lookups do not report absence.
         * - On absence, the engine decides whether to query the original candidate's
         *   parent. This method never climbs the terminal alias target's parents.
         */
        @Override
        public LookupResult resolveCaa(DNSDomainName candidate, LookupBudget budget) throws DNSLookupException {
            List<ResponseObservation> evidence = new CopyOnWriteArrayList<>();
            if (closed.get()) {
                throw failure(DNSLookupException.Reason.CANCELLED, "DNS client is closed", evidence);
            }

            Name current;
            try {
                current = Name.fromString(candidate.asciiAbsoluteName());
            } catch (IOException | IllegalArgumentException e) {
                throw failure(DNSLookupException.Reason.MALFORMED_RESPONSE,
                        "Unsupported or malformed DNS name", evidence, e);
            }

            if (current.equals(Name.root)) {
                throw failure(DNSLookupException.Reason.MALFORMED_RESPONSE,
                        "Root CAA lookup is not supported", evidence);
            }

            BudgetedResolver resolver = new BudgetedResolver(server, budget, evidence, pending, closed);
            LookupSession session = LookupSession.builder()
                    .resolver(resolver)
                    .maxRedirects(MAX_REDIRECTS)
                    .clearSearchPath()
                    .build();

            CompletableFuture<org.xbill.DNS.lookup.LookupResult> future;
            try {
                future = session.lookupAsync(current, Type.CAA).toCompletableFuture();
            } catch (RuntimeException e) {
                throw mapFailure(e, evidence);
            }

            pending.add(future);
            try {
                if (closed.get()) {
                    future.cancel(true);
                    throw failure(DNSLookupException.Reason.CANCELLED, "DNS client is closed", evidence);
                }

                Duration remaining = budget.remaining();
                if (remaining.isZero()) {
                    throw failure(DNSLookupException.Reason.TIMEOUT, "CAA lookup deadline exceeded", evidence);
                }

                org.xbill.DNS.lookup.LookupResult result = future.get(remaining.toNanos(), TimeUnit.NANOSECONDS);
                if (closed.get()) {
                    throw failure(DNSLookupException.Reason.CANCELLED, "DNS client is closed", evidence);
                }
                if (budget.remaining().isZero()) {
                    throw failure(DNSLookupException.Reason.TIMEOUT, "CAA lookup deadline exceeded", evidence);
                }

                List<Record> records = result.getRecords();
                if (records.isEmpty()) {
                    return new LookupResult(candidate, LookupKind.ABSENT, List.of(), assurance(evidence), evidence);
                }

                List<org.xbill.DNS.CAARecord> caaRecords = new ArrayList<>();
                for (Record record : records) {
                    if (record instanceof org.xbill.DNS.CAARecord caa) {
                        caaRecords.add(caa);
                    }
                }
                if (caaRecords.isEmpty()) {
                    throw failure(DNSLookupException.Reason.MALFORMED_RESPONSE,
                            "Lookup returned no CAA records", evidence);
                }

                try {
                    List<CAADNSClient.CAARecord> caa = caaRecords.stream()
                            .map(record -> new CAADNSClient.CAARecord(domain(record.getName()), record.getTTL(),
                                    record.getFlags(), record.getTag(), record.getValueAsByteArray()))
                            .toList();
                    return new LookupResult(candidate, LookupKind.RRSET, caa, assurance(evidence), evidence);
                } catch (IllegalArgumentException e) {
                    throw failure(DNSLookupException.Reason.MALFORMED_RESPONSE,
                            "Malformed CAA record", evidence, e);
                }
            } catch (TimeoutException e) {
                future.cancel(true);
                throw failure(DNSLookupException.Reason.TIMEOUT, "DNS query timed out", evidence, e);
            } catch (InterruptedException e) {
                future.cancel(true);
                Thread.currentThread().interrupt();
                throw failure(DNSLookupException.Reason.CANCELLED, "DNS query interrupted", evidence, e);
            } catch (CancellationException e) {
                throw failure(DNSLookupException.Reason.CANCELLED, "DNS query cancelled", evidence, e);
            } catch (ExecutionException e) {
                if (closed.get()) {
                    throw failure(DNSLookupException.Reason.CANCELLED, "DNS client is closed", evidence, e);
                }
                return absenceOrFailure(candidate, evidence, e.getCause());
            } catch (DNSLookupException e) {
                throw e;
            } catch (RuntimeException e) {
                if (closed.get()) {
                    throw failure(DNSLookupException.Reason.CANCELLED, "DNS client is closed", evidence, e);
                }
                throw mapFailure(e, evidence);
            } finally {
                resolver.cancel();
                pending.remove(future);
                if (!future.isDone()) {
                    future.cancel(true);
                }
            }
        }

        private LookupResult absenceOrFailure(DNSDomainName candidate, List<ResponseObservation> evidence,
                Throwable cause) throws DNSLookupException {
            while (cause instanceof CompletionException && cause.getCause() != null) {
                cause = cause.getCause();
            }
            if (cause instanceof NoSuchDomainException || cause instanceof NoSuchRRSetException) {
                if (evidence.isEmpty()) {
                    throw failure(DNSLookupException.Reason.INCOMPLETE_ANSWER,
                            "DNS absence has no response evidence", evidence, cause);
                }
                try {
                    return new LookupResult(candidate, LookupKind.ABSENT, List.of(), assurance(evidence), evidence);
                } catch (IllegalArgumentException e) {
                    throw failure(DNSLookupException.Reason.MALFORMED_RESPONSE,
                            "Malformed DNS absence result", evidence, e);
                }
            }
            throw mapFailure(cause, evidence);
        }

        /**
         * Performs one bounded TCP exchange through dnsjava's resolver.
         *
         * - Charges the shared query allowance before transport starts.
         * - Uses the smaller of the configured per-query timeout and the attempt's
         *   remaining time, so an alias follow-up cannot extend the deadline.
         * - Records each correlated response for audit and trust evaluation.
         * - Rejects incomplete, nonrecursive, truncated, malformed or referral
         *   responses instead of allowing dnsjava to interpret them as absence.
         */
        private final class BudgetedResolver extends SimpleResolver {
            private final LookupBudget budget;
            private final List<ResponseObservation> evidence;
            private final Set<CompletableFuture<?>> pending;
            private final Set<CompletableFuture<?>> lookupPending = ConcurrentHashMap.newKeySet();
            private final AtomicBoolean closed;
            private final AtomicBoolean cancelled = new AtomicBoolean();

            private BudgetedResolver(InetSocketAddress server, LookupBudget budget,
                    List<ResponseObservation> evidence, Set<CompletableFuture<?>> pending,
                    AtomicBoolean closed) {
                super(server);
                this.budget = budget;
                this.evidence = evidence;
                this.pending = pending;
                this.closed = closed;
                setTCP(true);
                setEDNS(0, 0, ExtendedFlags.DO);
            }

            private void cancel() {
                cancelled.set(true);
                for (CompletableFuture<?> future : lookupPending) {
                    future.cancel(true);
                }
            }

            @Override
            public CompletionStage<Message> sendAsync(Message query, Executor executor) {
                if (closed.get() || cancelled.get()) {
                    return failed(DNSLookupException.Reason.CANCELLED, "CAA lookup cancelled");
                }

                try {
                    budget.reserveQuery();
                } catch (DNSLookupException e) {
                    return CompletableFuture.failedFuture(e);
                }

                if (closed.get() || cancelled.get()) {
                    return failed(DNSLookupException.Reason.CANCELLED, "CAA lookup cancelled");
                }

                Duration remaining = budget.remaining();
                Duration queryTimeout = budget.queryTimeout();
                Duration timeout = remaining.compareTo(queryTimeout) < 0 ? remaining : queryTimeout;
                if (timeout.isZero() || timeout.isNegative()) {
                    return failed(DNSLookupException.Reason.TIMEOUT, "CAA lookup deadline exceeded");
                }

                setTimeout(timeout);
                query.getHeader().setFlag(Flags.AD);

                // Admit work when TCP actually starts. Reject overload immediately
                // instead of building a queue behind the shared transport.
                if (!transportSlots.tryAcquire()) {
                    return failed(DNSLookupException.Reason.LIMIT_EXCEEDED, "DNS transport is at capacity");
                }

                CompletableFuture<Message> transport;
                try {
                    transport = super.sendAsync(query, executor).toCompletableFuture();
                } catch (RuntimeException e) {
                    // No transport future was returned to release this reservation.
                    transportSlots.release();
                    return CompletableFuture.failedFuture(e);
                } catch (Error e) {
                    transportSlots.release();
                    throw e;
                }

                // Caller cancellation may leave TCP running. Release its slot
                // and remove it from pending only when the transport actually
                // completes.
                pending.add(transport);
                CompletableFuture<Message> released = transport.whenComplete((response, error) -> {
                    transportSlots.release();
                    pending.remove(transport);
                });

                CompletableFuture<Message> checked = released.thenApply(response -> {
                    if (closed.get() || cancelled.get()) {
                        throw new CompletionException(failure(
                                DNSLookupException.Reason.CANCELLED, "CAA lookup cancelled", evidence));
                    }
                    try {
                        Message accepted = stripInapplicableDname(response, query);
                        evidence.add(observe(accepted));
                        validateResponse(query, accepted);
                        return accepted;
                    } catch (DNSLookupException e) {
                        throw new CompletionException(e);
                    } catch (RuntimeException e) {
                        throw new CompletionException(failure(
                                DNSLookupException.Reason.MALFORMED_RESPONSE,
                                "Malformed DNS response", evidence, e));
                    }
                });
                // dnsjava only scans for transport timeouts once per selector
                // cycle, so enforce the per-query allowance on the caller side
                // as well. The transport slot remains held until the underlying
                // operation actually completes.
                CompletableFuture<Message> timed = checked.orTimeout(timeout.toNanos(), TimeUnit.NANOSECONDS);
                pending.add(timed);
                lookupPending.add(timed);
                if (closed.get() || cancelled.get()) {
                    timed.cancel(true);
                }
                timed.whenComplete((response, error) -> {
                    pending.remove(timed);
                    lookupPending.remove(timed);
                });
                return timed;
            }

            /**
             * A DNAME at the queried name is not applicable to that name. dnsjava
             * follows it because Name.subdomain() includes equality, so remove
             * it before LookupSession normalizes the response.
             */
            private Message stripInapplicableDname(Message response, Message query) {
                Name queried = query.getQuestion().getName();
                List<Record> answers = response.getSection(Section.ANSWER);
                if (answers.stream().noneMatch(record -> record.getType() == Type.DNAME
                        && record.getName().equals(queried))) {
                    return response;
                }

                Message cleaned = response.clone();
                for (Record record : new ArrayList<>(cleaned.getSection(Section.ANSWER))) {
                    if (record.getType() == Type.DNAME && record.getName().equals(queried)) {
                        cleaned.removeRecord(record, Section.ANSWER);
                    }
                }
                return cleaned;
            }

            /**
             * Rejects response shapes that dnsjava would otherwise normalize or
             * treat as a completed lookup. Correlation is already checked by
             * SimpleResolver before this method runs.
             */
            private void validateResponse(Message query, Message response) throws DNSLookupException {
                if (!response.getHeader().getFlag(Flags.QR)
                        || response.getHeader().getOpcode() != Opcode.QUERY
                        || response.getHeader().getCount(Section.QUESTION) != 1) {
                    throw failure(DNSLookupException.Reason.MALFORMED_RESPONSE,
                            "Mismatched DNS response", evidence);
                }

                Record responseQuestion = response.getQuestion();
                Record queryQuestion = query.getQuestion();
                if (!responseQuestion.getName().equals(queryQuestion.getName())
                        || responseQuestion.getType() != queryQuestion.getType()
                        || responseQuestion.getDClass() != queryQuestion.getDClass()) {
                    throw failure(DNSLookupException.Reason.MALFORMED_RESPONSE,
                            "Mismatched DNS question", evidence);
                }

                if (response.getHeader().getFlag(Flags.TC)) {
                    throw failure(DNSLookupException.Reason.INCOMPLETE_ANSWER,
                            "Truncated DNS response", evidence);
                }
                if (!response.getHeader().getFlag(Flags.RA)) {
                    throw failure(DNSLookupException.Reason.INCOMPLETE_ANSWER,
                            "Nonrecursive DNS response", evidence);
                }
                if (response.getHeader().getFlag(Flags.CD)) {
                    throw failure(DNSLookupException.Reason.INCOMPLETE_ANSWER,
                            "DNS response has checking disabled", evidence);
                }

                int count = response.getSection(Section.ANSWER).size()
                        + response.getSection(Section.AUTHORITY).size()
                        + response.getSection(Section.ADDITIONAL).size();
                if (count > MAX_RESPONSE_RECORDS) {
                    throw failure(DNSLookupException.Reason.LIMIT_EXCEEDED,
                            "DNS response record limit exceeded", evidence);
                }

                // LookupSession only interprets error codes when the answer is
                // empty, so reject unexpected RCODEs before it sees the response.
                int rcode = response.getRcode();
                if (rcode != Rcode.NOERROR && rcode != Rcode.NXDOMAIN) {
                    throw rcodeFailure(response);
                }

                try {
                    if (response.normalize(query, true) == null) {
                        throw failure(DNSLookupException.Reason.MALFORMED_RESPONSE,
                                "Unable to normalize DNS response", evidence);
                    }
                } catch (WireParseException e) {
                    throw failure(DNSLookupException.Reason.MALFORMED_RESPONSE,
                            "Unable to normalize DNS response", evidence, e);
                }

                List<Record> answers = response.getSection(Section.ANSWER);
                for (Record record : answers) {
                    if (record.getDClass() != DClass.IN) {
                        throw failure(DNSLookupException.Reason.MALFORMED_RESPONSE,
                                "DNS answer uses a non-IN class", evidence);
                    }
                }
                if (rcode == Rcode.NXDOMAIN
                        && answers.stream().anyMatch(record -> record.getType() == Type.CAA)) {
                    throw failure(DNSLookupException.Reason.MALFORMED_RESPONSE,
                            "NXDOMAIN response contains CAA records", evidence);
                }
                if (answers.stream().anyMatch(record -> record.getType() == Type.CAA
                        && answers.stream().anyMatch(other -> other.getType() == Type.CNAME
                                && other.getName().equals(record.getName())))) {
                    throw failure(DNSLookupException.Reason.MALFORMED_RESPONSE,
                            "DNS response has CAA and CNAME at the same owner", evidence);
                }

                List<Record> authority = response.getSection(Section.AUTHORITY);
                Name questionName = query.getQuestion().getName();
                boolean referral = response.getRcode() == Rcode.NOERROR
                        && answers.isEmpty()
                        && authority.stream().anyMatch(record -> record.getType() == Type.NS
                                && record.getDClass() == DClass.IN)
                        && authority.stream().noneMatch(record -> record.getType() == Type.SOA
                                && record.getDClass() == DClass.IN
                                && questionName.subdomain(record.getName()));
                if (referral) {
                    throw failure(DNSLookupException.Reason.INCOMPLETE_ANSWER,
                            "Unresolved DNS referral", evidence);
                }
            }

            /**
             * Preserve resolver failure classification for explicit RCODE checks.
             * DNSSEC-related extended errors remain validation failures; all other
             * resolver errors remain ordinary RCODE failures.
             */
            private DNSLookupException rcodeFailure(Message response) {
                boolean validationFailure = response.getOPT() != null
                        && response.getOPT().getOptions().stream()
                                .filter(ExtendedErrorCodeOption.class::isInstance)
                                .map(ExtendedErrorCodeOption.class::cast)
                                .anyMatch(error -> error.getErrorCode() >= 5 && error.getErrorCode() <= 12);
                return failure(validationFailure ? DNSLookupException.Reason.VALIDATION_FAILURE
                        : DNSLookupException.Reason.RCODE_FAILURE,
                        "DNS resolver returned an error", evidence);
            }

            private static CompletionStage<Message> failed(DNSLookupException.Reason reason, String message) {
                return CompletableFuture.failedFuture(failure(reason, message, List.of()));
            }
        }

        /**
         * Classifies responses under the trusted enforcing-resolver contract.
         * AD distinguishes SECURE from UNCLASSIFIED; it does not establish the
         * trust relationship. EDE diagnostics do not independently establish
         * security or insecurity.
         */
        private ResponseObservation observe(Message response) {
            boolean authenticatedData = response.getHeader().getFlag(Flags.AD);
            // RFC 4035 Section 4.9.3: AD is a resolver assertion, usable
            // only through our trusted enforcing-resolver contract.
            // AD clear does not prove that the zone is unsigned.
            Optional<ExtendedError> diagnostic = Optional.empty();
            if (response.getOPT() != null) {
                diagnostic = response.getOPT().getOptions().stream()
                        .filter(ExtendedErrorCodeOption.class::isInstance)
                        .map(ExtendedErrorCodeOption.class::cast)
                        .findFirst().map(Client::extendedError);
            }

            return new ResponseObservation(server.toString(), domain(response.getQuestion().getName()),
                    response.getRcode(), authenticatedData, Instant.now(), "TCP", diagnostic);
        }

        private static ValidationStatus assurance(List<ResponseObservation> observations) {
            if (observations.isEmpty()) {
                return ValidationStatus.UNTRUSTED;
            }
            return observations.stream().allMatch(ResponseObservation::authenticatedData)
                    ? ValidationStatus.SECURE : ValidationStatus.UNCLASSIFIED;
        }

        /**
         * Resolver-supplied text is diagnostic only; bound and flatten it before retaining it.
         */
        private static ExtendedError extendedError(ExtendedErrorCodeOption option) {
            Optional<String> text = Optional.ofNullable(option.getText())
                    .map(value -> value.replaceAll("[\\p{Cntrl}\\u2028\\u2029]", " "))
                    .map(value -> value.substring(0, Math.min(MAX_DIAGNOSTIC_LENGTH, value.length())));
            return new ExtendedError(option.getErrorCode(), text);
        }

        /**
         * Marks this client closed and cancels its waiting caller futures.
         * Repeated calls are harmless; subsequent lookups fail with CANCELLED.
         *
         * This does not wait for underlying TCP operations to finish. They remain
         * bounded by their per-query timeout. dnsjava owns the shared transport,
         * which must remain usable by other client instances.
         */
        @Override
        public void close() {
            closed.set(true);
            for (CompletableFuture<?> future : List.copyOf(pending)) {
                future.cancel(true);
            }
        }
    }

    private static DNSLookupException mapFailure(Throwable cause, List<CAADNSClient.ResponseObservation> evidence) {
        while (cause instanceof CompletionException && cause.getCause() != null) {
            cause = cause.getCause();
        }

        if (cause instanceof DNSLookupException failure) {
            List<CAADNSClient.ResponseObservation> existing = failure.failure().partialObservations();
            if (existing.containsAll(evidence)) {
                return failure;
            }

            List<CAADNSClient.ResponseObservation> merged = new ArrayList<>(existing);
            for (CAADNSClient.ResponseObservation observation : evidence) {
                if (!merged.contains(observation)) {
                    merged.add(observation);
                }
            }
            DNSLookupException result = new DNSLookupException(new DNSLookupException.Failure(
                    failure.failure().reason(), failure.failure().message(), merged));
            if (failure.getCause() != null) {
                result.initCause(failure.getCause());
            }
            return result;
        }

        if (cause instanceof RedirectOverflowException) {
            return failure(DNSLookupException.Reason.LIMIT_EXCEEDED, "DNS redirect limit exceeded", evidence, cause);
        }
        if (cause instanceof RedirectLoopException) {
            return failure(DNSLookupException.Reason.ALIAS_LOOP, "DNS alias loop", evidence, cause);
        }
        if (cause instanceof ServerFailedException serverFailure) {
            ExtendedErrorCodeOption error = serverFailure.getExtendedRcode();
            boolean validationFailure = error != null && error.getErrorCode() >= 5 && error.getErrorCode() <= 12;
            return failure(validationFailure ? DNSLookupException.Reason.VALIDATION_FAILURE
                    : DNSLookupException.Reason.RCODE_FAILURE, "DNS resolver returned an error", evidence, cause);
        }
        if (cause instanceof WireParseException || cause instanceof InvalidZoneDataException
                || cause instanceof IllegalArgumentException) {
            return failure(DNSLookupException.Reason.MALFORMED_RESPONSE, "Malformed DNS response", evidence, cause);
        }
        if (cause instanceof TimeoutException || cause instanceof SocketTimeoutException) {
            return failure(DNSLookupException.Reason.TIMEOUT, "DNS query timed out", evidence, cause);
        }
        if (cause instanceof LookupFailedException) {
            return failure(DNSLookupException.Reason.RCODE_FAILURE, "DNS lookup failed", evidence, cause);
        }
        if (cause instanceof IOException) {
            return failure(DNSLookupException.Reason.UNREACHABLE, "DNS exchange failed", evidence, cause);
        }
        return failure(DNSLookupException.Reason.UNREACHABLE, "DNS exchange failed", evidence, cause);
    }

    private static DNSDomainName domain(Name name) {
        return new DNSDomainName(name.toString());
    }

    private static DNSLookupException failure(DNSLookupException.Reason reason, String message,
            List<CAADNSClient.ResponseObservation> evidence) {
        return new DNSLookupException(new DNSLookupException.Failure(reason, message, evidence));
    }

    /**
     * Preserve the underlying cause without copying it into the public failure message.
     */
    private static DNSLookupException failure(DNSLookupException.Reason reason, String message,
            List<CAADNSClient.ResponseObservation> evidence, Throwable cause) {
        DNSLookupException exception = failure(reason, message, evidence);
        exception.initCause(cause);
        return exception;
    }

}
