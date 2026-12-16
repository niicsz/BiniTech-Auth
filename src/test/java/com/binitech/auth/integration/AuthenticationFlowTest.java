package com.binitech.auth.integration;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import com.binitech.auth.adapters.outbound.security.*;
import com.binitech.auth.application.ports.outbound.*;
import com.binitech.auth.application.usecases.LoginUseCase;
import com.binitech.auth.domain.*;
import com.binitech.auth.domain.exception.InvalidCredentialsException;
import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.Callable;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class AuthenticationFlowTest {
  private final IdentityRepositoryPort identities = mock(IdentityRepositoryPort.class);
  private final RefreshSessionRepositoryPort sessions = mock(RefreshSessionRepositoryPort.class);
  private final JwtAccessTokenAdapter tokens =
      new JwtAccessTokenAdapter("test-secret-key-with-at-least-32-bytes", 60000, Clock.systemUTC());
  private final PasswordHashPort passwords = new Argon2PasswordAdapter("test-pepper");
  private final SessionRevocationPort revocations = mock(SessionRevocationPort.class);
  private final ConcurrentHashMap<String, RefreshSession> refreshSessions =
      new ConcurrentHashMap<>();
  private LoginUseCase login;
  private Identity user;

  @BeforeEach
  void setUp() {
    login =
        new LoginUseCase(
            identities,
            sessions,
            tokens,
            passwords,
            86400000,
            revocations,
            mock(TwoFactorRepositoryPort.class),
            mock(TwoFactorChallengeRepositoryPort.class),
            mock(TotpPort.class),
            mock(RecoveryCodePort.class),
            Clock.systemUTC());
    user =
        new Identity(
            "user1", "admin", passwords.encode("password"), "TENANT_ADMIN", "tenant1", true);
    when(identities.findCandidates("admin", null)).thenReturn(List.of(user));
    when(identities.findById("user1")).thenReturn(Optional.of(user));
    doAnswer(
            invocation -> {
              RefreshSession session = invocation.getArgument(0);
              refreshSessions.put(session.token(), session);
              return null;
            })
        .when(sessions)
        .save(any());
    when(sessions.consume(anyString()))
        .thenAnswer(
            invocation -> Optional.ofNullable(refreshSessions.remove(invocation.getArgument(0))));
  }

  private AuthResult authenticate(String username, String password, String tenantId) {
    return (AuthResult) login.login(username, password, tenantId);
  }

  @Test
  void loginAndSession_returnCompatibleClaimsWithoutPassword() {
    var result = authenticate("admin", "password", null);
    var claims =
        io.jsonwebtoken.Jwts.parser()
            .verifyWith(
                io.jsonwebtoken.security.Keys.hmacShaKeyFor(
                    "test-secret-key-with-at-least-32-bytes"
                        .getBytes(java.nio.charset.StandardCharsets.UTF_8)))
            .build()
            .parseSignedClaims(result.accessToken())
            .getPayload();
    assertEquals("user1", claims.getSubject());
    assertEquals("TENANT_ADMIN", claims.get("role"));
    assertEquals("tenant1", result.tenantId());
    assertFalse(claims.containsKey("password"));
    assertEquals("user1", login.session(result.accessToken()).userId());
  }

  @Test
  void loginOnAnotherDevice_endsThePreviousSession() {
    var version = new java.util.concurrent.atomic.AtomicLong();
    when(revocations.sessionVersion(user.id())).thenAnswer(invocation -> version.get());
    when(revocations.rotate(user.id())).thenAnswer(invocation -> version.incrementAndGet());
    doAnswer(
            invocation -> {
              refreshSessions.clear();
              return null;
            })
        .when(sessions)
        .deleteForUser(user.id(), user.tenantId());

    var first = authenticate("admin", "password", null);
    var second = authenticate("admin", "password", null);

    String oldAccess = first.accessToken();
    String oldRefresh = first.refreshToken();
    assertNotEquals(oldAccess, second.accessToken());
    assertThrows(InvalidCredentialsException.class, () -> login.session(oldAccess));
    assertThrows(InvalidCredentialsException.class, () -> login.refresh(oldRefresh));
    assertEquals(user.id(), login.session(second.accessToken()).userId());
    assertNotNull(login.refresh(second.refreshToken()));
  }

  @Test
  void switchingStoresKeepsASingleSessionAndOnlyWorksForTheSamePerson() {
    var version = new java.util.concurrent.atomic.AtomicLong();
    when(revocations.sessionVersion("user1")).thenAnswer(invocation -> version.get());
    when(revocations.rotate("user1")).thenAnswer(invocation -> version.incrementAndGet());
    Identity second = new Identity("store2", "admin", null, null, "tenant2", true, "user1");
    Identity stranger = new Identity("other", "bia", "hash", null, "tenant3", true);
    Identity disabled = new Identity("store4", "admin", null, null, "tenant4", false, "user1");
    when(identities.findById("store2")).thenReturn(Optional.of(second));
    when(identities.findById("other")).thenReturn(Optional.of(stranger));
    when(identities.findById("store4")).thenReturn(Optional.of(disabled));

    var first = authenticate("admin", "password", null);
    String firstAccess = first.accessToken();
    for (String target : List.of("other", "store4", "missing")) {
      assertThrows(
          InvalidCredentialsException.class, () -> login.switchIdentity(firstAccess, target));
    }
    assertEquals("tenant1", login.session(firstAccess).tenantId());

    var switched = login.switchIdentity(firstAccess, "store2");
    assertEquals("tenant2", switched.tenantId());
    assertEquals("store2", login.session(switched.accessToken()).userId());
    assertThrows(InvalidCredentialsException.class, () -> login.session(firstAccess));
    assertThrows(
        InvalidCredentialsException.class, () -> login.switchIdentity(firstAccess, "store2"));

    var renewed = login.refresh(switched.refreshToken());
    assertEquals("tenant2", renewed.tenantId());
    var back = login.switchIdentity(renewed.accessToken(), "user1");
    assertEquals("tenant1", back.tenantId());

    authenticate("admin", "password", null);
    String backAccess = back.accessToken();
    assertThrows(InvalidCredentialsException.class, () -> login.session(backAccess));
    verify(revocations, never()).rotate("store2");
  }

  @Test
  void disabledMainIdentityCannotSwitchStores() {
    Identity second = new Identity("store2", "admin", null, null, "tenant2", true, "user1");
    Identity third = new Identity("store3", "admin", null, null, "tenant3", true, "user1");
    when(identities.findById("store2")).thenReturn(Optional.of(second));
    when(identities.findById("store3")).thenReturn(Optional.of(third));
    String access =
        login
            .switchIdentity(authenticate("admin", "password", null).accessToken(), "store2")
            .accessToken();
    when(identities.findById("user1"))
        .thenReturn(Optional.of(new Identity("user1", "admin", "hash", "ADMIN", "tenant1", false)));
    assertThrows(InvalidCredentialsException.class, () -> login.switchIdentity(access, "store3"));
  }

  @Test
  void refresh_consumesOldTokenAndIssuesDistinctTokens() {
    var first = authenticate("admin", "password", null);
    var second = login.refresh(first.refreshToken());
    assertNotEquals(first.refreshToken(), second.refreshToken());
    assertNotEquals(first.accessToken(), second.accessToken());
    assertThrows(InvalidCredentialsException.class, () -> login.refresh(first.refreshToken()));
  }

  @Test
  void concurrentRefresh_onlyOneRequestSucceeds() throws Exception {
    var first = authenticate("admin", "password", null);
    CountDownLatch start = new CountDownLatch(1);
    Callable<Boolean> refresh =
        () -> {
          start.await();
          try {
            login.refresh(first.refreshToken());
            return true;
          } catch (InvalidCredentialsException exception) {
            return false;
          }
        };
    try (var executor = Executors.newVirtualThreadPerTaskExecutor()) {
      var a = executor.submit(refresh);
      var b = executor.submit(refresh);
      start.countDown();
      assertNotEquals(a.get(), b.get());
    }
  }

  @Test
  void unknownUserWrongPasswordAndInactiveUser_areRejected() {
    when(identities.findCandidates("missing", null)).thenReturn(List.of());
    assertThrows(
        InvalidCredentialsException.class, () -> authenticate("missing", "password", null));
    assertThrows(InvalidCredentialsException.class, () -> authenticate("admin", "wrong", null));
    when(identities.findCandidates("admin", null))
        .thenReturn(
            List.of(
                new Identity(
                    user.id(),
                    user.username(),
                    user.password(),
                    user.role(),
                    user.tenantId(),
                    false)));
    assertThrows(InvalidCredentialsException.class, () -> authenticate("admin", "password", null));
    assertTrue(refreshSessions.isEmpty());
  }

  @Test
  void ambiguousLogin_requiresTenantSelection() {
    var other = new Identity("user2", "admin", user.password(), "OPERATOR", "tenant2", true);
    when(identities.findCandidates("admin", null)).thenReturn(List.of(user, other));
    assertThrows(InvalidCredentialsException.class, () -> authenticate("admin", "password", null));
    when(identities.findCandidates("admin", "tenant2")).thenReturn(List.of(other));
    assertEquals("tenant2", authenticate("admin", "password", "tenant2").tenantId());
  }

  @Test
  void expiredRefresh_isConsumedAndRejected() {
    refreshSessions.put(
        "expired",
        new RefreshSession(null, "expired", user.id(), user.tenantId(), Instant.EPOCH, 0L));
    assertThrows(InvalidCredentialsException.class, () -> login.refresh("expired"));
    assertFalse(refreshSessions.containsKey("expired"));
  }

  @Test
  void passwordChangeRevocation_rejectsAccessAndRefresh() {
    var first = authenticate("admin", "password", null);
    when(revocations.sessionVersion(user.id())).thenReturn(1L);
    assertThrows(InvalidCredentialsException.class, () -> login.session(first.accessToken()));
    assertThrows(InvalidCredentialsException.class, () -> login.refresh(first.refreshToken()));
  }

  @Test
  void inactiveUser_cannotUseExistingAccessOrRefresh() {
    var first = authenticate("admin", "password", null);
    when(identities.findById(user.id()))
        .thenReturn(
            Optional.of(
                new Identity(
                    user.id(),
                    user.username(),
                    user.password(),
                    user.role(),
                    user.tenantId(),
                    false)));
    assertThrows(InvalidCredentialsException.class, () -> login.session(first.accessToken()));
    assertThrows(InvalidCredentialsException.class, () -> login.refresh(first.refreshToken()));
  }

  @Test
  void session_readsCurrentRoleAndRejectsDeletedUsers() {
    var first = authenticate("admin", "password", null);
    when(identities.findById(user.id()))
        .thenReturn(
            Optional.of(
                new Identity(
                    user.id(),
                    user.username(),
                    user.password(),
                    "OPERATOR",
                    user.tenantId(),
                    null)));
    assertEquals("OPERATOR", login.session(first.accessToken()).role());
    when(identities.findById(user.id())).thenReturn(Optional.empty());
    assertThrows(InvalidCredentialsException.class, () -> login.session(first.accessToken()));
  }

  @Test
  void logout_blacklistsAccessAndDeletesRefreshSessions() {
    var first = authenticate("admin", "password", null);
    login.logout(first.accessToken());
    verify(revocations)
        .blacklist(eq(first.accessToken()), longThat(ttl -> ttl > 0 && ttl <= 60000));
    verify(sessions, times(2)).deleteForUser(user.id(), user.tenantId());
    when(revocations.isBlacklisted(first.accessToken())).thenReturn(true);
    assertThrows(InvalidCredentialsException.class, () -> login.session(first.accessToken()));
  }

  @Test
  void malformedExpiredAndTamperedTokens_areRejected() {
    assertThrows(InvalidCredentialsException.class, () -> login.session("not-a-token"));
    var otherSigner =
        new JwtAccessTokenAdapter(
            "another-secret-key-with-at-least-32-bytes", 60000, Clock.systemUTC());
    assertThrows(
        InvalidCredentialsException.class, () -> login.session(otherSigner.issue(user, 0)));
    var expired =
        io.jsonwebtoken.Jwts.builder()
            .subject(user.id())
            .expiration(java.util.Date.from(Instant.EPOCH))
            .signWith(
                io.jsonwebtoken.security.Keys.hmacShaKeyFor(
                    "test-secret-key-with-at-least-32-bytes"
                        .getBytes(java.nio.charset.StandardCharsets.UTF_8)))
            .compact();
    assertThrows(InvalidCredentialsException.class, () -> login.session(expired));
  }

  @Test
  void legacyRefreshTokenWithoutVersion_remainsCompatible() {
    refreshSessions.put(
        "legacy",
        new RefreshSession(
            "old-id", "legacy", user.id(), user.tenantId(), Instant.now().plusSeconds(60), null));
    assertNotNull(login.refresh("legacy"));
  }
}
