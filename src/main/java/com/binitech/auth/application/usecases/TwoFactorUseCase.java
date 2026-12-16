package com.binitech.auth.application.usecases;

import com.binitech.auth.application.ports.inbound.AuthenticationUseCase;
import com.binitech.auth.application.ports.inbound.TwoFactorManagement;
import com.binitech.auth.application.ports.outbound.IdentityRepositoryPort;
import com.binitech.auth.application.ports.outbound.RecoveryCodePort;
import com.binitech.auth.application.ports.outbound.TotpPort;
import com.binitech.auth.application.ports.outbound.TwoFactorRepositoryPort;
import com.binitech.auth.domain.Identity;
import com.binitech.auth.domain.SessionIdentity;
import com.binitech.auth.domain.TwoFactorEnrollment;
import com.binitech.auth.domain.TwoFactorSetup;
import com.binitech.auth.domain.TwoFactorStatus;
import com.binitech.auth.domain.exception.InvalidCredentialsException;
import com.binitech.auth.domain.exception.InvalidTwoFactorCodeException;
import com.binitech.auth.domain.exception.TwoFactorConflictException;
import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.Optional;

public class TwoFactorUseCase implements TwoFactorManagement {
  private final AuthenticationUseCase authentication;
  private final IdentityRepositoryPort identities;
  private final TwoFactorRepositoryPort twoFactor;
  private final TotpPort totp;
  private final RecoveryCodePort recoveryCodes;
  private final Clock clock;

  public TwoFactorUseCase(
      AuthenticationUseCase authentication,
      IdentityRepositoryPort identities,
      TwoFactorRepositoryPort twoFactor,
      TotpPort totp,
      RecoveryCodePort recoveryCodes,
      Clock clock) {
    this.authentication = authentication;
    this.identities = identities;
    this.twoFactor = twoFactor;
    this.totp = totp;
    this.recoveryCodes = recoveryCodes;
    this.clock = clock;
  }

  public TwoFactorStatus status(String accessToken) {
    String credential = credential(accessToken);
    Instant now = clock.instant();
    return twoFactor
        .find(credential)
        .filter(TwoFactorEnrollment::enabled)
        .map(
            e ->
                new TwoFactorStatus(
                    true, e.lockedAt(now) ? e.lockedUntil() : null, e.recoveryCodes().size()))
        .orElse(new TwoFactorStatus(false, null, 0));
  }

  public TwoFactorSetup setup(String accessToken) {
    SessionIdentity identity = authentication.session(accessToken);
    TwoFactorSetup setup = totp.provision(identity.username());
    if (!twoFactor.savePending(credentialOf(identity.userId()), setup.secret())) {
      throw new TwoFactorConflictException();
    }
    return setup;
  }

  public List<String> enable(String accessToken, String code) {
    String credential = credential(accessToken);
    TwoFactorEnrollment enrollment =
        twoFactor
            .find(credential)
            .filter(e -> !e.enabled() && e.pendingSecret() != null)
            .orElseThrow(TwoFactorConflictException::new);
    long counter =
        totp.verify(enrollment.pendingSecret(), code, clock.instant())
            .orElseThrow(InvalidTwoFactorCodeException::new);
    List<String> codes = recoveryCodes.generate();
    if (!twoFactor.activate(credential, enrollment.pendingSecret(), counter, digests(codes))) {
      throw new TwoFactorConflictException();
    }
    return codes;
  }

  public List<String> regenerateRecoveryCodes(String accessToken, String code) {
    String credential = credential(accessToken);
    TwoFactorEnrollment enrollment = verified(credential, code);
    List<String> codes = recoveryCodes.generate();
    if (!twoFactor.replaceRecoveryCodes(credential, enrollment.secret(), digests(codes))) {
      throw new TwoFactorConflictException();
    }
    return codes;
  }

  public void disable(String accessToken, String code) {
    String credential = credential(accessToken);
    TwoFactorEnrollment enrollment = verified(credential, code);
    if (!twoFactor.disable(credential, enrollment.secret())) {
      throw new TwoFactorConflictException();
    }
  }

  public boolean reset(String identityId) {
    if (identityId == null || identityId.isBlank()) {
      throw new InvalidCredentialsException();
    }
    return twoFactor.reset(credentialOf(identityId));
  }

  private String credential(String accessToken) {
    return credentialOf(authentication.session(accessToken).userId());
  }

  private String credentialOf(String identityId) {
    return identities.findById(identityId).map(Identity::credentialId).orElse(identityId);
  }

  private TwoFactorEnrollment verified(String credential, String code) {
    TwoFactorEnrollment enrollment =
        twoFactor
            .find(credential)
            .filter(TwoFactorEnrollment::enabled)
            .orElseThrow(TwoFactorConflictException::new);
    Instant now = clock.instant();
    TwoFactorLockout.ensureUnlocked(enrollment, now);
    if (!TwoFactorProof.accept(twoFactor, totp, recoveryCodes, credential, enrollment, code, now)) {
      throw TwoFactorLockout.failure(twoFactor, credential, now);
    }
    return enrollment;
  }

  private List<String> digests(List<String> codes) {
    return codes.stream().map(recoveryCodes::digest).map(Optional::orElseThrow).toList();
  }
}
