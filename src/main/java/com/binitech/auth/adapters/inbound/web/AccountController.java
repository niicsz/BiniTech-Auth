package com.binitech.auth.adapters.inbound.web;

import com.binitech.auth.application.ports.inbound.AccountLifecycle;
import com.binitech.auth.application.ports.inbound.AuthenticationUseCase;
import com.binitech.auth.application.ports.inbound.TwoFactorManagement;
import com.binitech.auth.domain.AuthResult;
import com.binitech.auth.domain.RecoveryDelivery;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/internal/identities")
public class AccountController {
  private final AccountLifecycle accounts;
  private final TwoFactorManagement twoFactor;
  private final AuthenticationUseCase authentication;

  public AccountController(
      AccountLifecycle accounts,
      TwoFactorManagement twoFactor,
      AuthenticationUseCase authentication) {
    this.accounts = accounts;
    this.twoFactor = twoFactor;
    this.authentication = authentication;
  }

  @PostMapping("/provision")
  public ResponseEntity<Void> provision(@Valid @RequestBody Provision request) {
    accounts.provision(
        request.identityId(),
        request.username(),
        request.password(),
        request.tenantId(),
        request.recoveryEmail());
    return ResponseEntity.noContent().build();
  }

  @PostMapping("/link")
  public ResponseEntity<Void> link(@Valid @RequestBody Link request) {
    accounts.link(request.identityId(), request.ownerIdentityId(), request.tenantId());
    return ResponseEntity.noContent().build();
  }

  @PostMapping("/switch")
  public AuthResult switchIdentity(
      @RequestHeader(value = HttpHeaders.AUTHORIZATION, required = false) String authorization,
      @Valid @RequestBody Switch request) {
    return authentication.switchIdentity(BearerToken.extract(authorization), request.identityId());
  }

  @PostMapping("/change-password")
  public ResponseEntity<Void> changePassword(@Valid @RequestBody PasswordChange request) {
    accounts.changePassword(request.identityId(), request.currentPassword(), request.newPassword());
    return ResponseEntity.noContent().build();
  }

  @PostMapping("/recovery")
  public ResponseEntity<RecoveryDelivery> recovery(@Valid @RequestBody Recovery request) {
    return accounts
        .requestRecovery(request.username())
        .map(ResponseEntity::ok)
        .orElseGet(() -> ResponseEntity.noContent().build());
  }

  @PostMapping("/reset-password")
  public ResponseEntity<Void> reset(@Valid @RequestBody Reset request) {
    accounts.completeRecovery(request.token(), request.newPassword());
    return ResponseEntity.noContent().build();
  }

  @PostMapping("/revoke")
  public ResponseEntity<Void> revoke(@Valid @RequestBody Revoke request) {
    accounts.revokeSessions(request.identityId());
    return ResponseEntity.noContent().build();
  }

  @PostMapping("/two-factor/reset")
  public TwoFactorReset resetTwoFactor(@Valid @RequestBody Revoke request) {
    return new TwoFactorReset(twoFactor.reset(request.identityId()));
  }

  @PostMapping("/purge-tenant")
  public ResponseEntity<Void> purgeTenant(@Valid @RequestBody PurgeTenant request) {
    accounts.purgeTenant(request.tenantId());
    return ResponseEntity.noContent().build();
  }

  public record Provision(
      @NotBlank @Size(max = 200) String identityId,
      @NotBlank @Size(max = 200) String username,
      @NotBlank @Size(min = 6, max = 1024) String password,
      @Size(max = 200) String tenantId,
      @Size(max = 320) String recoveryEmail) {}

  public record Link(
      @NotBlank @Size(max = 200) String identityId,
      @NotBlank @Size(max = 200) String ownerIdentityId,
      @NotBlank @Size(max = 200) String tenantId) {}

  public record Switch(@NotBlank @Size(max = 200) String identityId) {}

  public record PasswordChange(
      @NotBlank @Size(max = 200) String identityId,
      @NotBlank @Size(max = 1024) String currentPassword,
      @NotBlank @Size(min = 6, max = 1024) String newPassword) {}

  public record Recovery(@NotBlank @Size(max = 200) String username) {}

  public record Reset(
      @NotBlank @Size(max = 200) String token,
      @NotBlank @Size(min = 6, max = 1024) String newPassword) {}

  public record Revoke(@NotBlank @Size(max = 200) String identityId) {}

  public record TwoFactorReset(boolean reset) {}

  public record PurgeTenant(@NotBlank @Size(max = 200) String tenantId) {}
}
