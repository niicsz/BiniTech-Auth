package com.binitech.auth.adapters.inbound.web;

import static org.mockito.Mockito.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

import com.binitech.auth.application.ports.inbound.AccountLifecycle;
import com.binitech.auth.application.ports.inbound.AuthenticationUseCase;
import com.binitech.auth.application.ports.inbound.TwoFactorManagement;
import com.binitech.auth.config.SecurityConfiguration;
import com.binitech.auth.domain.AuthResult;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.WebMvcTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

@WebMvcTest(
    controllers = AccountController.class,
    properties = {
      "auth.service-key=test-machine-key-with-at-least-32-bytes",
      "cors.allowed-origins=https://pdv.example"
    })
@Import(SecurityConfiguration.class)
class AccountControllerTest {
  @Autowired MockMvc mvc;
  @MockitoBean AccountLifecycle accounts;
  @MockitoBean TwoFactorManagement twoFactor;
  @MockitoBean AuthenticationUseCase authentication;

  @Test
  void twoFactorResetRequiresMachineCredentialAndReportsResult() throws Exception {
    mvc.perform(
            post("/api/internal/identities/two-factor/reset")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"identityId\":\"u1\"}"))
        .andExpect(status().isUnauthorized());
    verifyNoInteractions(twoFactor);

    when(twoFactor.reset("u1")).thenReturn(true);
    mvc.perform(
            post("/api/internal/identities/two-factor/reset")
                .header("X-Auth-Service-Key", "test-machine-key-with-at-least-32-bytes")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"identityId\":\"u1\"}"))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.reset").value(true));
  }

  @Test
  void linkingAndSwitchingRequireMachineCredential() throws Exception {
    mvc.perform(
            post("/api/internal/identities/link")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"identityId\":\"u2\",\"ownerIdentityId\":\"u1\",\"tenantId\":\"t2\"}"))
        .andExpect(status().isUnauthorized());
    mvc.perform(
            post("/api/internal/identities/switch")
                .header("Authorization", "Bearer end-user-token")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"identityId\":\"u2\"}"))
        .andExpect(status().isUnauthorized());
    verifyNoInteractions(accounts, authentication);
  }

  @Test
  void linksAndSwitchesWithMachineCredential() throws Exception {
    when(authentication.switchIdentity("end-user-token", "u2"))
        .thenReturn(new AuthResult("access", "refresh", "ana", null, "t2"));
    mvc.perform(
            post("/api/internal/identities/link")
                .header("X-Auth-Service-Key", "test-machine-key-with-at-least-32-bytes")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"identityId\":\"u2\",\"ownerIdentityId\":\"u1\",\"tenantId\":\"t2\"}"))
        .andExpect(status().isNoContent());
    verify(accounts).link("u2", "u1", "t2");
    mvc.perform(
            post("/api/internal/identities/switch")
                .header("X-Auth-Service-Key", "test-machine-key-with-at-least-32-bytes")
                .header("Authorization", "Bearer end-user-token")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"identityId\":\"u2\"}"))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.accessToken").value("access"))
        .andExpect(jsonPath("$.tenantId").value("t2"));
  }

  @Test
  void rejectsMissingMachineCredential() throws Exception {
    mvc.perform(
            post("/api/internal/identities/revoke")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"identityId\":\"u1\"}"))
        .andExpect(status().isUnauthorized());
    verifyNoInteractions(accounts);
  }

  @Test
  void endUserBearerDoesNotGrantAdministration() throws Exception {
    mvc.perform(
            post("/api/internal/identities/revoke")
                .header("Authorization", "Bearer end-user-token")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"identityId\":\"u1\"}"))
        .andExpect(status().isUnauthorized());
  }

  @Test
  void authenticatesConfiguredMachineCredential() throws Exception {
    mvc.perform(
            post("/api/internal/identities/revoke")
                .header("X-Auth-Service-Key", "test-machine-key-with-at-least-32-bytes")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"identityId\":\"u1\"}"))
        .andExpect(status().isNoContent());
    verify(accounts).revokeSessions("u1");
  }

  @Test
  void purgeTenantRequiresMachineCredential() throws Exception {
    mvc.perform(
            post("/api/internal/identities/purge-tenant")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"tenantId\":\"t1\"}"))
        .andExpect(status().isUnauthorized());
    verifyNoInteractions(accounts);
  }

  @Test
  void purgeTenantWithMachineCredential() throws Exception {
    mvc.perform(
            post("/api/internal/identities/purge-tenant")
                .header("X-Auth-Service-Key", "test-machine-key-with-at-least-32-bytes")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"tenantId\":\"t1\"}"))
        .andExpect(status().isNoContent());
    verify(accounts).purgeTenant("t1");
  }

  @Test
  void purgeTenantRejectsBlankTenant() throws Exception {
    mvc.perform(
            post("/api/internal/identities/purge-tenant")
                .header("X-Auth-Service-Key", "test-machine-key-with-at-least-32-bytes")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"tenantId\":\"\"}"))
        .andExpect(status().isBadRequest());
    verifyNoInteractions(accounts);
  }
}
